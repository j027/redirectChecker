import crypto from "crypto";
import pool from "../../dbPool.js";
import { readConfig, resolveWebPushConfig } from "../../config.js";
import { getHunterPacingWindow } from "../../utils/hunterSchedule.js";
import { hunterService } from "./hunterService.js";
import { aiClassifierService } from "../classification/aiClassifierService.js";
import { decisionModelService } from "../classification/decisionModelService.js";
import { decideScam } from "../classification/scamDecision.js";
import { sendAlert, sendCloakerAddedAlert } from "../core/alertService.js";
import { logHunterEvent } from "../logging/hunterEventLogger.js";
import { trySightingAdd } from "../redirects/redirectAddService.js";

export interface QueuedWebPushNotification {
  id: number;
  subscription_id: number | null;
  origin: string;
  title: string | null;
  body: string | null;
  click_url: string;
  received_at: Date | string;
}

export interface WebPushHuntResult {
  status: "completed" | "off_peak_skipped" | "no_queued";
  expiredCount: number;
  processedCount: number;
  scamsFound: number;
}

/**
 * Splits a batch of newest queued notifications into up to `maxClicks` unique
 * click URLs to process this cycle, plus duplicate rows whose click URL was
 * already selected in the same batch (so duplicates can be marked skipped).
 */
export function selectDeduplicatedNotifications<
  T extends { id: number; click_url: string }
>(
  rows: T[],
  maxClicks: number
): { selected: T[]; duplicateIds: number[] } {
  const seenUrls = new Set<string>();
  const selected: T[] = [];
  const duplicateIds: number[] = [];

  for (const row of rows) {
    const normalized = row.click_url.trim();
    if (!normalized) {
      duplicateIds.push(row.id);
      continue;
    }
    if (seenUrls.has(normalized)) {
      duplicateIds.push(row.id);
      continue;
    }
    if (selected.length >= maxClicks) {
      break;
    }
    seenUrls.add(normalized);
    selected.push(row);
  }

  return { selected, duplicateIds };
}

export class WebPushHunter {
  async init(): Promise<void> {
    // Persistent inbox lifecycle is managed by schedulerService when webpush is enabled.
  }

  async close(): Promise<void> {
    // Click evaluation delegates ephemeral browser work to hunterService.processAd().
  }

  async cancel(): Promise<void> {
    // Browser cancellation is handled by hunterService.cancel().
  }

  public async huntWebPush(options?: {
    now?: Date;
    forceProcess?: boolean;
  }): Promise<WebPushHuntResult> {
    const now = options?.now ?? new Date();
    const config = await readConfig();
    const webpushCfg = resolveWebPushConfig(config.webpush);

    // 1. Expire stale queued notifications whose click tokens are too old
    const expireRes = await pool.query<{ id: number }>(
      `UPDATE webpush_notifications
       SET status = 'expired',
           processed_at = CURRENT_TIMESTAMP
       WHERE status = 'queued'
         AND received_at < NOW() - INTERVAL '1 minute' * $1
       RETURNING id`,
      [webpushCfg.maxNotificationAgeMin]
    );
    const expiredCount = expireRes.rowCount ?? 0;

    // 2. Respect off-peak proxy budget: subscribe & log 24/7, but only follow
    //    click URLs during peak hours unless offPeakProcess is enabled.
    const pacingWindow = getHunterPacingWindow(config.hunterPacing, now);
    if (
      pacingWindow.mode === "off_peak" &&
      !webpushCfg.offPeakProcess &&
      !options?.forceProcess
    ) {
      const queuedRes = await pool.query<{ cnt: string }>(
        `SELECT COUNT(*)::text AS cnt
         FROM webpush_notifications
         WHERE status = 'queued' AND click_url IS NOT NULL`
      );
      const queuedCount = parseInt(queuedRes.rows[0]?.cnt ?? "0", 10);
      if (expiredCount > 0 || queuedCount > 0) {
        console.log(
          `[webpush] Off-peak mode: skipping click evaluation (queued=${queuedCount}, expired=${expiredCount})`
        );
      }
      return {
        status: "off_peak_skipped",
        expiredCount,
        processedCount: 0,
        scamsFound: 0,
      };
    }

    // 3. Dequeue newest queued notifications with non-empty click URLs
    const fetchLimit = Math.max(webpushCfg.maxClicksPerCycle * 3, 10);
    const queuedRowsRes = await pool.query<QueuedWebPushNotification>(
      `SELECT id, subscription_id, origin, title, body, click_url, received_at
       FROM webpush_notifications
       WHERE status = 'queued'
         AND click_url IS NOT NULL
         AND click_url <> ''
       ORDER BY received_at DESC
       LIMIT $1`,
      [fetchLimit]
    );

    const { selected, duplicateIds } = selectDeduplicatedNotifications(
      queuedRowsRes.rows,
      webpushCfg.maxClicksPerCycle
    );

    if (duplicateIds.length > 0) {
      await pool.query(
        `UPDATE webpush_notifications
         SET status = 'skipped',
             error_message = 'duplicate_click_url',
             processed_at = CURRENT_TIMESTAMP
         WHERE id = ANY($1::bigint[])`,
        [duplicateIds]
      );
    }

    if (selected.length === 0) {
      if (expiredCount > 0) {
        console.log(`[webpush] No queued clicks to process (expired=${expiredCount})`);
      }
      return {
        status: "no_queued",
        expiredCount,
        processedCount: 0,
        scamsFound: 0,
      };
    }

    await logHunterEvent("webpush", "cycle_start", `Processing ${selected.length} Web Push click(s)`, {
      queued_selected: selected.length,
      expired: expiredCount,
      duplicates_skipped: duplicateIds.length,
    });

    let processedCount = 0;
    let scamsFound = 0;

    for (const notif of selected) {
      try {
        const isScam = await this.evaluateNotification(notif);
        processedCount++;
        if (isScam) {
          scamsFound++;
        }
      } catch (error) {
        const errMsg = error instanceof Error ? error.message : String(error);
        console.error(
          `[webpush] Error evaluating notification #${notif.id} (${notif.click_url}): ${errMsg}`
        );
        await pool
          .query(
            `UPDATE webpush_notifications
             SET status = 'error',
                 error_message = $2,
                 processed_at = CURRENT_TIMESTAMP
             WHERE id = $1`,
            [notif.id, errMsg.slice(0, 500)]
          )
          .catch(() => {});
        await logHunterEvent("webpush", "error", `Error evaluating push click: ${errMsg}`, {
          notification_id: notif.id,
          origin: notif.origin,
          click_url: notif.click_url,
        });
      }
    }

    await logHunterEvent("webpush", "cycle_end", `Web Push cycle complete`, {
      processed: processedCount,
      scams_found: scamsFound,
      expired: expiredCount,
    });

    return {
      status: "completed",
      expiredCount,
      processedCount,
      scamsFound,
    };
  }

  private async evaluateNotification(
    notif: QueuedWebPushNotification
  ): Promise<boolean> {
    console.log(
      `[webpush] Following notification #${notif.id} from ${notif.origin}: ${notif.click_url}`
    );

    const result = await hunterService.processAd(notif.click_url);
    if (result == null) {
      await pool.query(
        `UPDATE webpush_notifications
         SET status = 'error',
             error_message = 'process_ad_failed',
             processed_at = CURRENT_TIMESTAMP
         WHERE id = $1`,
        [notif.id]
      );
      await logHunterEvent("webpush", "error", `Failed to load push click URL`, {
        notification_id: notif.id,
        origin: notif.origin,
        click_url: notif.click_url,
      });
      return false;
    }

    const { screenshot, html, redirectionPath, signals } = result;
    const finalUrl = redirectionPath[redirectionPath.length - 1] || notif.click_url;

    if (aiClassifierService.isWhitelisted(finalUrl)) {
      console.log(
        `✅ Whitelisted domain detected: ${finalUrl} - Skipping Web Push processing`
      );
      await pool.query(
        `UPDATE webpush_notifications
         SET status = 'skipped',
             error_message = 'whitelisted',
             processed_at = CURRENT_TIMESTAMP
         WHERE id = $1`,
        [notif.id]
      );
      await logHunterEvent("webpush", "whitelisted", `Whitelisted: ${finalUrl}`, {
        notification_id: notif.id,
        origin: notif.origin,
        final_url: finalUrl,
      });
      return false;
    }

    const classifierResult = await aiClassifierService.runInference(screenshot);
    const { isScam: rawIsScam, confidenceScore } = classifierResult;
    const decision = decideScam(rawIsScam, confidenceScore, signals);
    const isScam = decision.isScam;

    await logHunterEvent("webpush", "classification", `Classified ${finalUrl}`, {
      notification_id: notif.id,
      origin: notif.origin,
      click_url: notif.click_url,
      final_url: finalUrl,
      classifier_is_scam: rawIsScam,
      confidence: confidenceScore,
      has_signal: decision.hasSignal,
      has_strong_signals: decision.hasStrongSignals,
      active_signal_count: decision.activeSignalCount,
      decision_reason: decision.reason,
      effective_is_scam: isScam,
      redirect_hops: redirectionPath.length,
    });

    const savedDecisionModel = await aiClassifierService.saveData(
      finalUrl,
      screenshot,
      html,
      rawIsScam,
      confidenceScore,
      {
        sourceType: "webpush",
        sourceId: notif.origin,
        signals,
        onnxEffectiveIsScam: isScam,
      }
    );

    const finalIsScam = savedDecisionModel?.finalIsScam ?? isScam;
    const finalDecisionReason = savedDecisionModel?.applied
      ? savedDecisionModel.action === "rescue"
        ? "drex_rescue"
        : savedDecisionModel.action === "affiliate_suppression"
          ? "affiliate_veto"
          : savedDecisionModel.action === "veto"
            ? "drex_veto"
            : decision.reason
      : decision.reason;

    let isNewDestination = false;
    let persistedAdId: string | null = null;
    let decisionSummaryAdId: string | null = null;

    const client = await pool.connect();
    try {
      await client.query("BEGIN");

      const existingDestId = await hunterService.findExistingDestination(
        finalUrl,
        "webpush",
        client
      );
      isNewDestination = existingDestId === null;

      if (isNewDestination) {
        const adId = crypto.randomUUID();
        persistedAdId = adId;
        decisionSummaryAdId = adId;

        await client.query(
          `INSERT INTO ads
           (id, ad_type, initial_url, final_url, redirect_path, classifier_is_scam, confidence_score, is_scam,
            signal_fullscreen, signal_keyboard_lock, signal_pointer_lock, signal_third_party_hosting, signal_ip_address, signal_page_frozen, signal_worker_bomb)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
          [
            adId,
            "webpush",
            notif.click_url,
            finalUrl,
            hunterService.pgArray(redirectionPath),
            rawIsScam,
            confidenceScore,
            finalIsScam,
            signals.fullscreenRequested,
            signals.keyboardLockRequested,
            signals.pointerLockRequested,
            signals.isThirdPartyHosting,
            signals.isIpAddress,
            signals.pageLoadFrozen,
            signals.workerBombDetected,
          ]
        );

        console.log(`New Web Push record: ${notif.click_url} -> ${finalUrl}`);
        await logHunterEvent(
          "webpush",
          "ad_processed",
          `New Web Push ad: ${finalIsScam ? "SCAM" : "clean"}`,
          {
            origin: notif.origin,
            click_url: notif.click_url,
            final_url: finalUrl,
            is_scam: finalIsScam,
            confidence: confidenceScore,
          }
        );
      } else {
        persistedAdId = existingDestId;
        decisionSummaryAdId = existingDestId;
        // Never downgrade a previously confirmed scam back to clean on revisit
        const updateResult = await client.query<{ is_scam: boolean }>(
          `UPDATE ads SET
             last_seen = CURRENT_TIMESTAMP,
             classifier_is_scam = CASE WHEN is_scam AND NOT $4 THEN classifier_is_scam ELSE $2 END,
             confidence_score = CASE WHEN is_scam AND NOT $4 THEN confidence_score ELSE $3 END,
             is_scam = is_scam OR $4,
             signal_fullscreen = CASE WHEN is_scam AND NOT $4 THEN signal_fullscreen ELSE $5 END,
             signal_keyboard_lock = CASE WHEN is_scam AND NOT $4 THEN signal_keyboard_lock ELSE $6 END,
             signal_pointer_lock = CASE WHEN is_scam AND NOT $4 THEN signal_pointer_lock ELSE $7 END,
             signal_third_party_hosting = CASE WHEN is_scam AND NOT $4 THEN signal_third_party_hosting ELSE $8 END,
             signal_ip_address = CASE WHEN is_scam AND NOT $4 THEN signal_ip_address ELSE $9 END,
             signal_page_frozen = CASE WHEN is_scam AND NOT $4 THEN signal_page_frozen ELSE $10 END,
             signal_worker_bomb = CASE WHEN is_scam AND NOT $4 THEN signal_worker_bomb ELSE $11 END
           WHERE id = $1
           RETURNING is_scam`,
          [
            existingDestId,
            rawIsScam,
            confidenceScore,
            finalIsScam,
            signals.fullscreenRequested,
            signals.keyboardLockRequested,
            signals.pointerLockRequested,
            signals.isThirdPartyHosting,
            signals.isIpAddress,
            signals.pageLoadFrozen,
            signals.workerBombDetected,
          ]
        );
        if (!finalIsScam && updateResult.rows[0]?.is_scam === true) {
          decisionSummaryAdId = null;
        }
      }

      await client.query(
        `UPDATE webpush_notifications
         SET status = 'processed',
             ad_id = $2,
             is_scam = $3,
             processed_at = CURRENT_TIMESTAMP
         WHERE id = $1`,
        [notif.id, persistedAdId, finalIsScam]
      );

      if (finalIsScam && notif.subscription_id != null) {
        await client.query(
          `UPDATE webpush_subscriptions
           SET scam_count = scam_count + 1,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = $1`,
          [notif.subscription_id]
        );
      }

      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }

    if (decisionSummaryAdId != null) {
      await decisionModelService.updateAdSummary(
        decisionSummaryAdId,
        savedDecisionModel
      );
    }

    // Alerting and cloaker adding happen outside the DB transaction
    if (finalIsScam) {
      const cloakerCandidate = hunterService.findCloakerCandidate(
        redirectionPath,
        finalUrl
      );
      const adText = [notif.title, notif.body].filter(Boolean).join(" — ") || undefined;

      if (isNewDestination) {
        await sendAlert({
          type: "webpush",
          initialUrl: notif.click_url,
          finalUrl,
          adText,
          confidenceScore,
          redirectionPath,
          cloakerCandidate,
          decisionReason: finalDecisionReason,
          decisionModel: savedDecisionModel ?? undefined,
        });
        console.log(`Sent alert for new Web Push scam destination: ${finalUrl}`);
        await logHunterEvent("webpush", "scam_detected", `New scam: ${finalUrl}`, {
          origin: notif.origin,
          click_url: notif.click_url,
          final_url: finalUrl,
          confidence: confidenceScore,
          cloaker: cloakerCandidate,
        });
      }

      if (cloakerCandidate != null) {
        const { attempted, added, strategy } = await trySightingAdd(cloakerCandidate);
        if (added) {
          await sendCloakerAddedAlert(cloakerCandidate, "Web Push", strategy);
          console.log(`Added cloaker to redirect checker: ${cloakerCandidate}`);
          await logHunterEvent(
            "webpush",
            "added_to_checker",
            `Added ${cloakerCandidate} to redirect checker`,
            {
              origin: notif.origin,
              url: cloakerCandidate,
            }
          );
        } else if (attempted) {
          console.log(
            `Failed to add cloaker to redirect checker, will retry on a later sighting: ${cloakerCandidate}`
          );
        }
      }
    }

    return finalIsScam;
  }
}
