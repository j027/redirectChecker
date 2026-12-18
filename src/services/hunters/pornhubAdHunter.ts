import crypto from "crypto";
import { setTimeout as setTimeoutPromise } from "timers/promises";
import { fetch, ProxyAgent } from "undici";
import { readConfig } from "../../config.js";
import pool from "../../dbPool.js";
import {
  canonicalizePornhubAdUrl,
  cleanCloakerUrl,
  extractPornhubClickUrl,
} from "../../utils/urlUtils.js";
import { aiClassifierService } from "../classification/aiClassifierService.js";
import { sendAlert, sendCloakerAddedAlert } from "../core/alertService.js";
import { decisionModelService } from "../classification/decisionModelService.js";
import { logHunterEvent } from "../logging/hunterEventLogger.js";
import { hunterService } from "./hunterService.js";
import { trySightingAdd } from "../redirects/redirectAddService.js";
import { decideScam } from "../classification/scamDecision.js";
import { userAgentService } from "../browser/userAgentService.js";

const PORNHUB_ADS_BATCH_URL =
  "https://www.pornhub.com/_xa/ads_batch?data=%5B%7B%22spots%22%3A%5B%7B%22zone%22%3A30781%7D%5D%7D%5D";
const PORNHUB_FETCH_TIMEOUT_MS = 15_000;
const PORNHUB_MAX_AD_ATTEMPTS = 5;
const PORNHUB_RETRY_DELAY_MS = 500;

interface PornhubAdsBatchItem {
  media_type?: string;
  full_html?: string;
}

export { canonicalizePornhubAdUrl, extractPornhubClickUrl };

export class PornhubAdHunter {
  async init(): Promise<void> {
    // No browser owned by PornhubAdHunter; ad JSON is fetched via undici and
    // landing pages are visited via hunterService.processAd().
  }

  async close(): Promise<void> {
    // Nothing to close.
  }

  async cancel(): Promise<void> {
    // Nothing to cancel; hunterService.cancel() handles any active processAd().
  }

  async huntPornhubAds(): Promise<boolean> {
    const adDestination = await this.fetchPornhubAdDestination();
    if (adDestination == null) {
      return false;
    }

    console.log("Got a pornhub ad URL:", adDestination);
    await logHunterEvent("pornhub", "cycle_start", `Processing pornhub ad`, {
      url: adDestination,
    });

    await this.handlePornhubAd(adDestination);
    return true;
  }

  private async fetchPornhubAdDestination(): Promise<string | null> {
    const config = await readConfig();
    if (!config.hunterProxy || config.hunterProxy.trim() === "") {
      console.error("Missing hunterProxy configuration for PornhubAdHunter");
      await logHunterEvent("pornhub", "error", "Missing hunterProxy config");
      return null;
    }

    const userAgent = await userAgentService.getUserAgent();
    if (!userAgent) {
      console.error("Failed to obtain user agent for PornhubAdHunter");
      await logHunterEvent("pornhub", "error", "Failed to obtain user agent");
      return null;
    }

    const agent = new ProxyAgent(config.hunterProxy);
    try {
      for (let attempt = 1; attempt <= PORNHUB_MAX_AD_ATTEMPTS; attempt++) {
        try {
          const response = await fetch(PORNHUB_ADS_BATCH_URL, {
            method: "GET",
            dispatcher: agent,
            headers: {
              "User-Agent": userAgent,
              Referer: "https://www.pornhub.com/",
              Accept: "application/json, text/plain, */*",
            },
            signal: AbortSignal.timeout(PORNHUB_FETCH_TIMEOUT_MS),
          });

          if (response.status === 403 || response.status === 451) {
            console.warn(
              `Pornhub ads_batch returned HTTP ${response.status} (geo/age-gate or block) — stopping early`
            );
            await logHunterEvent(
              "pornhub",
              "error",
              `Blocked with HTTP ${response.status}`,
              { http_status: response.status }
            );
            return null;
          }

          if (!response.ok) {
            console.warn(
              `Pornhub ads_batch returned HTTP ${response.status} (attempt ${attempt}/${PORNHUB_MAX_AD_ATTEMPTS})`
            );
            if (attempt < PORNHUB_MAX_AD_ATTEMPTS) {
              await setTimeoutPromise(PORNHUB_RETRY_DELAY_MS);
            }
            continue;
          }

          const contentType = (
            response.headers.get("content-type") ?? ""
          ).toLowerCase();
          const bodyText = await response.text();
          if (
            contentType.includes("text/html") ||
            bodyText.trimStart().startsWith("<")
          ) {
            console.warn(
              "Pornhub ads_batch returned HTML instead of JSON (likely age-gate or challenge) — stopping early"
            );
            await logHunterEvent(
              "pornhub",
              "error",
              "ads_batch returned HTML instead of JSON",
              { content_type: contentType }
            );
            return null;
          }

          let payload: PornhubAdsBatchItem[];
          try {
            payload = JSON.parse(bodyText) as PornhubAdsBatchItem[];
          } catch {
            console.warn("Pornhub ads_batch response was not valid JSON");
            return null;
          }

          const item = Array.isArray(payload) ? payload[0] : undefined;
          const fullHtml = item?.full_html;
          if (!fullHtml) {
            if (attempt < PORNHUB_MAX_AD_ATTEMPTS) {
              await setTimeoutPromise(PORNHUB_RETRY_DELAY_MS);
            }
            continue;
          }

          const clickUrl = extractPornhubClickUrl(fullHtml);
          if (clickUrl == null) {
            // Usually a third-party `iframe` creative with no click URL; try another ad.
            if (attempt < PORNHUB_MAX_AD_ATTEMPTS) {
              await setTimeoutPromise(PORNHUB_RETRY_DELAY_MS);
            }
            continue;
          }

          const adDestination = canonicalizePornhubAdUrl(clickUrl);
          if (adDestination != null) {
            return adDestination;
          }
        } catch (error) {
          console.error(
            `Error fetching Pornhub ads_batch (attempt ${attempt}/${PORNHUB_MAX_AD_ATTEMPTS}): ${error}`
          );
          if (attempt < PORNHUB_MAX_AD_ATTEMPTS) {
            await setTimeoutPromise(PORNHUB_RETRY_DELAY_MS);
          }
        }
      }

      console.log(
        `Failed to extract a Pornhub ad URL after ${PORNHUB_MAX_AD_ATTEMPTS} attempts`
      );
      await logHunterEvent(
        "pornhub",
        "error",
        `Failed to extract Pornhub ad URL after ${PORNHUB_MAX_AD_ATTEMPTS} attempts`
      );
      return null;
    } finally {
      await agent.close().catch(() => {});
    }
  }

  private async handlePornhubAd(adDestination: string): Promise<void> {
    const isKnownScam = await this.checkIfPornhubAdIsKnownScam(adDestination);
    if (isKnownScam) {
      await logHunterEvent("pornhub", "ad_skipped", `Known scam, skipping`, {
        url: adDestination,
      });
      return;
    }

    const processResult = await hunterService.processAd(
      adDestination,
      "https://www.pornhub.com/"
    );
    if (processResult == null) {
      console.log("Failed to process pornhub ad");
      await logHunterEvent("pornhub", "error", `Failed to process ad`, {
        url: adDestination,
      });
      return;
    }

    const { screenshot, html, redirectionPath, signals } = processResult;
    const classifierResult = await aiClassifierService.runInference(screenshot);
    const finalUrl =
      redirectionPath[redirectionPath.length - 1] || adDestination;

    if (aiClassifierService.isWhitelisted(finalUrl)) {
      console.log(
        `✅ Whitelisted domain detected: ${finalUrl} - Skipping pornhub ad processing`
      );
      await logHunterEvent(
        "pornhub",
        "whitelisted",
        `Whitelisted: ${finalUrl}`,
        { url: adDestination, final_url: finalUrl }
      );
      return;
    }

    try {
      const { isScam: rawIsScam, confidenceScore } = classifierResult;
      const decision = decideScam(rawIsScam, confidenceScore, signals);
      const isScam = decision.isScam;

      const savedDecisionModel = await aiClassifierService.saveData(
        finalUrl,
        screenshot,
        html,
        rawIsScam,
        confidenceScore,
        {
          sourceType: "pornhub",
          sourceId: adDestination,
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

      await logHunterEvent(
        "pornhub",
        "classification",
        `Classified ${finalUrl}`,
        {
          url: adDestination,
          final_url: finalUrl,
          classifier_is_scam: rawIsScam,
          confidence: confidenceScore,
          has_signal: decision.hasSignal,
          has_strong_signals: decision.hasStrongSignals,
          active_signal_count: decision.activeSignalCount,
          decision_reason: finalDecisionReason,
          effective_is_scam: finalIsScam,
          decision_model_target_probability:
            savedDecisionModel?.targetProbability ?? null,
          decision_model_affiliate_probability:
            savedDecisionModel?.affiliateProbability ?? null,
          decision_model_action: savedDecisionModel?.action ?? null,
          decision_model_applied: savedDecisionModel?.applied ?? null,
          redirect_hops: redirectionPath.length,
        }
      );

      let persistedAdId: string | null = null;
      let preservedConfirmedScam = false;
      let shouldAlert = false;
      let isNewAd = false;

      const client = await pool.connect();
      try {
        await client.query("BEGIN");

        const existingAdId = await hunterService.findExistingSource(
          adDestination,
          "pornhub",
          client
        );

        if (existingAdId != null) {
          persistedAdId = existingAdId;
          const existingAdQuery = await client.query(
            `SELECT id, is_scam FROM ads
             WHERE id = $1 AND ad_type = 'pornhub'`,
            [existingAdId]
          );
          const existingAd = existingAdQuery.rows[0];
          const wasScam = existingAd?.is_scam === true;
          preservedConfirmedScam = wasScam && !finalIsScam;

          // Update existing ad without downgrading a previously confirmed scam.
          await client.query(
            `UPDATE ads SET
               last_seen = CURRENT_TIMESTAMP,
               last_updated = CURRENT_TIMESTAMP,
               final_url = CASE WHEN is_scam AND NOT $13 THEN final_url ELSE $1 END,
               redirect_path = CASE WHEN is_scam AND NOT $13 THEN redirect_path ELSE $2 END,
               classifier_is_scam = CASE WHEN is_scam AND NOT $13 THEN classifier_is_scam ELSE $3 END,
               confidence_score = CASE WHEN is_scam AND NOT $13 THEN confidence_score ELSE $4 END,
               is_scam = is_scam OR $13,
               signal_fullscreen = CASE WHEN is_scam AND NOT $13 THEN signal_fullscreen ELSE $5 END,
               signal_keyboard_lock = CASE WHEN is_scam AND NOT $13 THEN signal_keyboard_lock ELSE $6 END,
               signal_pointer_lock = CASE WHEN is_scam AND NOT $13 THEN signal_pointer_lock ELSE $7 END,
               signal_third_party_hosting = CASE WHEN is_scam AND NOT $13 THEN signal_third_party_hosting ELSE $8 END,
               signal_ip_address = CASE WHEN is_scam AND NOT $13 THEN signal_ip_address ELSE $9 END,
               signal_page_frozen = CASE WHEN is_scam AND NOT $13 THEN signal_page_frozen ELSE $10 END,
               signal_worker_bomb = CASE WHEN is_scam AND NOT $13 THEN signal_worker_bomb ELSE $11 END
             WHERE id = $12`,
            [
              finalUrl,
              hunterService.pgArray(redirectionPath),
              rawIsScam,
              confidenceScore,
              signals.fullscreenRequested,
              signals.keyboardLockRequested,
              signals.pointerLockRequested,
              signals.isThirdPartyHosting,
              signals.isIpAddress,
              signals.pageLoadFrozen,
              signals.workerBombDetected,
              existingAd.id,
              finalIsScam,
            ]
          );

          if (!wasScam && finalIsScam) {
            const reason = `Changed to scam with confidence ${(confidenceScore * 100).toFixed(1)}%`;
            await client.query(
              `INSERT INTO ad_status_history
               (ad_id, previous_status, new_status, classifier_is_scam, confidence_score, reason)
               VALUES ($1, $2, $3, $4, $5, $6)`,
              [
                existingAd.id,
                false,
                true,
                rawIsScam,
                confidenceScore,
                reason,
              ]
            );
            console.log(`Pornhub ad status changed from false to true`);
            await logHunterEvent(
              "pornhub",
              "status_changed",
              `Status changed from false to true`,
              {
                url: adDestination,
                final_url: finalUrl,
                confidence: confidenceScore,
              }
            );
            shouldAlert = true;
            isNewAd = false;
          }

          console.log(`Updated existing pornhub ad: ${existingAd.id}`);
        } else {
          const adId = crypto.randomUUID();
          persistedAdId = adId;
          isNewAd = true;

          await client.query(
            `INSERT INTO ads
             (id, ad_type, initial_url, final_url, redirect_path, classifier_is_scam, confidence_score, is_scam,
              signal_fullscreen, signal_keyboard_lock, signal_pointer_lock, signal_third_party_hosting, signal_ip_address, signal_page_frozen, signal_worker_bomb)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
            [
              adId,
              "pornhub",
              adDestination,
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

          console.log(
            `Inserted new pornhub ad: ${adId}, is_scam: ${finalIsScam}`
          );
          await logHunterEvent(
            "pornhub",
            "ad_processed",
            `New pornhub ad: ${finalIsScam ? "SCAM" : "clean"}`,
            {
              ad_id: adId,
              url: adDestination,
              final_url: finalUrl,
              is_scam: finalIsScam,
              confidence: confidenceScore,
            }
          );

          if (finalIsScam) {
            shouldAlert = true;
          }
        }

        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        console.log(`Error while trying to update ad in the database ${error}`);
        await logHunterEvent("pornhub", "error", `Database error: ${error}`, {
          url: adDestination,
        });
        return;
      } finally {
        client.release();
      }

      if (persistedAdId != null && !preservedConfirmedScam) {
        await decisionModelService.updateAdSummary(
          persistedAdId,
          savedDecisionModel
        );
      }

      // Alerting and auto-adding happen outside the DB transaction so browser
      // work never holds Postgres locks.
      if (finalIsScam) {
        const cloakerCandidate =
          hunterService.findCloakerCandidate(redirectionPath, finalUrl) ??
          cleanCloakerUrl(adDestination);

        if (shouldAlert) {
          await sendAlert({
            type: "pornhubAd",
            initialUrl: adDestination,
            finalUrl,
            isNew: isNewAd,
            confidenceScore,
            redirectionPath,
            cloakerCandidate,
            decisionReason: finalDecisionReason,
            decisionModel: savedDecisionModel ?? undefined,
          });
          await logHunterEvent(
            "pornhub",
            "scam_detected",
            `${isNewAd ? "New" : "Updated"} scam: ${finalUrl}`,
            {
              url: adDestination,
              final_url: finalUrl,
              confidence: confidenceScore,
              cloaker: cloakerCandidate,
            }
          );
        }

        const { attempted, added, strategy } =
          await trySightingAdd(cloakerCandidate);
        if (added) {
          await sendCloakerAddedAlert(cloakerCandidate, "Pornhub Ad", strategy);
          await logHunterEvent(
            "pornhub",
            "added_to_checker",
            `Added ${cloakerCandidate} to redirect checker`,
            { url: cloakerCandidate }
          );
        } else if (attempted) {
          console.log(
            `Failed to add cloaker to redirect checker, will retry on a later sighting: ${cloakerCandidate}`
          );
        }
      }
    } catch (dbError) {
      console.error(`Database error while processing pornhub ad: ${dbError}`);
      await logHunterEvent("pornhub", "error", `Database error: ${dbError}`, {
        url: adDestination,
      });
    }
  }

  private async checkIfPornhubAdIsKnownScam(
    adDestination: string
  ): Promise<boolean> {
    const client = await pool.connect();
    try {
      const id = await hunterService.findExistingSource(
        adDestination,
        "pornhub",
        client
      );

      if (id == null) {
        return false;
      }

      const existingAdQuery = await client.query(
        `SELECT id, is_scam FROM ads
         WHERE id = $1 AND ad_type = 'pornhub'`,
        [id]
      );

      const existingAd = existingAdQuery.rows[0];

      if (existingAd && existingAd.is_scam) {
        await client.query(
          `UPDATE ads SET last_seen = CURRENT_TIMESTAMP
           WHERE id = $1`,
          [existingAd.id]
        );

        console.log(
          `Skipping already known scam pornhub ad: ${adDestination}`
        );
        return true;
      }
    } catch (error) {
      console.log(`An error occured while checking for a known scam: ${error}`);
    } finally {
      client.release();
    }
    return false;
  }
}
