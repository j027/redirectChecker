import { hunterService } from "./hunterService.js";
import crypto from "crypto";
import { aiClassifierService } from "../classification/aiClassifierService.js";
import { decisionModelService } from "../classification/decisionModelService.js";
import pool from "../../dbPool.js";
import { sendAlert, sendCloakerAddedAlert } from "../core/alertService.js";
import { decideScam } from "../classification/scamDecision.js";
import fs from "fs/promises";
import path from "path";
import { logHunterEvent } from "../logging/hunterEventLogger.js";
import { trySightingAdd } from "../redirects/redirectAddService.js";
import {
  getTyposquatPool,
  getTyposquatRunContext,
  selectTyposquatFromPool,
  type TyposquatSelection,
} from "./typosquatPoolService.js";
import { maybeEnqueuePushCandidate } from "./webPushInboxService.js";

export class TyposquatHunter {
  private typosquatDomains: string[] = [];

  async init(): Promise<void> {
    await this.loadTyposquats();
  }

  async close(): Promise<void> {
    // TyposquatHunter delegates browser work to hunterService.processAd().
  }

  async cancel(): Promise<void> {
    // Browser cancellation is handled by hunterService.cancel().
  }

  private async loadTyposquats(): Promise<void> {
    const filePath = path.join(process.cwd(), "typosquats.json");
    const data = await fs.readFile(filePath, "utf8");
    const parsed: unknown = JSON.parse(data);

    if (!Array.isArray(parsed)) {
      throw new Error("Invalid typosquats.json format: expected an array of domain strings");
    }

    const domains = parsed
      .filter((item): item is string => typeof item === "string")
      .map((domain) => domain.trim())
      .filter((domain) => domain.length > 0);

    if (domains.length === 0) {
      throw new Error("typosquats.json contained no valid domains");
    }

    // Remove duplicates
    this.typosquatDomains = Array.from(new Set(domains));

    console.log(`Loaded ${this.typosquatDomains.length} typosquat domains from ${filePath}`);

    const poolEntries = await getTyposquatPool(this.typosquatDomains);
    const tierCounts = poolEntries.reduce<Record<string, number>>((counts, entry) => {
      counts[entry.tier] = (counts[entry.tier] ?? 0) + 1;
      return counts;
    }, {});
    console.log(
      `Typosquat pool tiers: ${["hot", "normal", "low", "cold", "unknown"]
        .map((tier) => `${tier}=${tierCounts[tier] ?? 0}`)
        .join(", ")}`
    );
  }

  private async getNextTyposquatSelection(): Promise<TyposquatSelection> {
    if (!this.typosquatDomains || this.typosquatDomains.length === 0) {
      throw new Error("Typosquat domains not loaded; ensure typosquats.json exists and contains domains.");
    }

    const entries = await getTyposquatPool(this.typosquatDomains);
    const context = getTyposquatRunContext();
    const selection = selectTyposquatFromPool(entries, context);

    if (selection == null) {
      throw new Error("Typosquat pool selection returned no domain");
    }

    return selection;
  }

  private toTyposquatUrl(domain: string): string {
    return domain.startsWith("http") ? domain : `http://${domain}`;
  }

  async huntTyposquat() {
    return this.huntTyposquatInternal();
  }

  private async huntTyposquatInternal() {
    const selection = await this.getNextTyposquatSelection();
    const typosquat = this.toTyposquatUrl(selection.domain);
    const context = selection.context;
    console.log(
      `Checking typosquat domain: ${typosquat} ` +
      `(tier=${selection.tier}, dfp=${selection.stats?.distinctFinalParents ?? "?"}, ` +
      `${context.isPeak ? "peak" : "off-hours"})`
    );
    await logHunterEvent("typosquat", "cycle_start", `Checking typosquat domain`, {
      domain: typosquat,
      tier: selection.tier,
      run_context: context.isPeak ? "peak" : "off_hours",
      et_hour: context.hourEt,
      et_isodow: context.isodow,
      dfp: selection.stats?.distinctFinalParents ?? null,
      distinct_final_hosts: selection.stats?.distinctFinalHosts ?? null,
      mean_distinct_hosts: selection.stats?.meanDistinctHosts ?? null,
      recent_scams: selection.stats?.recentScams ?? 0,
    });

    const result = await hunterService.processAd(typosquat);

    if (result == null) {
      console.log(`Failed to process typosquat: ${typosquat}`);
      await logHunterEvent("typosquat", "error", `Failed to process typosquat`, { domain: typosquat });
      return null;
    }

    const { screenshot, html, redirectionPath, signals } = result;
    const finalUrl = redirectionPath[redirectionPath.length - 1] || typosquat;

    console.log(`Typosquat ${typosquat} redirected to ${finalUrl}`);

    // Skip processing if no meaningful redirects
    if (redirectionPath.length <= 1) {
      console.log(
        `Typosquat ${typosquat} has no meaningful redirects, skipping`
      );
      await logHunterEvent("typosquat", "ad_skipped", `No meaningful redirects`, { domain: typosquat, final_url: finalUrl });
      return null;
    }

    const classifierResult = await aiClassifierService.runInference(screenshot);

    // Check if URL is whitelisted - skip processing if so
    if (aiClassifierService.isWhitelisted(finalUrl)) {
      console.log(`✅ Whitelisted domain detected: ${finalUrl} - Skipping typosquat processing`);
      await logHunterEvent("typosquat", "whitelisted", `Whitelisted: ${finalUrl}`, { domain: typosquat, final_url: finalUrl });
      return null;
    }

    const { isScam: rawIsScam, confidenceScore } = classifierResult;
    const decision = decideScam(rawIsScam, confidenceScore, signals);
    const isScam = decision.isScam;

    await logHunterEvent("typosquat", "classification", `Classified ${finalUrl}`, {
      domain: typosquat,
      final_url: finalUrl,
      classifier_is_scam: rawIsScam,
      confidence: confidenceScore,
      has_signal: decision.hasSignal,
      has_strong_signals: decision.hasStrongSignals,
      active_signal_count: decision.activeSignalCount,
      decision_reason: decision.reason,
      effective_is_scam: isScam,
      redirect_hops: redirectionPath.length
    });

    let isNewDestination = false;
    let persistedAdId: string | null = null;

    try {
      // Save the classified data to AI service (use raw values for training)
      const savedDecisionModel = await aiClassifierService.saveData(
        finalUrl,
        screenshot,
        html,
        rawIsScam,
        confidenceScore,
        {
          sourceType: "typosquat",
          sourceId: typosquat,
          signals,
          onnxEffectiveIsScam: isScam,
        }
      );
      const finalIsScam =
        savedDecisionModel?.finalIsScam ?? isScam;
      const finalDecisionReason =
        savedDecisionModel?.applied
          ? savedDecisionModel.action === "rescue"
            ? "drex_rescue"
            : savedDecisionModel.action === "affiliate_suppression"
              ? "affiliate_veto"
              : savedDecisionModel.action === "veto"
                ? "drex_veto"
                : decision.reason
          : decision.reason;

      const client = await pool.connect();

      try {
        await client.query("BEGIN");

        // Replace the existing destination query with fuzzy matching
        const existingDestId = await hunterService.findExistingDestination(
          finalUrl,
          "typosquat",
          client
        );
        isNewDestination = existingDestId === null;

        if (isNewDestination) {
          // New destination we haven't seen before
          const adId = crypto.randomUUID();
          persistedAdId = adId;

          await client.query(
            `INSERT INTO ads
             (id, ad_type, initial_url, final_url, redirect_path, classifier_is_scam, confidence_score, is_scam,
              signal_fullscreen, signal_keyboard_lock, signal_pointer_lock, signal_third_party_hosting, signal_ip_address, signal_page_frozen, signal_worker_bomb)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
            [
              adId,
              "typosquat",
              typosquat,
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

          console.log(`New typosquat record: ${typosquat} -> ${finalUrl}`);
          await logHunterEvent("typosquat", "ad_processed", `New typosquat: ${finalIsScam ? "SCAM" : "clean"}`, {
            domain: typosquat, final_url: finalUrl, is_scam: finalIsScam, confidence: confidenceScore
          });
        } else {
          // We've seen this destination before; update last_seen without
          // downgrading a previously confirmed scam back to clean.
          persistedAdId = existingDestId;
          const updateResult = await client.query(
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
              classifierResult.isScam,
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
            persistedAdId = null;
          }

          console.log(
            `Updated last_seen for existing destination: ${finalUrl}`
          );
        }

        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        console.error(`Database error: ${error}`);
        await logHunterEvent("typosquat", "error", `Database error: ${error}`, { domain: typosquat });
        throw error;
      } finally {
        client.release();
      }

      if (persistedAdId != null) {
        await decisionModelService.updateAdSummary(
          persistedAdId,
          savedDecisionModel
        );
      }

      if (!finalIsScam) {
        maybeEnqueuePushCandidate({
          finalUrl,
          initialUrl: typosquat,
          html,
          signals,
          sourceHunter: "typosquat",
          isScam: finalIsScam,
        });
      }

      // Alerting and adding happen outside the transaction: adding involves
      // browser work that can take minutes and must not hold database locks.
      if (finalIsScam) {
        const cloakerCandidate = hunterService.findCloakerCandidate(
          redirectionPath,
          finalUrl
        );

        // Only send an alert when this is a destination we haven't seen before
        if (isNewDestination) {
          await sendAlert({
            type: "typosquat",
            initialUrl: typosquat,
            finalUrl,
            confidenceScore,
            redirectionPath,
            cloakerCandidate,
            decisionReason: finalDecisionReason,
            decisionModel: savedDecisionModel ?? undefined,
          });
          console.log(`Sent alert for new scam destination: ${finalUrl}`);
          await logHunterEvent("typosquat", "scam_detected", `New scam: ${finalUrl}`, {
            domain: typosquat, final_url: finalUrl, confidence: confidenceScore, cloaker: cloakerCandidate
          });
        }

        if (cloakerCandidate != null) {
          const { attempted, added, strategy } = await trySightingAdd(cloakerCandidate);
          if (added) {
            await sendCloakerAddedAlert(cloakerCandidate, "Typosquat", strategy);
            console.log(
              `Added cloaker to redirect checker: ${cloakerCandidate}`
            );
            await logHunterEvent("typosquat", "added_to_checker", `Added ${cloakerCandidate} to redirect checker`, {
              domain: typosquat, url: cloakerCandidate
            });
          } else if (attempted) {
            console.log(
              `Failed to add cloaker to redirect checker, will retry on a later sighting: ${cloakerCandidate}`
            );
          }
        }
      }

      return true;
    } catch (error) {
      console.error(`Error in typosquat hunter: ${error}`);
      await logHunterEvent("typosquat", "error", `Error: ${error}`, { domain: typosquat });
      return null;
    }
  }
}
