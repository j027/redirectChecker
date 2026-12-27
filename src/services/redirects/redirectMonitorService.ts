import pool from "../../dbPool.js";
import {
  getInPlaceClassifyOptions,
  handleRedirect,
} from "./redirectHandlerService.js";
import { hasStrictRedirectToken } from "../../utils/urlUtils.js";
import { RedirectType } from "../../redirectType.js";
import {
  classificationSummaryForReport,
  reportSite,
} from "../reporting/reportService.js";
import { initTakedownStatusForDestination } from "../takedowns/takedownMonitorService.js";
import { destinationInfraService } from "../takedowns/destinationInfraService.js";
import { scamCampaignService } from "../takedowns/scamCampaignService.js";
import { siblingDiscoveryService } from "../takedowns/siblingDiscoveryService.js";
import { aiClassifierService, ClassificationResult } from "../classification/aiClassifierService.js";
import { DetectedSignals } from "../classification/signalService.js";
import { decideScam, type ScamDecision } from "../classification/scamDecision.js";
import { logRedirectEvent } from "../logging/redirectEventLogger.js";
import { logScamReport } from "../logging/scamReportLogger.js";
import {
  decisionModelService,
  type DecisionModelResult,
} from "../classification/decisionModelService.js";
import { didLeaveStartHost } from "./browserRedirectService.js";

/**
 * Returns true when an existing non-scam destination should be re-classified
 * because its previous check recorded a decision-model error and the decision
 * model service is currently healthy (not in a total outage).
 */
export function shouldRetryDestinationAfterDecisionModelError(
  isScam: boolean | null | undefined,
  decisionModelError: string | null | undefined,
  decisionModelHealthy: boolean = true
): boolean {
  return (
    decisionModelHealthy &&
    isScam === false &&
    typeof decisionModelError === "string" &&
    decisionModelError.trim().length > 0
  );
}

/**
 * Detects a contradictory "clean" verdict where multiple active browser-lock /
 * worker-bomb signals fired (e.g. fullscreen + keyboardLock + pointerLock)
 * without a strong Drex rejection — typically caused by capturing a screenshot
 * mid-transition or while scam overlays are still painting.
 */
export function shouldRetryContradictoryClean(
  isScam: boolean,
  decision: Pick<ScamDecision, "activeSignalCount">,
  decisionModel:
    | Pick<
        DecisionModelResult,
        "action" | "applied" | "targetProbability" | "affiliateProbability"
      >
    | null
    | undefined,
  strictToken: boolean
): boolean {
  if (isScam) {
    return false;
  }
  if (decision.activeSignalCount < 2) {
    return false;
  }
  if (
    decisionModel?.applied === true &&
    decisionModel.action === "affiliate_suppression"
  ) {
    return false;
  }
  if (decisionModel?.applied === true && decisionModel.action === "veto") {
    // Allow a retry if 3+ browser-lock/bomb APIs fired simultaneously (e.g.
    // fullscreen + keyboardLock + pointerLock) on a non-affiliate page, which
    // happens when a screenshot catches a pre-popup intro like a fake BSOD.
    const isLikelyAffiliate =
      decisionModel.affiliateProbability != null &&
      decisionModel.affiliateProbability >= 0.5;
    return strictToken && decision.activeSignalCount >= 3 && !isLikelyAffiliate;
  }
  if (strictToken) {
    return true;
  }
  return (
    decisionModel?.targetProbability == null ||
    decisionModel.targetProbability > 0.1
  );
}

export async function checkRedirects() {
  const client = await pool.connect();
  let redirects;
  try {
    redirects = await client.query("SELECT id, source_url, type FROM redirects WHERE deleted_at IS NULL");
  } catch (e) {
    console.log(e);
    await logRedirectEvent("error", `Failed to query redirects: ${e}`);
    return;
  } finally {
    client.release();
  }

  await logRedirectEvent("check_start", `Starting redirect check cycle for ${redirects.rows.length} redirects`, undefined, {
    redirect_count: redirects.rows.length
  });

  const redirectHandlers: Promise<void>[] = [];

  redirects.rows.forEach((row) => {
    const sourceUrl: string = row.source_url;
    const type = row.type as RedirectType;
    const redirectId = row.id as number;
    redirectHandlers.push(processRedirectEntry(sourceUrl, type, redirectId));
  });

  await Promise.allSettled(redirectHandlers);
  await logRedirectEvent("check_end", `Redirect check cycle complete`, undefined, {
    redirect_count: redirects.rows.length
  });
}

async function processRedirectEntry(
  sourceUrl: string,
  redirectType: RedirectType,
  redirectId: number
): Promise<void> {

  const redirectDestination = await handleRedirect(sourceUrl, redirectType);

  // if we didn't redirect anywhere (or stayed on the cloaker host / chrome-error)
  if (
    redirectDestination == null ||
    !didLeaveStartHost(sourceUrl, redirectDestination)
  ) {
    await logRedirectEvent("no_redirect", `No redirect destination found`, sourceUrl, {
      type: redirectType,
      ...(redirectDestination != null ? { ignored_destination: redirectDestination } : {}),
    });
    return;
  }

  await logRedirectEvent("redirect_followed", `Redirected to ${redirectDestination}`, sourceUrl, {
    destination: redirectDestination, type: redirectType
  });

  const client = await pool.connect();
  try {
    // Start a transaction
    await client.query('BEGIN');

    let canonicalDestination: string;
    // Extract hostname during insertion
    try {
      const urlObj = new URL(redirectDestination);
      // Store just the hostname
      canonicalDestination = urlObj.hostname;
    } catch (e) {
      console.log("Failed to parse URL, falling back to full URL:", e);
      canonicalDestination = redirectDestination;
    }

    // Query using the hostname column. Join the owner so a destination kept
    // alive by a retired (soft-deleted) redirect is reclassified instead of
    // being silently treated as known. Also retry non-scam rows whose previous
    // decision-model check errored (once the decision model is healthy again).
    const result = await client.query(
      `SELECT rd.id, rd.is_scam, rd.decision_model_error, r.deleted_at AS owner_deleted_at
       FROM redirect_destinations rd
       JOIN redirects r ON r.id = rd.redirect_id
       WHERE rd.hostname = $1
       FOR UPDATE OF rd`,
      [canonicalDestination]
    );

    const existingDestination = result.rows[0];
    const ownerRetired =
      existingDestination != null && existingDestination.owner_deleted_at != null;
    const drexRetryNeeded =
      existingDestination != null &&
      !ownerRetired &&
      shouldRetryDestinationAfterDecisionModelError(
        existingDestination.is_scam,
        existingDestination.decision_model_error,
        decisionModelService.isHealthy()
      );
    const shouldReclassify = ownerRetired || drexRetryNeeded;

    if (existingDestination != null && !shouldReclassify) {
      // If found and still owned by an active redirect, update the last seen timestamp
      await client.query(
        "UPDATE redirect_destinations SET last_seen = NOW() WHERE id = $1",
        [existingDestination.id]
      );
      await logRedirectEvent("existing_destination", `Known destination, updated last_seen`, sourceUrl, {
        hostname: canonicalDestination
      });
      // Commit the transaction - we're done
      await client.query('COMMIT');
      return;
    }

    if (ownerRetired) {
      // The owning redirect was retired. Hand the destination to the active
      // redirect that is seeing it now, then reclassify it below.
      await client.query(
        "UPDATE redirect_destinations SET redirect_id = $1 WHERE id = $2",
        [redirectId, existingDestination.id]
      );
      await logRedirectEvent("existing_destination", `Destination transferred from retired redirect`, sourceUrl, {
        hostname: canonicalDestination, redirect_id: redirectId
      });
    } else if (drexRetryNeeded) {
      await logRedirectEvent(
        "existing_destination",
        "Retrying destination after previous decision model error",
        sourceUrl,
        {
          hostname: canonicalDestination,
          previous_error: existingDestination.decision_model_error,
        }
      );
    }

    // Classify the redirect destination. For session/IP-bound landing pages
    // (e.g. Binom lp_key), re-opening the destination on classifierProxy fails
    // IP validation, so classify in-place through the cloaker on the redirect's
    // own proxy with media/fonts blocked.
    const isStrictToken = hasStrictRedirectToken(redirectDestination);
    let effectiveDestination = redirectDestination;

    const runClassification = async (): Promise<{
      result: ClassificationResult;
      destination: string;
    } | "stayed_on_cloaker" | "different_host" | null> => {
      if (isStrictToken) {
        const res = await aiClassifierService.classifyUrl(
          sourceUrl,
          getInPlaceClassifyOptions(redirectType)
        );
        if (res == null) return null;
        if (!didLeaveStartHost(sourceUrl, res.url)) {
          return "stayed_on_cloaker";
        }
        let landedHostname: string | null = null;
        try {
          landedHostname = new URL(res.url).hostname.toLowerCase();
        } catch {}
        const normalizeHost = (host: string) =>
          host.toLowerCase().replace(/^www\./, "");
        if (
          landedHostname == null ||
          normalizeHost(landedHostname) !== normalizeHost(canonicalDestination)
        ) {
          return "different_host";
        }
        return {
          result: res,
          destination: res.url,
        };
      }

      const res = await aiClassifierService.classifyUrl(redirectDestination);
      if (res == null) return null;
      return { result: res, destination: redirectDestination };
    };

    if (isStrictToken) {
      console.log(
        `Strict redirect token detected on ${redirectDestination}; classifying in-place via ${redirectType}`
      );
    }

    let attemptOutcome = await runClassification();
    if (
      attemptOutcome === "stayed_on_cloaker" ||
      attemptOutcome === "different_host"
    ) {
      const reasonMsg =
        attemptOutcome === "stayed_on_cloaker"
          ? "In-place classification stayed on cloaker host"
          : "In-place classification landed on a different host than expected";
      console.warn(
        `${reasonMsg} for ${sourceUrl} (expected ${canonicalDestination}); rolling back so next cycle retries`
      );
      await logRedirectEvent("error", reasonMsg, sourceUrl, {
        destination: redirectDestination,
        expected_host: canonicalDestination,
      });
      await client.query("ROLLBACK");
      return;
    }

    if (attemptOutcome == null) {
      console.log("Could not get a classification result - giving up");
      await logRedirectEvent("error", `Classification failed`, sourceUrl, {
        destination: effectiveDestination
      });
      await client.query('ROLLBACK'); // Roll back transaction
      return;
    }

    let classificationResult: ClassificationResult = attemptOutcome.result;
    effectiveDestination = attemptOutcome.destination;

    const evaluateResult = (res: ClassificationResult) => {
      const dec = decideScam(res.isScam, res.confidenceScore, res.signals);
      const scam = res.decisionModel?.finalIsScam ?? dec.isScam;
      return { dec, scam };
    };

    let { dec: decision, scam: isScam } = evaluateResult(classificationResult);

    // If multiple active browser-lock signals fired (e.g. fullscreen +
    // keyboardLock + pointerLock) but the frame scored clean, retry once
    // before committing — and roll back if the contradiction persists so a
    // half-rendered scam screenshot never poisons the hostname permanently.
    if (
      shouldRetryContradictoryClean(
        isScam,
        decision,
        classificationResult.decisionModel,
        isStrictToken
      )
    ) {
      console.warn(
        `Contradictory clean verdict on ${effectiveDestination} (${decision.activeSignalCount} active signals, dm_prob=${classificationResult.decisionModel?.targetProbability ?? "null"}); retrying classification once`
      );
      const retryOutcome = await runClassification();
      if (
        retryOutcome != null &&
        retryOutcome !== "stayed_on_cloaker" &&
        retryOutcome !== "different_host"
      ) {
        const retryEval = evaluateResult(retryOutcome.result);
        classificationResult = retryOutcome.result;
        effectiveDestination = retryOutcome.destination;
        decision = retryEval.dec;
        isScam = retryEval.scam;
      }
      if (
        shouldRetryContradictoryClean(
          isScam,
          decision,
          classificationResult.decisionModel,
          isStrictToken
        )
      ) {
        console.warn(
          `Contradictory clean verdict persisted on ${effectiveDestination} after retry (${decision.activeSignalCount} active signals); rolling back so next cycle retries instead of caching clean`
        );
        await logRedirectEvent(
          "error",
          `Contradictory clean verdict with ${decision.activeSignalCount} active browser-lock signals; rolled back for retry`,
          sourceUrl,
          {
            destination: effectiveDestination,
            active_signal_count: decision.activeSignalCount,
            confidence: classificationResult.confidenceScore,
            decision_model_target_probability:
              classificationResult.decisionModel?.targetProbability ?? null,
          }
        );
        await client.query("ROLLBACK");
        return;
      }
    }

    // Apply confidence threshold + signal check for effective scam decision
    const classifierIsScam = classificationResult.isScam;
    const confidenceScore = classificationResult.confidenceScore;
    const signals = classificationResult.signals;
    const decisionReason = classificationResult.decisionModel?.applied
      ? classificationResult.decisionModel.action === "rescue"
        ? "drex_rescue"
        : classificationResult.decisionModel.action === "affiliate_suppression"
          ? "affiliate_veto"
          : classificationResult.decisionModel.action === "veto"
            ? "drex_veto"
            : decision.reason
      : decision.reason;

    await logRedirectEvent("classification", `Classified ${effectiveDestination}: ${isScam ? "SCAM" : "clean"}`, sourceUrl, {
      destination: effectiveDestination,
      classifier_is_scam: classifierIsScam,
      confidence: confidenceScore,
      has_signal: decision.hasSignal,
      has_strong_signals: decision.hasStrongSignals,
      active_signal_count: decision.activeSignalCount,
      decision_reason: decisionReason,
      effective_is_scam: isScam,
      decision_model_target_probability:
        classificationResult.decisionModel?.targetProbability ?? null,
      decision_model_affiliate_probability:
        classificationResult.decisionModel?.affiliateProbability ?? null,
      decision_model_action: classificationResult.decisionModel?.action ?? null,
      decision_model_applied: classificationResult.decisionModel?.applied ?? null,
      decision_model_model: classificationResult.decisionModel?.model ?? null,
      decision_model_error: classificationResult.decisionModel?.error ?? null
    });

    if (shouldReclassify) {
      // Update the existing row with the fresh classification
      await client.query(
        `UPDATE redirect_destinations SET
           destination_url = $2,
           last_seen = NOW(),
           is_scam = $3,
           classifier_is_scam = $4,
           confidence_score = $5,
           signal_fullscreen = $6,
           signal_keyboard_lock = $7,
           signal_pointer_lock = $8,
           signal_third_party_hosting = $9,
           signal_ip_address = $10,
           signal_page_frozen = $11,
           signal_worker_bomb = $12
         WHERE id = $1`,
        [
          existingDestination.id,
          effectiveDestination,
          isScam,
          classifierIsScam,
          confidenceScore,
          signals.fullscreenRequested,
          signals.keyboardLockRequested,
          signals.pointerLockRequested,
          signals.isThirdPartyHosting,
          signals.isIpAddress,
          signals.pageLoadFrozen,
          signals.workerBombDetected
        ]
      );

      await initTakedownStatusForDestination(existingDestination.id, isScam, client);

      await logRedirectEvent(
        "new_destination",
        ownerRetired
          ? `Destination reactivated: ${effectiveDestination} (${isScam ? "SCAM" : "clean"})`
          : `Destination reclassified after decision model error: ${effectiveDestination} (${isScam ? "SCAM" : "clean"})`,
        sourceUrl,
        {
          destination: effectiveDestination,
          hostname: canonicalDestination,
          is_scam: isScam,
          confidence: confidenceScore,
          retry_reason: ownerRetired ? "owner_retired" : "decision_model_error",
        }
      );

      if (isScam) {
        await reportScamDestination(
          effectiveDestination,
          sourceUrl,
          classificationResult,
          signals,
          confidenceScore,
          existingDestination.id
        );
      }

      await client.query('COMMIT');
      await decisionModelService.updateRedirectDestinationSummary(
        existingDestination.id,
        classificationResult.decisionModel ?? null
      );
      if (isScam) {
        void destinationInfraService.captureSnapshotForDestination(
          existingDestination.id,
          effectiveDestination,
          "discovery"
        );
        void scamCampaignService.recordScamFingerprintAndCluster({
          redirectDestinationId: existingDestination.id,
          url: effectiveDestination,
          html: classificationResult.html,
          screenshot: classificationResult.screenshot,
          visibleText: classificationResult.visibleText,
          telHrefs: classificationResult.telHrefs,
        });
        void siblingDiscoveryService.enqueueFromScamHtml({
          redirectId,
          destinationId: existingDestination.id,
          url: effectiveDestination,
          html: classificationResult.html,
        });
      }
      return;
    }

    // Now we insert, still within the same transaction. ON CONFLICT keeps the
    // SELECT-then-INSERT atomic: concurrent checks redirecting to the same
    // hostname would otherwise both miss the SELECT and one would fail the
    // unique_hostname constraint.
    const insertResult = await client.query(
      `INSERT INTO redirect_destinations 
       (redirect_id, destination_url, hostname, is_scam, classifier_is_scam, confidence_score,
        signal_fullscreen, signal_keyboard_lock, signal_pointer_lock, 
        signal_third_party_hosting, signal_ip_address, signal_page_frozen, signal_worker_bomb) 
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
       ON CONFLICT (hostname) DO UPDATE SET last_seen = NOW()
       RETURNING id, (xmax = 0) AS inserted`,
      [
        redirectId, 
        effectiveDestination, 
        canonicalDestination, 
        isScam,
        classifierIsScam,
        confidenceScore,
        signals.fullscreenRequested,
        signals.keyboardLockRequested,
        signals.pointerLockRequested,
        signals.isThirdPartyHosting,
        signals.isIpAddress,
        signals.pageLoadFrozen,
        signals.workerBombDetected
      ]
    );

    if (insertResult.rows[0].inserted !== true) {
      // Another transaction inserted this hostname first; its cycle owns the
      // takedown init and any reporting.
      await logRedirectEvent("existing_destination", `Known destination, updated last_seen`, sourceUrl, {
        hostname: canonicalDestination
      });
      await client.query('COMMIT');
      return;
    }

    // Initialize security status for this new destination
    const destinationId = insertResult.rows[0].id;
    await initTakedownStatusForDestination(destinationId, isScam, client);

    await logRedirectEvent("new_destination", `New destination: ${effectiveDestination} (${isScam ? "SCAM" : "clean"})`, sourceUrl, {
      destination: effectiveDestination, hostname: canonicalDestination, is_scam: isScam, confidence: confidenceScore
    });

    // If it's a scam site, report it with the screenshot and HTML
    if (isScam) {
      await reportScamDestination(
        effectiveDestination,
        sourceUrl,
        classificationResult,
        signals,
        confidenceScore,
        destinationId
      );
    }
    
    // Commit the transaction
    await client.query('COMMIT');
    await decisionModelService.updateRedirectDestinationSummary(
      destinationId,
      classificationResult.decisionModel ?? null
    );
    if (isScam) {
      void destinationInfraService.captureSnapshotForDestination(
        destinationId,
        effectiveDestination,
        "discovery"
      );
      void scamCampaignService.recordScamFingerprintAndCluster({
        redirectDestinationId: destinationId,
        url: effectiveDestination,
        html: classificationResult.html,
        screenshot: classificationResult.screenshot,
        visibleText: classificationResult.visibleText,
        telHrefs: classificationResult.telHrefs,
      });
      void siblingDiscoveryService.enqueueFromScamHtml({
        redirectId,
        destinationId,
        url: effectiveDestination,
        html: classificationResult.html,
      });
    }
  } catch (error) {
    // If an error occurs, roll back the transaction
    await client.query('ROLLBACK');
    console.log("Error updating redirect_history:", error);
    await logRedirectEvent("error", `Error processing redirect: ${error}`, sourceUrl, {
      destination: redirectDestination
    });
  } finally {
    client.release();
  }
}

async function reportScamDestination(
  destinationUrl: string,
  sourceUrl: string,
  classificationResult: ClassificationResult,
  signals: DetectedSignals,
  confidenceScore: number,
  redirectDestinationId: number
): Promise<void> {
  await logScamReport(destinationUrl, "redirect");
  await logRedirectEvent("scam_found", `Scam detected: ${destinationUrl}`, sourceUrl, {
    destination: destinationUrl, confidence: confidenceScore
  });
  await reportSite(
    destinationUrl,
    sourceUrl,
    classificationResult.screenshot,
    classificationResult.html,
    {
      signals,
      confidenceScore,
      classification: classificationSummaryForReport(classificationResult),
      redirectDestinationId,
    }
  );
}
