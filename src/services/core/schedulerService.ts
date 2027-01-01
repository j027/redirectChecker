import { checkRedirects } from "../redirects/redirectMonitorService.js";
import { monitorTakedownStatus } from "../takedowns/takedownMonitorService.js";
import { searchAdHunter, typosquatHunter, pornhubAdHunter, adSpyGlassHunter, exoclickHunter, trafficStarsHunter, clickadillaHunter, hilltopAdsHunter, adsenseHunter, taboolaHunter, webPushHunter, hunterService } from "../hunters/hunterService.js";
import { webPushInboxService } from "../hunters/webPushInboxService.js";
import { pruneOldRedirects } from "../redirects/redirectPruningService.js";
import { browserRedirectService } from "../redirects/browserRedirectService.js";
import { browserReportService } from "../reporting/browserReportService.js";
import { chromeUnsafeSiteReportService } from "../reporting/chromeUnsafeSiteReportService.js";
import { logHunterEvent, pruneHunterEvents, HunterType } from "../logging/hunterEventLogger.js";
import { pruneRedirectEvents } from "../logging/redirectEventLogger.js";
import { logProxyEvent, pruneProxyEvents } from "../logging/proxyEventLogger.js";
import { syncHashLists } from "../takedowns/safeBrowsingV5Service.js";
import { retryFailedMsrcReports } from "../reporting/msrcReportService.js";
import { abandonStaleReports } from "../reporting/reportLogService.js";
import {
  backfillAllReportFollowups,
  pollDueReportFollowups,
} from "../followups/reportFollowupService.js";
import { autoReviewPendingNetcraftIssues } from "../followups/netcraftIssueAutoReviewer.js";
import { syncOpenSubmittedNetcraftIssues } from "../followups/netcraftIssueService.js";
import { readConfig, resolveSiblingDiscoveryConfig, HUNTER_NAMES, HunterName, type HunterPacingConfig } from "../../config.js";
import { siblingDiscoveryService } from "../takedowns/siblingDiscoveryService.js";
import { runHuntWithTimeout } from "../../utils/huntLifecycle.js";
import {
  computeNextHunterDelay,
  DEFAULT_REDIRECT_PACING,
  getHunterPacingWindow,
  isPopunderHunter,
  selectCycleHunters,
  type HunterPacingMode,
} from "../../utils/hunterSchedule.js";
import { fetch, ProxyAgent } from "undici";

let checkInterval: NodeJS.Timeout | null = null;
let takedownInterval: NodeJS.Timeout | null = null;
let adHunterInterval: NodeJS.Timeout | null = null;
let pruningInterval: NodeJS.Timeout | null = null;
let reportFollowupInterval: NodeJS.Timeout | null = null;
let hashListSyncInterval: NodeJS.Timeout | null = null;
let eventLogPrunerTimeout: NodeJS.Timeout | null = null;
let msrcRetryTimeout: NodeJS.Timeout | null = null;
let siblingDiscoveryTimeout: NodeJS.Timeout | null = null;

let redirectCheckerAbortController: AbortController | null = null;
let adHunterAbortController: AbortController | null = null;
let takedownMonitorAbortController: AbortController | null = null;

let isRunning = {
  redirectChecker: false,
  takedownMonitor: false,
  adHunter: false,
  redirectPruner: false,
  reportFollowups: false,
  hashListSync: false,
  msrcRetrySweep: false,
  siblingDiscovery: false,
};

export interface AdHunterPacingStatus {
  running: boolean;
  mode: HunterPacingMode;
  timeZone: string;
  minDelaySec: number;
  maxDelaySec: number;
  lastDelaySec: number | null;
  nextRunAt: Date | null;
}

let lastHunterPacingConfig: HunterPacingConfig | undefined;
let lastHunterPacingMode: HunterPacingMode | null = null;
let lastAdHunterDelaySec: number | null = null;
let nextAdHunterRunAt: Date | null = null;

let lastRedirectPacingConfig: HunterPacingConfig | undefined;
let lastRedirectCheckDelaySec: number | null = null;
let nextRedirectCheckRunAt: Date | null = null;

export function getAdHunterPacingStatus(now: Date = new Date()): AdHunterPacingStatus {
  const window = getHunterPacingWindow(lastHunterPacingConfig, now);
  return {
    running: isRunning.adHunter,
    mode: window.mode,
    timeZone: window.timeZone,
    minDelaySec: window.minDelaySec,
    maxDelaySec: window.maxDelaySec,
    lastDelaySec: lastAdHunterDelaySec,
    nextRunAt: isRunning.adHunter ? nextAdHunterRunAt : null,
  };
}

export function getRedirectCheckerPacingStatus(
  now: Date = new Date()
): AdHunterPacingStatus {
  const window = getHunterPacingWindow(
    lastRedirectPacingConfig,
    now,
    DEFAULT_REDIRECT_PACING
  );
  return {
    running: isRunning.redirectChecker,
    mode: window.mode,
    timeZone: window.timeZone,
    minDelaySec: window.minDelaySec,
    maxDelaySec: window.maxDelaySec,
    lastDelaySec: lastRedirectCheckDelaySec,
    nextRunAt: isRunning.redirectChecker ? nextRedirectCheckRunAt : null,
  };
}

/** Returns a random delay between min and max milliseconds */
function randomDelay(minMs: number, maxMs: number): Promise<void> {
  const delay = Math.floor(Math.random() * (maxMs - minMs + 1)) + minMs;
  return new Promise(resolve => setTimeout(resolve, delay));
}

/** Logs the current IP seen through the hunter proxy */
async function logHunterProxyIp(): Promise<void> {
  try {
    const config = await readConfig();
    const response = await fetch("https://api.ipify.org?format=json", {
      dispatcher: new ProxyAgent(config.hunterProxy),
      signal: AbortSignal.timeout(60000),
    });

    const data = (await response.json()) as { ip?: string };
    if (!data.ip) {
      console.error("Failed to log hunter proxy IP");
      await logProxyEvent("error", "Failed to reach hunter proxy during IP check");
      return;
    }

    console.log(`Hunter proxy IP: ${data.ip}`);
    await logProxyEvent("ip_check", `Hunter proxy IP: ${data.ip}`, { ipAddress: data.ip });
  } catch (error) {
    console.error(`Failed to log hunter proxy IP: ${error}`);
    await logProxyEvent("error", `Failed to reach hunter proxy during IP check`);
  }
}

/** Triggers hunter proxy IP rotation if a rotation URL is configured */
async function rotateHunterProxyIp(reason: string): Promise<void> {
  // Let any in-flight Safe Browsing report or Web Push subscription visit finish
  // before the proxy rotates, otherwise requests are cut mid-flight.
  await Promise.all([
    browserReportService.pauseForRotation(),
    chromeUnsafeSiteReportService.pauseForRotation(),
    webPushInboxService.pauseForRotation(),
  ]);

  let rotated = false;
  try {
    const config = await readConfig();
    if (!config.hunterProxyRotationUrl) return;

    const response = await fetch(config.hunterProxyRotationUrl, {
      signal: AbortSignal.timeout(300000),
    });
    rotated = response.ok;
    console.log(`Hunter proxy rotation triggered: ${response.status}`);
    await logProxyEvent("rotation", `Proxy rotation triggered (${reason})`, {
      statusCode: response.status,
    });
  } catch (error) {
    console.error(`Failed to rotate hunter proxy IP: ${error}`);
    await logProxyEvent("error", `Proxy rotation failed: ${error instanceof Error ? error.message : String(error)}`);
  } finally {
    browserReportService.resume({ rotated });
    chromeUnsafeSiteReportService.resume();
    webPushInboxService.resume();
  }
}

function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  operationName: string
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<T>((_, reject) => {
      timer = setTimeout(() => {
        reject(
          new Error(`Operation ${operationName} timed out after ${timeoutMs}ms`)
        );
      }, timeoutMs);
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

function isAbortError(error: unknown): boolean {
  return error instanceof Error && error.name === "AbortError";
}

function withAbort<T>(
  promise: Promise<T>,
  signal?: AbortSignal
): Promise<T> {
  return Promise.race([
    promise,
    new Promise<T>((_, reject) => {
      signal?.addEventListener("abort", () => {
        reject(new Error("AbortError"));
      });
    }),
  ]);
}

export function startRedirectChecker() {
  isRunning.redirectChecker = true;
  redirectCheckerAbortController = new AbortController();

  let isRedirectCheckInProgress = false;

  async function runRedirectCheck() {
    if (!isRunning.redirectChecker) {
      console.log("Redirect checker no longer running, stopping scheduler");
      return;
    }

    // Wait if previous cycle is still running
    if (isRedirectCheckInProgress) {
      console.log("Previous redirect check cycle still in progress, waiting...");
      checkInterval = setTimeout(runRedirectCheck, 10 * 1000);
      return;
    }

    isRedirectCheckInProgress = true;
    const cycleStartTime = Date.now();

    // Each cycle gets its own controller so a cycle timeout can abort that
    // cycle's operations without poisoning the long-lived service controller.
    const cycleAbortController = new AbortController();
    const serviceStopSignal = redirectCheckerAbortController?.signal;
    const onServiceStop = () => cycleAbortController.abort();
    serviceStopSignal?.addEventListener("abort", onServiceStop, { once: true });

    try {
      if (serviceStopSignal?.aborted) {
        cycleAbortController.abort();
      }
      cycleAbortController.signal.throwIfAborted();
      nextRedirectCheckRunAt = null;

      try {
        const cfg = await readConfig();
        lastRedirectPacingConfig = cfg.redirectPacing;
      } catch (error) {
        console.warn("Could not read redirectPacing config before cycle, using previous/defaults:", error);
      }

      if (!isRunning.redirectChecker) {
        console.log("Redirect checking was cancelled");
        return;
      }

      const REDIRECT_CHECK_TIMEOUT_MS = 180000; // 3 minutes
      await withTimeout(
        browserRedirectService.runWithCycleBrowser(() => checkRedirects()),
        REDIRECT_CHECK_TIMEOUT_MS,
        "Redirect check cycle"
      );

      const cycleDurationMs = Date.now() - cycleStartTime;
      console.log(`Completed redirect check cycle in ${(cycleDurationMs / 1000).toFixed(1)}s`);
    } catch (error) {
      const cycleDurationMs = Date.now() - cycleStartTime;
      if (isAbortError(error) && !isRunning.redirectChecker) {
        console.log("Redirect checking was cancelled");
        return; // finally won't schedule because the service is stopped
      }
      console.error(`Error checking redirects after ${(cycleDurationMs / 1000).toFixed(1)}s:`, error);
    } finally {
      serviceStopSignal?.removeEventListener("abort", onServiceStop);
      isRedirectCheckInProgress = false;
      // ALWAYS schedule the next run, regardless of success or failure
      if (isRunning.redirectChecker) {
        try {
          const cfg = await readConfig();
          lastRedirectPacingConfig = cfg.redirectPacing;
        } catch (error) {
          console.warn("Could not read redirectPacing config after cycle, using previous/defaults:", error);
        }

        const next = computeNextHunterDelay(
          lastRedirectPacingConfig,
          new Date(),
          Math.random,
          DEFAULT_REDIRECT_PACING
        );
        lastRedirectCheckDelaySec = next.delaySec;
        nextRedirectCheckRunAt = new Date(Date.now() + next.delayMs);

        console.log(
          `Scheduling next redirect check in ${next.delaySec}s ` +
          `(${next.window.mode}${next.clampedToPeakOpen ? ", clamped to peak open" : ""})`
        );
        checkInterval = setTimeout(runRedirectCheck, next.delayMs);
      } else {
        nextRedirectCheckRunAt = null;
        console.log("Redirect checker marked as stopped, not scheduling next run");
      }
    }
  }

  // Start the first check immediately
  console.log("Running initial redirect check cycle");
  runRedirectCheck();
}

export function stopRedirectChecker() {
  isRunning.redirectChecker = false;
  nextRedirectCheckRunAt = null;

  // Abort current operations immediately
  if (redirectCheckerAbortController) {
    redirectCheckerAbortController.abort();
    redirectCheckerAbortController = null;
  }

  if (checkInterval) {
    clearTimeout(checkInterval);
    checkInterval = null;
  }
}

export function startTakedownMonitor(): void {
  isRunning.takedownMonitor = true;
  takedownMonitorAbortController = new AbortController();

  async function runTakedownMonitor() {
    if (!isRunning.takedownMonitor) return;

    try {
      await withAbort(monitorTakedownStatus(), takedownMonitorAbortController?.signal);
    } catch (error) {
      console.error("Error during takedown monitoring:", error);
    }

    if (!isRunning.takedownMonitor) return;

    // Schedule next run only after this one completes
    takedownInterval = setTimeout(runTakedownMonitor, 60 * 1000);
  }

  // Start the first monitoring immediately
  runTakedownMonitor();
}

export function stopTakedownMonitor(): void {
  isRunning.takedownMonitor = false;
  if (takedownInterval) {
    clearTimeout(takedownInterval);
    takedownInterval = null;
  }
  if (takedownMonitorAbortController) {
    takedownMonitorAbortController.abort();
    takedownMonitorAbortController = null;
  }
}

export function startReportFollowupMonitor(): void {
  if (isRunning.reportFollowups) return;
  isRunning.reportFollowups = true;
  let backfilled = false;
  let lastIssueSyncMs = 0;
  const ISSUE_SYNC_INTERVAL_MS = 15 * 60 * 1000;

  async function runReportFollowupMonitor() {
    if (!isRunning.reportFollowups) return;

    try {
      if (!backfilled) {
        const counts = await backfillAllReportFollowups(7);
        for (const [channel, count] of Object.entries(counts)) {
          if (count > 0) {
            console.log(
              `[report-followup] Backfilled ${count} ${channel} follow-up(s)`
            );
          }
        }
        backfilled = true;
      }

      await pollDueReportFollowups();

      const reviewSummary = await autoReviewPendingNetcraftIssues();
      if (reviewSummary.reviewed > 0 || reviewSummary.transientErrors > 0) {
        console.log(
          `[netcraft-auto-review] reviewed=${reviewSummary.reviewed} submitted=${reviewSummary.submitted} rejected=${reviewSummary.rejected} manual=${reviewSummary.deferredManual} errors=${reviewSummary.transientErrors} cost=$${reviewSummary.totalCostUsd.toFixed(5)}${reviewSummary.stoppedOnRateLimit ? " [rate-limited]" : ""}`
        );
      }

      const nowMs = Date.now();
      if (nowMs - lastIssueSyncMs >= ISSUE_SYNC_INTERVAL_MS) {
        lastIssueSyncMs = nowMs;
        try {
          const syncSummary = await syncOpenSubmittedNetcraftIssues({
            limit: 25,
            delayMs: 300,
            minAgeMinutes: 5,
            recheckMinutes: 30,
          });
          if (
            syncSummary.resolved > 0 ||
            syncSummary.declined > 0 ||
            syncSummary.errors > 0 ||
            syncSummary.stoppedOnRateLimit
          ) {
            console.log(
              `[netcraft-issue-sync] checked=${syncSummary.checked} open=${syncSummary.stillOpen} overturned=${syncSummary.resolved} declined=${syncSummary.declined} errors=${syncSummary.errors}${syncSummary.stoppedOnRateLimit ? " [rate-limited]" : ""}`
            );
          }
        } catch (syncError) {
          console.error("[netcraft-issue-sync] Error:", syncError);
        }
      }
    } catch (error) {
      console.error("[report-followup] Scheduler error:", error);
    }

    if (isRunning.reportFollowups) {
      reportFollowupInterval = setTimeout(runReportFollowupMonitor, 60 * 1000);
    }
  }

  runReportFollowupMonitor();
}

export function stopReportFollowupMonitor(): void {
  isRunning.reportFollowups = false;
  if (reportFollowupInterval) {
    clearTimeout(reportFollowupInterval);
    reportFollowupInterval = null;
  }
}

export function startAdHunter(enabledHunters: HunterName[] = [...HUNTER_NAMES]): void {
  if (isRunning.adHunter) return;
  isRunning.adHunter = true;
  adHunterAbortController = new AbortController();
  const enabledPopunderOrder = HUNTER_NAMES.filter(
    (name) => enabledHunters.includes(name) && isPopunderHunter(name)
  );
  const rotationSuffix =
    enabledPopunderOrder.length > 1
      ? ` | popunder slot rotation: ${enabledPopunderOrder.join(" -> ")}`
      : "";
  console.log(
    `Starting ad hunter service (enabled: ${enabledHunters.join(", ") || "none"}${rotationSuffix})`
  );

  if (enabledHunters.includes("webpush")) {
    webPushInboxService.start().catch((err) => {
      console.error("[webpush] Failed to start persistent FCM inbox:", err);
    });
  }

  let isHuntingInProgress = false;
  let popunderRotationIndex = 0;
  const activeHunts = new Set<Promise<unknown>>();

  const hunterClosers: Partial<
    Record<HunterName, { name: string; close: () => Promise<void> }>
  > = {
    search: { name: "SearchAdHunter", close: () => searchAdHunter.close() },
    typosquat: { name: "TyposquatHunter", close: () => typosquatHunter.close() },
    pornhub: { name: "PornhubAdHunter", close: () => pornhubAdHunter.close() },
    adspyglass: { name: "AdSpyGlassHunter", close: () => adSpyGlassHunter.close() },
    exoclick: { name: "ExoClickHunter", close: () => exoclickHunter.close() },
    trafficstars: { name: "TrafficStarsHunter", close: () => trafficStarsHunter.close() },
    clickadilla: { name: "ClickAdillaHunter", close: () => clickadillaHunter.close() },
    hilltopads: { name: "HilltopAdsHunter", close: () => hilltopAdsHunter.close() },
    adsense: { name: "AdsenseHunter", close: () => adsenseHunter.close() },
    taboola: { name: "TaboolaHunter", close: () => taboolaHunter.close() },
    webpush: { name: "WebPushHunter", close: () => webPushHunter.close() },
  };

  /**
   * Closes the browsers used by a timed-out hunt. Closing the browser aborts
   * pending page operations, which lets the original hunt promise reject and
   * settle instead of continuing in the background.
   */
  async function cancelHunt(hunterName: HunterName): Promise<void> {
    const cancellations: Promise<void>[] = [hunterService.cancel()];

    switch (hunterName) {
      case "search":
        cancellations.push(searchAdHunter.cancel());
        break;
      case "typosquat":
        cancellations.push(typosquatHunter.cancel());
        break;
      case "pornhub":
        cancellations.push(pornhubAdHunter.cancel());
        break;
      case "adspyglass":
        cancellations.push(adSpyGlassHunter.cancel());
        break;
      case "exoclick":
        cancellations.push(exoclickHunter.cancel());
        break;
      case "trafficstars":
        cancellations.push(trafficStarsHunter.cancel());
        break;
      case "clickadilla":
        cancellations.push(clickadillaHunter.cancel());
        break;
      case "hilltopads":
        cancellations.push(hilltopAdsHunter.cancel());
        break;
      case "adsense":
        cancellations.push(adsenseHunter.cancel());
        break;
      case "taboola":
        cancellations.push(taboolaHunter.cancel());
        break;
      case "webpush":
        cancellations.push(webPushHunter.cancel());
        break;
    }

    await Promise.allSettled(cancellations);
  }

  /**
   * Safety net after all hunts have settled: ensures no hunter or processor
   * Chrome instance remains open while waiting for the next cycle.
   */
  async function closeAllHunterBrowsers(): Promise<void> {
    if (activeHunts.size > 0) {
      console.warn(
        `Skipping browser cleanup while ${activeHunts.size} hunt(s) are still active`
      );
      return;
    }

    try {
      await hunterService.closeProcessorBrowser();
    } catch (error) {
      console.error("Error closing shared hunter processor browser:", error);
    }

    for (const hunterName of enabledHunters) {
      const entry = hunterClosers[hunterName];
      if (entry == null) {
        continue;
      }

      try {
        await entry.close();
      } catch (error) {
        console.error(`Error closing ${entry.name} browser:`, error);
      }
    }
  }

  async function runAdHunter() {
    // Double-check that we're still supposed to be running
    if (!isRunning.adHunter) {
      console.log("Ad hunter no longer running, stopping scheduler");
      return;
    }

    // Wait if previous cycle is still running
    if (isHuntingInProgress) {
      console.log("Previous hunt cycle still in progress, waiting...");
      adHunterInterval = setTimeout(runAdHunter, 10 * 1000);
      return;
    }

    // A timed-out hunt may still be settling after cancellation. Do not start
    // another cycle on top of it.
    if (activeHunts.size > 0) {
      console.log(
        `Waiting for ${activeHunts.size} previous hunt(s) to settle before starting another cycle...`
      );
      adHunterInterval = setTimeout(runAdHunter, 10 * 1000);
      return;
    }

    isHuntingInProgress = true;

    try {
      adHunterAbortController?.signal.throwIfAborted();
      nextAdHunterRunAt = null;

      try {
        const cfg = await readConfig();
        lastHunterPacingConfig = cfg.hunterPacing;
      } catch (error) {
        console.warn("Could not read hunterPacing config before cycle, using previous/defaults:", error);
      }

      // Run hunt operations sequentially with staggered delays (2-8s between each)
      // This looks more realistic than parallel requests from the same IP.
      // Enabled popunder hunters share one slot and rotate round-robin per cycle.
      const allHunters: {
        hunterName: HunterName;
        name: string;
        type: HunterType;
        fn: () => Promise<unknown>;
        cancel: () => Promise<void>;
        timeoutMs?: number;
      }[] = [
        { hunterName: "search" as const, name: "Search ad hunting", type: "search" as const, fn: () => searchAdHunter.huntSearchAds(), cancel: () => cancelHunt("search") },
        { hunterName: "typosquat" as const, name: "Typosquat hunting", type: "typosquat" as const, fn: () => typosquatHunter.huntTyposquat(), cancel: () => cancelHunt("typosquat"), timeoutMs: 300000 },
        { hunterName: "pornhub" as const, name: "Pornhub ad hunting", type: "pornhub" as const, fn: () => pornhubAdHunter.huntPornhubAds(), cancel: () => cancelHunt("pornhub") },
        { hunterName: "adspyglass" as const, name: "AdSpyGlass ad hunting", type: "adspyglass" as const, fn: () => adSpyGlassHunter.huntAdSpyGlassAds(), cancel: () => cancelHunt("adspyglass"), timeoutMs: 180000 },
        { hunterName: "exoclick" as const, name: "ExoClick ad hunting", type: "exoclick" as const, fn: () => exoclickHunter.huntExoClickAds(), cancel: () => cancelHunt("exoclick"), timeoutMs: 180000 },
        { hunterName: "trafficstars" as const, name: "TrafficStars ad hunting", type: "trafficstars" as const, fn: () => trafficStarsHunter.huntTrafficStarsAds(), cancel: () => cancelHunt("trafficstars"), timeoutMs: 180000 },
        { hunterName: "clickadilla" as const, name: "ClickAdilla ad hunting", type: "clickadilla" as const, fn: () => clickadillaHunter.huntClickAdillaAds(), cancel: () => cancelHunt("clickadilla"), timeoutMs: 180000 },
        { hunterName: "hilltopads" as const, name: "HilltopAds ad hunting", type: "hilltopads" as const, fn: () => hilltopAdsHunter.huntHilltopAdsAds(), cancel: () => cancelHunt("hilltopads"), timeoutMs: 180000 },
        { hunterName: "adsense" as const, name: "AdSense ad hunting", type: "adsense" as const, fn: () => adsenseHunter.huntAdsenseAds(), cancel: () => cancelHunt("adsense"), timeoutMs: 150000 },
        { hunterName: "taboola" as const, name: "Taboola ad hunting", type: "taboola" as const, fn: () => taboolaHunter.huntTaboolaAds(), cancel: () => cancelHunt("taboola"), timeoutMs: 180000 },
        { hunterName: "webpush" as const, name: "Web Push hunting", type: "webpush" as const, fn: () => webPushHunter.huntWebPush(), cancel: () => cancelHunt("webpush"), timeoutMs: 180000 },
      ];
      const {
        hunters,
        selectedPopunder,
        nextPopunderRotationIndex,
      } = selectCycleHunters(allHunters, enabledHunters, popunderRotationIndex);
      popunderRotationIndex = nextPopunderRotationIndex;

      const cycleWindow = getHunterPacingWindow(lastHunterPacingConfig);
      await logHunterEvent("scheduler", "cycle_start", "Starting hunting cycle", {
        enabled_hunters: enabledHunters,
        scheduled_hunters: hunters.map((h) => h.hunterName),
        popunder_hunter: selectedPopunder,
        pacing_mode: cycleWindow.mode,
      });

      console.log(
        `Starting hunting cycle... (${hunters.map((h) => h.hunterName).join(", ") || "none"})`
      );

      const TIMEOUT_MS = 120000; // 2 minutes
      const cycleStartTime = Date.now();

      // Log current hunter proxy IP at the start of each cycle
      await logHunterProxyIp();

      for (let i = 0; i < hunters.length; i++) {
        const hunter = hunters[i];

        try {
          adHunterAbortController?.signal.throwIfAborted();

          const huntPromise = Promise.resolve().then(() => hunter.fn());
          activeHunts.add(huntPromise);
          const removeHunt = () => activeHunts.delete(huntPromise);
          huntPromise.then(removeHunt, removeHunt);

          const hunterStartTime = Date.now();
          await runHuntWithTimeout(() => huntPromise, {
            name: hunter.name,
            timeoutMs: hunter.timeoutMs ?? TIMEOUT_MS,
            cancel: hunter.cancel,
          });
          console.log(
            `Completed ${hunter.name} in ${((Date.now() - hunterStartTime) / 1000).toFixed(1)}s`
          );
        } catch (error) {
          if (isAbortError(error) && !isRunning.adHunter) throw error;
          console.error(`Error during ${hunter.name}: ${(error as Error).message}`);
          await logHunterEvent(hunter.type, "error", `Hunt failed: ${(error as Error).message}`);

          // A cancellation that never settled means the abandoned hunt is
          // still using a browser. Do not start another hunter on top of it.
          if (activeHunts.size > 0) {
            console.error(
              "A hunt is still active after cancellation; stopping this cycle before starting the next hunter"
            );
            break;
          }
        } finally {
          // Tear down the shared processor browser right after each hunter turn
          // so at most one hunter browser exists at any time.
          if (activeHunts.size === 0) {
            await hunterService.closeProcessorBrowser().catch((err) => {
              console.error("Error closing shared hunter processor browser:", err);
            });
          }
        }

        // Stagger between hunters (skip delay after the last one)
        if (i < hunters.length - 1) {
          await randomDelay(2000, 8000);
        }
      }

      const cycleDurationMs = Date.now() - cycleStartTime;
      console.log("Completed ad hunting cycle");
      await logHunterEvent("scheduler", "cycle_end", `Hunting cycle completed in ${(cycleDurationMs / 1000).toFixed(1)}s`, { duration_ms: cycleDurationMs });
    } catch (error) {
      if (isAbortError(error) && !isRunning.adHunter) {
        console.log("Ad hunting cycle was cancelled");
        isHuntingInProgress = false;
        return; // Don't schedule next run
      }
      console.error("Unexpected error in ad hunter:", error);
      await logHunterEvent("scheduler", "error", `Unexpected error: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
      isHuntingInProgress = false;
      // ALWAYS schedule the next run, regardless of success or failure
      // This ensures the scheduler keeps running even if something fails
      if (isRunning.adHunter) {
        await closeAllHunterBrowsers();
        await rotateHunterProxyIp("ad hunter cycle complete");
        try {
          const cfg = await readConfig();
          lastHunterPacingConfig = cfg.hunterPacing;
        } catch (error) {
          console.warn("Could not read hunterPacing config after cycle, using previous/defaults:", error);
        }

        const next = computeNextHunterDelay(lastHunterPacingConfig);
        lastAdHunterDelaySec = next.delaySec;
        nextAdHunterRunAt = new Date(Date.now() + next.delayMs);

        if (lastHunterPacingMode !== null && lastHunterPacingMode !== next.window.mode) {
          await logHunterEvent(
            "scheduler",
            "status_changed",
            `Ad hunter pacing switched to ${next.window.mode}`,
            {
              previous_mode: lastHunterPacingMode,
              pacing_mode: next.window.mode,
              delay_sec: next.delaySec,
            }
          );
        }
        lastHunterPacingMode = next.window.mode;

        console.log(
          `Scheduling next ad hunter run in ${next.delaySec}s ` +
          `(${next.window.mode}${next.clampedToPeakOpen ? ", clamped to peak open" : ""})`
        );
        adHunterInterval = setTimeout(runAdHunter, next.delayMs);
      } else {
        nextAdHunterRunAt = null;
        console.log("Ad hunter marked as stopped, not scheduling next run");
      }
    }
  }

  // Start the first hunt immediately
  console.log("Running initial ad hunter cycle");
  runAdHunter();
}

export function stopAdHunter() {
    isRunning.adHunter = false;
    nextAdHunterRunAt = null;

    // Abort current operations immediately
    if (adHunterAbortController) {
      adHunterAbortController.abort();
      adHunterAbortController = null;
    }

    if (adHunterInterval) {
      clearTimeout(adHunterInterval);
      adHunterInterval = null;
    }
    void webPushInboxService.stop().catch((err) => {
      console.error("[webpush] Error stopping persistent inbox:", err);
    });
    console.log("Ad hunter service stopped");
  }

export function startRedirectPruner(): void {
  isRunning.redirectPruner = true;

  async function runRedirectPruning() {
    if (!isRunning.redirectPruner) return;

    try {
      await pruneOldRedirects();
    } catch (error) {
      console.error("Error during redirect pruning:", error);
    }

    // Run pruning once per day (86400000 ms)
    if (isRunning.redirectPruner) {
      pruningInterval = setTimeout(runRedirectPruning, 24 * 60 * 60 * 1000);
    }
  }

  // Start the first pruning cycle immediately
  runRedirectPruning();
}

export function startEventLogPruner(): void {
  async function runEventPruning() {
    try {
      const hunterPruned = await pruneHunterEvents(7);
      const redirectPruned = await pruneRedirectEvents(7);
      const proxyPruned = await pruneProxyEvents(365);
      const reportsAbandoned = await abandonStaleReports(60);
      if (
        hunterPruned > 0 ||
        redirectPruned > 0 ||
        proxyPruned > 0 ||
        reportsAbandoned > 0
      ) {
        console.log(
          `Pruned ${hunterPruned} hunter events, ${redirectPruned} redirect events, ` +
          `and ${proxyPruned} proxy events; abandoned ${reportsAbandoned} stale report submissions`
        );
      }
    } catch (error) {
      console.error("Error during event log pruning:", error);
    }

    // Run pruning once per day
    eventLogPrunerTimeout = setTimeout(runEventPruning, 24 * 60 * 60 * 1000);
  }

  runEventPruning();
}

export function stopEventLogPruner(): void {
  if (eventLogPrunerTimeout) {
    clearTimeout(eventLogPrunerTimeout);
    eventLogPrunerTimeout = null;
  }
}

export function stopRedirectPruner(): void {
  isRunning.redirectPruner = false;
  if (pruningInterval) {
    clearTimeout(pruningInterval);
    pruningInterval = null;
  }
}

export function startHashListSync(): void {
  isRunning.hashListSync = true;

  async function runHashListSync() {
    if (!isRunning.hashListSync) return;

    try {
      await syncHashLists();
    } catch (error) {
      console.error("Error syncing SafeBrowsing v5 hash lists:", error);
    }

    // Sync every 5 minutes (the service itself respects minimumWaitDuration per list)
    if (isRunning.hashListSync) {
      hashListSyncInterval = setTimeout(runHashListSync, 5 * 60 * 1000);
    }
  }

  runHashListSync();
}

export function stopHashListSync(): void {
  isRunning.hashListSync = false;
  if (hashListSyncInterval) {
    clearTimeout(hashListSyncInterval);
    hashListSyncInterval = null;
  }
}

export function startMsrcRetrySweep(): void {
  isRunning.msrcRetrySweep = true;

  async function runMsrcRetrySweep() {
    if (!isRunning.msrcRetrySweep) return;

    try {
      await retryFailedMsrcReports();
    } catch (error) {
      console.error("Error during MSRC retry sweep:", error);
    }

    if (isRunning.msrcRetrySweep) {
      msrcRetryTimeout = setTimeout(runMsrcRetrySweep, 10 * 60 * 1000);
    }
  }

  runMsrcRetrySweep();
}

export function stopMsrcRetrySweep(): void {
  isRunning.msrcRetrySweep = false;
  if (msrcRetryTimeout) {
    clearTimeout(msrcRetryTimeout);
    msrcRetryTimeout = null;
  }
}

export function startSiblingDiscoveryWorker(): void {
  isRunning.siblingDiscovery = true;

  async function runSiblingDrain() {
    if (!isRunning.siblingDiscovery) return;

    let baseIntervalMs = 300_000;
    try {
      const cfg = await readConfig();
      const settings = resolveSiblingDiscoveryConfig(cfg.siblingDiscovery);
      baseIntervalMs = settings.drainIntervalMs;
      if (settings.enabled) {
        await siblingDiscoveryService.drainNextCandidate();
      }
    } catch (error) {
      console.error("Error during sibling discovery drain:", error);
    }

    if (isRunning.siblingDiscovery) {
      // Add +/-25% jitter so drains blend smoothly into background activity.
      const jitterFactor = 0.75 + Math.random() * 0.5;
      const nextDelayMs = Math.max(10_000, Math.round(baseIntervalMs * jitterFactor));
      siblingDiscoveryTimeout = setTimeout(runSiblingDrain, nextDelayMs);
    }
  }

  // Wait 60s after startup so initial login and redirect checks settle first.
  siblingDiscoveryTimeout = setTimeout(runSiblingDrain, 60_000);
}

export function stopSiblingDiscoveryWorker(): void {
  isRunning.siblingDiscovery = false;
  if (siblingDiscoveryTimeout) {
    clearTimeout(siblingDiscoveryTimeout);
    siblingDiscoveryTimeout = null;
  }
}
