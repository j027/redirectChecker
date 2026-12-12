import { Browser, Page } from "patchright";
import crypto, { randomInt } from "crypto";
import fs from "fs/promises";
import path from "path";
import { readConfig, type AdSpyGlassTargetConfig } from "../config.js";
import {
  blockGoogleAnalytics,
  blockMailtoLinks,
  parseProxy,
  spoofWindowsChrome,
  trackRedirectionPath,
  simulateRandomMouseMovements,
} from "../utils/playwrightUtilities.js";
import {
  classifyPopupTarget,
  resolveAdSpyGlassTargets,
  type AdSpyGlassTarget,
} from "../utils/popunderDetection.js";
import { hunterService } from "./hunterService.js";
import { aiClassifierService } from "./aiClassifierService.js";
import { decisionModelService } from "./decisionModelService.js";
import pool from "../dbPool.js";
import { sendAlert, sendCloakerAddedAlert } from "./alertService.js";
import { BrowserManagerService } from "./browserManagerService.js";
import {
  createSignalService,
  DetectedSignals,
  createEmptySignals,
} from "./signalService.js";
import { decideScam } from "./scamDecision.js";
import { logHunterEvent } from "./hunterEventLogger.js";
import { trySightingAdd } from "./redirectAddService.js";

export interface AdSpyGlassHuntOptions {
  target?: AdSpyGlassTarget;
  maxClicks?: number;
  maxPopups?: number;
  /** Classify and log only; skip database writes, alerts, and redirect adds. */
  dryRun?: boolean;
}

export interface AdSpyGlassCapturedAd {
  initialUrl: string;
  finalUrl: string;
  redirectionPath: string[];
  isScam: boolean;
  confidenceScore: number;
  decisionReason?: string | null;
}

export interface AdSpyGlassHuntResult {
  status: "completed" | "failed";
  target: string;
  url: string;
  popupsCaptured: number;
  ads: AdSpyGlassCapturedAd[];
  reason?: string;
}

const DEFAULT_VIDEO_LINK_SELECTORS = [
  'a[href*="video/"]',
  'a[href*="/video"]',
  'a[href*="/videos/"]',
  'a[href*="/watch"]',
];

const DEFAULT_CLICK_SELECTORS = [
  "div.video-embedded iframe",
  "video",
  '[class*="player"] video',
  '[class*="player"] iframe',
  '[id*="player"] video',
  '[id*="player"] iframe',
];

const DEFAULT_LINK_CLICK_SELECTORS = [
  "a:has(img)",
  'a[href*="video"]',
  'a[href*="watch"]',
  "main a[href]",
  "article a[href]",
  "a[href]",
];

const PAGE_GOTO_TIMEOUT_MS = 45_000;
const POPUP_URL_SETTLE_MS = 3_000;
const POPUP_LOAD_TIMEOUT_MS = 25_000;

async function waitForUrlCommit(page: Page, timeoutMs: number): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (page.isClosed()) {
      return "";
    }
    const url = page.url();
    if (url && url !== "about:blank") {
      return url;
    }
    await new Promise((resolve) => setTimeout(resolve, 150));
  }
  return page.isClosed() ? "" : page.url();
}

export class AdSpyGlassHunter {
  private browser: Browser | null = null;
  private browserInitializing: boolean = false;
  private fileTargets: AdSpyGlassTarget[] = [];

  async init(): Promise<void> {
    await this.loadTargetsFromFile();
    await this.ensureBrowserIsHealthy();
  }

  async restartBrowser(): Promise<void> {
    console.log("Restarting AdSpyGlassHunter browser...");
    try {
      this.browserInitializing = true;
      this.browser = await BrowserManagerService.forceRestartBrowser(
        this.browser,
        false,
      );
    } finally {
      this.browserInitializing = false;
    }
  }

  private async ensureBrowserIsHealthy(): Promise<void> {
    await BrowserManagerService.ensureBrowserHealth(
      this.browser,
      this.browserInitializing,
      async () => {
        try {
          this.browserInitializing = true;
          await BrowserManagerService.closeBrowser(this.browser);
          this.browser = await BrowserManagerService.createBrowser(false);
          console.log("AdSpyGlassHunter initialized new browser");
        } finally {
          this.browserInitializing = false;
        }
      },
    );
  }

  async close(): Promise<void> {
    await BrowserManagerService.closeBrowser(this.browser);
    this.browser = null;
  }

  async cancel(): Promise<void> {
    console.warn("Cancelling AdSpyGlassHunter browser...");
    await BrowserManagerService.cancelBrowser(this.browser, "AdSpyGlassHunter");
    this.browser = null;
  }

  private async loadTargetsFromFile(): Promise<AdSpyGlassTarget[]> {
    const filePath = path.join(process.cwd(), "adspyglass.json");
    try {
      const raw = await fs.readFile(filePath, "utf8");
      const parsed: unknown = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        this.fileTargets = resolveAdSpyGlassTargets(
          parsed as AdSpyGlassTargetConfig[],
        );
        console.log(
          `Loaded ${this.fileTargets.length} AdSpyGlass target(s) from ${filePath}`,
        );
        return this.fileTargets;
      }
    } catch (error) {
      console.warn(
        `Could not load ${filePath}, falling back to default AdSpyGlass targets: ${error}`,
      );
    }

    this.fileTargets = resolveAdSpyGlassTargets();
    return this.fileTargets;
  }

  private async pickTarget(override?: AdSpyGlassTarget): Promise<AdSpyGlassTarget> {
    if (override != null) {
      return override;
    }

    try {
      const config = await readConfig();
      if (config.adspyglassTargets && config.adspyglassTargets.length > 0) {
        const targets = resolveAdSpyGlassTargets(config.adspyglassTargets);
        return targets[crypto.randomInt(targets.length)];
      }
    } catch (error) {
      console.warn(
        `Failed to read adspyglassTargets config, using adspyglass.json: ${error}`,
      );
    }

    const targets =
      this.fileTargets.length > 0
        ? this.fileTargets
        : await this.loadTargetsFromFile();
    return targets[crypto.randomInt(targets.length)];
  }

  async huntAdSpyGlassAds(
    options: AdSpyGlassHuntOptions = {},
  ): Promise<AdSpyGlassHuntResult> {
    return this.huntAdSpyGlassAdsInternal(options);
  }

  private async findSubpageUrl(
    page: Page,
    target: AdSpyGlassTarget,
  ): Promise<string | null> {
    const selectors = target.videoLinkSelector
      ? [target.videoLinkSelector, ...DEFAULT_VIDEO_LINK_SELECTORS]
      : DEFAULT_VIDEO_LINK_SELECTORS;

    for (const selector of selectors) {
      try {
        const locator = page.locator(selector).first();
        const count = await locator.count();
        if (count === 0) continue;
        const href = await locator.getAttribute("href", { timeout: 3_000 });
        if (!href || href.startsWith("javascript:") || href.startsWith("#")) {
          continue;
        }
        const resolved = new URL(href, page.url()).toString();
        if (resolved !== page.url()) {
          return resolved;
        }
      } catch {
        // Try next selector
      }
    }

    return null;
  }

  private async performTriggerClick(
    page: Page,
    target: AdSpyGlassTarget,
    attempt: number,
  ): Promise<void> {
    const selectors = target.clickSelector
      ? [target.clickSelector, ...DEFAULT_CLICK_SELECTORS]
      : DEFAULT_CLICK_SELECTORS;

    // On early attempts, try clicking a visible video/player container if present.
    if (attempt === 0) {
      for (const selector of selectors) {
        try {
          const locator = page.locator(selector).first();
          const box = await locator.boundingBox({ timeout: 2_500 });
          if (box && box.width >= 80 && box.height >= 80) {
            const x = Math.round(box.x + box.width * (0.35 + Math.random() * 0.3));
            const y = Math.round(box.y + box.height * (0.35 + Math.random() * 0.3));
            await page.mouse.click(x, y);
            return;
          }
        } catch {
          // Fall through to link or viewport click
        }
      }
    }

    // Try clicking a visible content/thumbnail <a> link — many AdSpyGlass
    // publishers bind popunders specifically to link/thumbnail clicks.
    if (attempt <= 2) {
      for (const selector of DEFAULT_LINK_CLICK_SELECTORS) {
        try {
          const locators = page.locator(selector);
          const count = Math.min(await locators.count(), 8);
          for (let idx = 0; idx < count; idx++) {
            const candidate = locators.nth(idx);
            const box = await candidate.boundingBox({ timeout: 1_500 });
            if (
              box &&
              box.width >= 40 &&
              box.height >= 20 &&
              box.y >= 40 &&
              box.y <= 900
            ) {
              const x = Math.round(box.x + box.width * 0.5);
              const y = Math.round(box.y + box.height * 0.5);
              await page.mouse.click(x, y);
              return;
            }
          }
        } catch {
          // Try next selector
        }
      }
    }

    // Generic viewport click triggers document-level AdSpyGlass popunders even
    // when layouts change or a third-party overlay covers a specific iframe.
    const viewport = page.viewportSize() ?? { width: 1280, height: 720 };
    const x = Math.round(viewport.width * (0.25 + Math.random() * 0.5));
    const y = Math.round(viewport.height * (0.25 + Math.random() * 0.5));
    await page.mouse.click(x, y);
  }

  private async huntAdSpyGlassAdsInternal(
    options: AdSpyGlassHuntOptions,
  ): Promise<AdSpyGlassHuntResult> {
    await this.ensureBrowserIsHealthy();

    const target = await this.pickTarget(options.target);
    const maxClicks = options.maxClicks ?? target.maxClicks;
    const maxPopups = options.maxPopups ?? target.maxPopups;
    const dryRun = options.dryRun ?? false;

    if (this.browser == null || !this.browser.isConnected()) {
      console.error(
        "Browser has not been initialized or crashed - AdSpyGlass hunter failed",
      );
      await logHunterEvent(
        "adspyglass",
        "error",
        "Browser not initialized or crashed",
      );
      return {
        status: "failed",
        target: target.name,
        url: target.url,
        popupsCaptured: 0,
        ads: [],
        reason: "browser unavailable",
      };
    }

    await logHunterEvent("adspyglass", "cycle_start", `Starting AdSpyGlass hunt`, {
      site: target.url,
      target: target.name,
    });

    const context = await this.browser.newContext({
      proxy: await parseProxy("hunter"),
      viewport: null,
    });

    let activePage = await context.newPage();
    const userAgent = await activePage.evaluate(() => navigator.userAgent);
    const popupPromises: Promise<void>[] = [];
    const capturedAds: AdSpyGlassCapturedAd[] = [];
    const handledPages = new WeakSet<Page>();
    let popupsCaptured = 0;

    try {
      await spoofWindowsChrome(context, activePage);
      await blockGoogleAnalytics(activePage);
      await blockMailtoLinks(activePage);

      console.log(`AdSpyGlass hunter visiting ${target.url}`);
      await activePage.goto(target.url, {
        waitUntil: "domcontentloaded",
        timeout: PAGE_GOTO_TIMEOUT_MS,
      });
      await activePage.waitForTimeout(2_000);

      // Navigate directly to a video/content subpage without clicking so we
      // don't fire popunders before our popup listener is attached.
      const subpageUrl = await this.findSubpageUrl(activePage, target);
      const publisherUrl = subpageUrl ?? activePage.url();
      if (subpageUrl) {
        console.log(`AdSpyGlass navigating to subpage: ${subpageUrl}`);
        try {
          await activePage.goto(subpageUrl, {
            waitUntil: "domcontentloaded",
            timeout: 30_000,
          });
          await activePage.waitForTimeout(2_000);
        } catch (navError) {
          console.log(`AdSpyGlass subpage load failed, staying on landing page: ${navError}`);
        }
      }

      // Attach popup listener BEFORE any clicks. Handle both popunders (new tab
      // gets the ad) and tabunders (original tab gets hijacked to the ad while
      // the new tab stays on the publisher).
      context.on("page", (newPage: Page) => {
        const task = (async () => {
          try {
            const initialNewUrl = newPage.url();
            const newPageTracker = await trackRedirectionPath(
              newPage,
              initialNewUrl,
            );

            // Let about:blank commit before deciding popunder vs tabunder.
            const settledNewUrl = await waitForUrlCommit(
              newPage,
              POPUP_URL_SETTLE_MS,
            );
            const currentOriginal = activePage;
            const currentOriginalUrl = currentOriginal.isClosed()
              ? ""
              : currentOriginal.url();

            const classification = classifyPopupTarget(
              publisherUrl,
              currentOriginalUrl,
              settledNewUrl,
            );

            if (classification.adTarget === null) {
              if (!newPage.isClosed()) {
                await newPage.close().catch(() => undefined);
              }
              return;
            }

            if (popupsCaptured >= maxPopups) {
              const extraPage =
                classification.adTarget === "new_page" ? newPage : currentOriginal;
              if (!extraPage.isClosed()) {
                await extraPage.close().catch(() => undefined);
              }
              return;
            }

            if (classification.adTarget === "new_page") {
              if (handledPages.has(newPage)) return;
              handledPages.add(newPage);
              popupsCaptured += 1;

              const ad = await this.handleAdClick(
                newPage,
                userAgent,
                target,
                dryRun,
                newPageTracker,
              );
              if (ad) capturedAds.push(ad);
              return;
            }

            // Tabunder: swap activePage to the new publisher tab, process the
            // original tab as the ad.
            if (handledPages.has(currentOriginal)) return;
            handledPages.add(currentOriginal);
            popupsCaptured += 1;
            activePage = newPage;

            await spoofWindowsChrome(context, activePage, userAgent).catch(
              () => undefined,
            );
            await blockGoogleAnalytics(activePage).catch(() => undefined);
            await blockMailtoLinks(activePage).catch(() => undefined);

            const ad = await this.handleAdClick(
              currentOriginal,
              userAgent,
              target,
              dryRun,
            );
            if (ad) capturedAds.push(ad);
          } catch (error) {
            console.error("Error handling AdSpyGlass ad popup:", error);
          }
        })();

        popupPromises.push(task);
      });

      // Trigger clicks with human-like delays; stop early once maxPopups reached.
      for (let i = 0; i < maxClicks && popupsCaptured < maxPopups; i++) {
        if (activePage.isClosed()) {
          break;
        }
        try {
          await this.performTriggerClick(activePage, target, i);
          await activePage.waitForTimeout(randomInt(4, 8) * 1000);
        } catch (clickError) {
          console.log(`AdSpyGlass click ${i + 1} failed:`, clickError);
        }
      }
    } catch (error) {
      console.error("Error navigating to site with AdSpyGlass ads:", error);
      await logHunterEvent("adspyglass", "error", `Navigation error: ${error}`, {
        site: target.url,
        target: target.name,
      });
      return {
        status: "failed",
        target: target.name,
        url: target.url,
        popupsCaptured,
        ads: capturedAds,
        reason: String(error),
      };
    } finally {
      await Promise.allSettled(popupPromises);
      await activePage.close().catch(() => undefined);
      await context.close().catch(() => undefined);
    }

    await logHunterEvent("adspyglass", "cycle_end", `AdSpyGlass hunt complete`, {
      site: target.url,
      target: target.name,
      popups: popupsCaptured,
      ads_processed: capturedAds.length,
    });

    return {
      status: "completed",
      target: target.name,
      url: target.url,
      popupsCaptured,
      ads: capturedAds,
    };
  }

  private async handleAdClick(
    page: Page,
    userAgent: string,
    target: AdSpyGlassTarget,
    dryRun: boolean,
    existingTracker?: Awaited<ReturnType<typeof trackRedirectionPath>>,
  ): Promise<AdSpyGlassCapturedAd | null> {
    const initialPopupUrl = page.url();
    const redirectTracker =
      existingTracker ?? (await trackRedirectionPath(page, initialPopupUrl));

    await spoofWindowsChrome(page.context(), page, userAgent).catch(
      () => undefined,
    );
    await blockGoogleAnalytics(page).catch(() => undefined);
    await blockMailtoLinks(page).catch(() => undefined);

    const signalService = createSignalService();
    let screenshot: Buffer | null = null;
    let html: string | null = null;
    let redirectionPath: string[] = [];
    let signals: DetectedSignals = createEmptySignals();

    try {
      await signalService.attachApiListeners(page);
      await page
        .waitForLoadState("load", { timeout: POPUP_LOAD_TIMEOUT_MS })
        .catch(() => undefined);
      await simulateRandomMouseMovements(page).catch(() => undefined);
      await page.waitForTimeout(5_000);

      screenshot = await page.screenshot();
      html = await page.content();
      const rawPath = redirectTracker
        .getPath()
        .filter((u) => typeof u === "string" && /^https?:\/\//i.test(u));
      const currentPageUrl = page.url();
      if (
        /^https?:\/\//i.test(currentPageUrl) &&
        rawPath[rawPath.length - 1] !== currentPageUrl
      ) {
        rawPath.push(currentPageUrl);
      }
      redirectionPath = rawPath;

      const finalUrl = redirectionPath[redirectionPath.length - 1] ?? "";
      if (!finalUrl) {
        console.log("AdSpyGlass popup never committed an http(s) URL, skipping");
        return null;
      }

      await signalService.detectAllSignals(page, finalUrl);
      signals = signalService.getSignals();

      if (signalService.hasWeightedSignal()) {
        console.log(`🚨 Weighted signals detected for AdSpyGlass popup:`, signals);
      }

      const adUrl =
        redirectionPath[0] ||
        (/^https?:\/\//i.test(initialPopupUrl) ? initialPopupUrl : finalUrl);
      console.log(`AdSpyGlass popup captured: ${adUrl} -> ${finalUrl}`);

      return await this.handleAdSpyGlassAd(
        target,
        adUrl,
        screenshot,
        html,
        redirectionPath,
        signals,
        dryRun,
      );
    } catch (error) {
      console.log(`Error handling AdSpyGlass ad popup: ${error}`);
      return null;
    } finally {
      await page.close().catch(() => undefined);
    }
  }

  private async handleAdSpyGlassAd(
    target: AdSpyGlassTarget,
    adUrl: string,
    screenshot: Buffer,
    html: string,
    redirectionPath: string[],
    signals: DetectedSignals,
    dryRun: boolean,
  ): Promise<AdSpyGlassCapturedAd | null> {
    const finalUrl = redirectionPath[redirectionPath.length - 1] || adUrl;

    console.log(`AdSpyGlass ad ${adUrl} redirected to ${finalUrl}`);

    // A popunder/tabunder already left the publisher origin, so a 1-hop path
    // (e.g. fast 302 before listener attached) is still a real ad destination.
    if (redirectionPath.length === 0 || !/^https?:\/\//i.test(finalUrl)) {
      console.log(
        `AdSpyGlass ad ${adUrl} had no valid http(s) destination, skipping`,
      );
      await logHunterEvent("adspyglass", "ad_skipped", `No valid destination URL`, {
        target: target.name,
        url: adUrl,
        final_url: finalUrl,
      });
      return null;
    }

    const classifierResult = await aiClassifierService.runInference(screenshot);

    if (aiClassifierService.isWhitelisted(finalUrl)) {
      console.log(
        `✅ Whitelisted domain detected: ${finalUrl} - Skipping AdSpyGlass ad processing`,
      );
      await logHunterEvent("adspyglass", "whitelisted", `Whitelisted: ${finalUrl}`, {
        target: target.name,
        url: adUrl,
        final_url: finalUrl,
      });
      return null;
    }

    const { isScam: rawIsScam, confidenceScore } = classifierResult;
    const decision = decideScam(rawIsScam, confidenceScore, signals);
    const isScam = decision.isScam;

    await logHunterEvent("adspyglass", "classification", `Classified ${finalUrl}`, {
      target: target.name,
      url: adUrl,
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

    if (dryRun) {
      console.log(
        `[adspyglass dry-run] ${adUrl} -> ${finalUrl} ` +
          `(isScam=${isScam}, confidence=${confidenceScore.toFixed(3)}, ` +
          `signals=${decision.hasSignal}, reason=${decision.reason ?? "none"})`,
      );
      return {
        initialUrl: adUrl,
        finalUrl,
        redirectionPath,
        isScam,
        confidenceScore,
        decisionReason: decision.reason,
      };
    }

    let isNewDestination = false;
    let persistedAdId: string | null = null;

    try {
      const savedDecisionModel = await aiClassifierService.saveData(
        finalUrl,
        screenshot,
        html,
        rawIsScam,
        confidenceScore,
        {
          sourceType: "adspyglass",
          sourceId: target.name,
          signals,
          onnxEffectiveIsScam: isScam,
        },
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

      const client = await pool.connect();

      try {
        await client.query("BEGIN");

        const existingDestId = await hunterService.findExistingDestination(
          finalUrl,
          "adspyglass",
          client,
        );
        isNewDestination = existingDestId === null;

        if (isNewDestination) {
          const adId = crypto.randomUUID();
          persistedAdId = adId;

          await client.query(
            `INSERT INTO ads
             (id, ad_type, initial_url, final_url, redirect_path, classifier_is_scam, confidence_score, is_scam,
              signal_fullscreen, signal_keyboard_lock, signal_pointer_lock, signal_third_party_hosting, signal_ip_address, signal_page_frozen, signal_worker_bomb)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
            [
              adId,
              "adspyglass",
              adUrl,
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
            ],
          );

          console.log(`New AdSpyGlass record: ${adUrl} -> ${finalUrl}`);
          await logHunterEvent(
            "adspyglass",
            "ad_processed",
            `New ad: ${finalIsScam ? "SCAM" : "clean"}`,
            {
              target: target.name,
              url: adUrl,
              final_url: finalUrl,
              is_scam: finalIsScam,
              confidence: confidenceScore,
            },
          );
        } else {
          persistedAdId = existingDestId;
          await client.query(
            `UPDATE ads SET
               last_seen = CURRENT_TIMESTAMP,
               classifier_is_scam = $2,
               confidence_score = $3,
               is_scam = $4,
               signal_fullscreen = $5,
               signal_keyboard_lock = $6,
               signal_pointer_lock = $7,
               signal_third_party_hosting = $8,
               signal_ip_address = $9,
               signal_page_frozen = $10,
               signal_worker_bomb = $11
             WHERE id = $1`,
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
            ],
          );

          console.log(
            `Updated last_seen for existing destination: ${finalUrl}`,
          );
        }

        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        console.error(`Database error: ${error}`);
        await logHunterEvent("adspyglass", "error", `Database error: ${error}`, {
          target: target.name,
          url: adUrl,
        });
        throw error;
      } finally {
        client.release();
      }

      if (persistedAdId != null) {
        await decisionModelService.updateAdSummary(
          persistedAdId,
          savedDecisionModel,
        );
      }

      // Alerting and adding happen outside the DB transaction so browser work
      // never holds Postgres locks.
      if (finalIsScam) {
        const cloakerCandidate = hunterService.findCloakerCandidate(
          redirectionPath,
          finalUrl,
        );

        if (isNewDestination) {
          await sendAlert({
            type: "adspyglass",
            initialUrl: adUrl,
            finalUrl,
            confidenceScore,
            redirectionPath,
            cloakerCandidate,
            decisionReason: finalDecisionReason,
            decisionModel: savedDecisionModel ?? undefined,
          });
          console.log(`Sent alert for new scam destination: ${finalUrl}`);
          await logHunterEvent(
            "adspyglass",
            "scam_detected",
            `New scam: ${finalUrl}`,
            {
              target: target.name,
              url: adUrl,
              final_url: finalUrl,
              confidence: confidenceScore,
              cloaker: cloakerCandidate,
            },
          );
        }

        if (cloakerCandidate != null) {
          const { attempted, added, strategy } =
            await trySightingAdd(cloakerCandidate);
          if (added) {
            await sendCloakerAddedAlert(cloakerCandidate, "AdSpyGlass", strategy);
            console.log(
              `Added cloaker to redirect checker: ${cloakerCandidate}`,
            );
            await logHunterEvent(
              "adspyglass",
              "added_to_checker",
              `Added ${cloakerCandidate} to redirect checker`,
              { target: target.name, url: cloakerCandidate },
            );
          } else if (attempted) {
            console.log(
              `Failed to add cloaker to redirect checker, will retry on a later sighting: ${cloakerCandidate}`,
            );
          }
        }
      }

      return {
        initialUrl: adUrl,
        finalUrl,
        redirectionPath,
        isScam: finalIsScam,
        confidenceScore,
        decisionReason: finalDecisionReason,
      };
    } catch (error) {
      console.error(`Error in AdSpyGlass hunter: ${error}`);
      await logHunterEvent("adspyglass", "error", `Error: ${error}`, {
        target: target.name,
        url: adUrl,
      });
      return null;
    }
  }
}
