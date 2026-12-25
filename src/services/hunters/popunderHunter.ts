import { Browser, Page, type Cookie } from "patchright";
import crypto, { randomInt } from "crypto";
import fs from "fs/promises";
import path from "path";
import { readConfig, type PopunderTargetConfig } from "../../config.js";
import {
  blockGoogleAnalytics,
  blockMailtoLinks,
  createWindowsChromeContext,
  parseProxy,
  spoofWindowsChrome,
  trackRedirectionPath,
  simulateRandomMouseMovements,
} from "../../utils/playwrightUtilities.js";
import { followClickGates } from "../../utils/clickGate.js";
import {
  classifyPopupTarget,
  resolvePopunderTargets,
  type PopunderTarget,
} from "../../utils/popunderDetection.js";
import { hunterService } from "./hunterService.js";
import { aiClassifierService } from "../classification/aiClassifierService.js";
import { decisionModelService } from "../classification/decisionModelService.js";
import pool from "../../dbPool.js";
import { sendAlert, sendCloakerAddedAlert, type AlertType } from "../core/alertService.js";
import { BrowserManagerService } from "../browser/browserManagerService.js";
import {
  createSignalService,
  DetectedSignals,
  createEmptySignals,
} from "../classification/signalService.js";
import { decideScam } from "../classification/scamDecision.js";
import { maybeEnqueuePushCandidate } from "./webPushInboxService.js";
import { extractRefererFromRedirectPath } from "../../utils/webPushUtils.js";
import { logHunterEvent, type HunterType } from "../logging/hunterEventLogger.js";
import { trySightingAdd } from "../redirects/redirectAddService.js";

export interface PopunderHunterConfig {
  hunterType: Extract<
    HunterType,
    "adspyglass" | "exoclick" | "trafficstars" | "clickadilla" | "hilltopads"
  >;
  displayName: string;
  alertType: Extract<
    AlertType,
    "adspyglass" | "exoclick" | "trafficstars" | "clickadilla" | "hilltopads"
  >;
  targetsFile: string;
  configTargetsKey:
    | "adspyglassTargets"
    | "exoclickTargets"
    | "trafficstarsTargets"
    | "clickadillaTargets"
    | "hilltopadsTargets";
  fallbackTargets: PopunderTargetConfig[];
}

export interface PopunderHuntOptions {
  target?: PopunderTarget;
  maxClicks?: number;
  maxPopups?: number;
  /** Override target.triggerOnHomepage for ad-hoc testing. */
  triggerOnHomepage?: boolean;
  /** Classify and log only; skip database writes, alerts, and redirect adds. */
  dryRun?: boolean;
}

export interface PopunderCapturedAd {
  initialUrl: string;
  finalUrl: string;
  redirectionPath: string[];
  isScam: boolean;
  confidenceScore: number;
  decisionReason?: string | null;
}

export interface PopunderHuntResult {
  status: "completed" | "failed";
  target: string;
  url: string;
  popupsCaptured: number;
  ads: PopunderCapturedAd[];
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

const PAGE_GOTO_TIMEOUT_MS = 30_000;
const SUBPAGE_GOTO_TIMEOUT_MS = 20_000;
const PUBLISHER_LOAD_TIMEOUT_MS = 10_000;
const POPUP_URL_SETTLE_MS = 3_000;
const POPUP_LOAD_TIMEOUT_MS = 15_000;
const POPUP_GATE_LOAD_TIMEOUT_MS = 10_000;
const POPUP_SETTLE_MS = 4_000;
const POPUP_SCREENSHOT_TIMEOUT_MS = 15_000;
const POPUP_CONTENT_TIMEOUT_MS = 10_000;
const POPUP_SIGNALS_TIMEOUT_MS = 10_000;
const POPUP_HANDLE_TIMEOUT_MS = 50_000;

export interface PopupWhitelistPageLike {
  url(): string;
  isClosed(): boolean;
  mainFrame(): unknown;
  on(event: "framenavigated", listener: (frame: { url(): string }) => void): unknown;
  off(event: "framenavigated", listener: (frame: { url(): string }) => void): unknown;
  waitForLoadState(
    state: "load" | "domcontentloaded" | "networkidle",
    options?: { timeout?: number },
  ): Promise<void>;
}

/**
 * Waits for a popup page to reach `load` (bounded by `timeoutMs`), but aborts
 * immediately the moment the main frame navigates onto a whitelisted domain
 * (such as heavy live-cam sites) so we never stall loading, screenshotting, or
 * classifying whitelisted popups.
 */
export async function waitForPopupLoadOrWhitelist(
  page: PopupWhitelistPageLike,
  timeoutMs: number,
  isWhitelisted: (url: string) => boolean = (url) =>
    aiClassifierService.isWhitelisted(url),
): Promise<{ whitelisted: boolean; url: string }> {
  const initialUrl = page.isClosed() ? "" : page.url();
  if (initialUrl && isWhitelisted(initialUrl)) {
    return { whitelisted: true, url: initialUrl };
  }

  let onFrameNavigated: ((frame: { url(): string }) => void) | null = null;

  const whitelistPromise = new Promise<{ whitelisted: boolean; url: string }>(
    (resolve) => {
      onFrameNavigated = (frame) => {
        if (frame !== page.mainFrame()) {
          return;
        }
        const frameUrl = frame.url();
        if (frameUrl && isWhitelisted(frameUrl)) {
          resolve({ whitelisted: true, url: frameUrl });
        }
      };
      page.on("framenavigated", onFrameNavigated);
    },
  );

  const loadPromise = page
    .waitForLoadState("load", { timeout: timeoutMs })
    .catch(() => undefined)
    .then(() => {
      const currentUrl = page.isClosed() ? "" : page.url();
      return {
        whitelisted: Boolean(currentUrl && isWhitelisted(currentUrl)),
        url: currentUrl,
      };
    });

  try {
    return await Promise.race([whitelistPromise, loadPromise]);
  } finally {
    if (onFrameNavigated) {
      page.off("framenavigated", onFrameNavigated);
    }
  }
}

/**
 * Bounds a popup task with a hard deadline so a single frozen or stalled popup
 * tab cannot starve the rest of the hunt.
 */
export async function withPopupDeadline<T>(
  work: () => Promise<T>,
  timeoutMs: number,
  onTimeout: () => void | Promise<void>,
): Promise<{ timedOut: boolean; value: T | null }> {
  const workPromise = Promise.resolve().then(work);
  workPromise.catch(() => {});

  let timer: NodeJS.Timeout | undefined;
  let timedOut = false;

  try {
    const value = await Promise.race([
      workPromise,
      new Promise<null>((resolve) => {
        timer = setTimeout(() => {
          timedOut = true;
          void Promise.resolve(onTimeout()).catch(() => undefined);
          resolve(null);
        }, timeoutMs);
      }),
    ]);
    return { timedOut, value: timedOut ? null : (value as T) };
  } finally {
    if (timer) {
      clearTimeout(timer);
    }
  }
}

function raceWithTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(
        () => reject(new Error(`${label} timed out after ${timeoutMs}ms`)),
        timeoutMs,
      );
    }),
  ]).finally(() => {
    if (timer) {
      clearTimeout(timer);
    }
  });
}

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

export class PopunderHunter {
  private browser: Browser | null = null;
  private fileTargets: PopunderTarget[] = [];
  private huntCancelled = false;

  constructor(private readonly hunterConfig: PopunderHunterConfig) {}

  async init(): Promise<void> {
    await this.loadTargetsFromFile();
  }

  private async launchBrowser(): Promise<Browser> {
    await this.close();
    const browser = await BrowserManagerService.createBrowserWithRetry(
      false,
      3,
      `${this.hunterConfig.displayName}Hunter`,
    );
    this.browser = browser;
    return browser;
  }

  async close(): Promise<void> {
    const browser = this.browser;
    this.browser = null;
    await BrowserManagerService.closeBrowser(browser);
  }

  async cancel(): Promise<void> {
    this.huntCancelled = true;
    console.warn(`Cancelling ${this.hunterConfig.displayName}Hunter browser...`);
    const browser = this.browser;
    this.browser = null;
    await BrowserManagerService.cancelBrowser(
      browser,
      `${this.hunterConfig.displayName}Hunter`,
    );
  }

  private async loadTargetsFromFile(): Promise<PopunderTarget[]> {
    const filePath = path.join(process.cwd(), this.hunterConfig.targetsFile);
    try {
      const raw = await fs.readFile(filePath, "utf8");
      const parsed: unknown = JSON.parse(raw);
      if (Array.isArray(parsed) && parsed.length > 0) {
        this.fileTargets = resolvePopunderTargets(
          parsed as PopunderTargetConfig[],
          this.hunterConfig.fallbackTargets,
        );
        console.log(
          `Loaded ${this.fileTargets.length} ${this.hunterConfig.displayName} target(s) from ${filePath}`,
        );
        return this.fileTargets;
      }
    } catch (error) {
      console.warn(
        `Could not load ${filePath}, falling back to default ${this.hunterConfig.displayName} targets: ${error}`,
      );
    }

    this.fileTargets = resolvePopunderTargets(
      undefined,
      this.hunterConfig.fallbackTargets,
    );
    return this.fileTargets;
  }

  private async pickTarget(override?: PopunderTarget): Promise<PopunderTarget | null> {
    if (override != null) {
      return override;
    }

    try {
      const config = await readConfig();
      const configured = config[this.hunterConfig.configTargetsKey];
      if (configured && configured.length > 0) {
        const targets = resolvePopunderTargets(
          configured,
          this.hunterConfig.fallbackTargets,
        );
        if (targets.length > 0) {
          return targets[crypto.randomInt(targets.length)];
        }
      }
    } catch (error) {
      console.warn(
        `Failed to read ${this.hunterConfig.configTargetsKey} config, using ${this.hunterConfig.targetsFile}: ${error}`,
      );
    }

    const targets =
      this.fileTargets.length > 0
        ? this.fileTargets
        : await this.loadTargetsFromFile();
    if (targets.length === 0) {
      return null;
    }
    return targets[crypto.randomInt(targets.length)];
  }

  async huntPopunderAds(
    options: PopunderHuntOptions = {},
  ): Promise<PopunderHuntResult> {
    return this.huntInternal(options);
  }

  private async findSubpageUrl(
    page: Page,
    target: PopunderTarget,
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
    target: PopunderTarget,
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

    // Try clicking a visible content/thumbnail <a> link — many popunder
    // publishers bind popunders specifically to link/thumbnail clicks.
    if (attempt <= 2) {
      const linkSelectors = target.videoLinkSelector
        ? [target.videoLinkSelector, ...DEFAULT_LINK_CLICK_SELECTORS]
        : DEFAULT_LINK_CLICK_SELECTORS;

      for (const selector of linkSelectors) {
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

    // Generic viewport click triggers document-level popunders even when
    // layouts change or a third-party overlay covers a specific iframe.
    const viewport = page.viewportSize() ?? { width: 1280, height: 720 };
    const x = Math.round(viewport.width * (0.25 + Math.random() * 0.5));
    const y = Math.round(viewport.height * (0.25 + Math.random() * 0.5));
    await page.mouse.click(x, y);
  }

  private async huntInternal(
    options: PopunderHuntOptions,
  ): Promise<PopunderHuntResult> {
    this.huntCancelled = false;
    const { hunterType, displayName, targetsFile } = this.hunterConfig;

    const target = await this.pickTarget(options.target);
    if (target == null) {
      console.error(
        `No ${displayName} targets configured (${targetsFile} is missing or empty)`,
      );
      await logHunterEvent(
        hunterType,
        "error",
        `No ${displayName} targets configured`,
      );
      return {
        status: "failed",
        target: "",
        url: "",
        popupsCaptured: 0,
        ads: [],
        reason: "no targets configured",
      };
    }

    const maxClicks = options.maxClicks ?? target.maxClicks;
    const maxPopups = options.maxPopups ?? target.maxPopups;
    const triggerOnHomepage =
      options.triggerOnHomepage ?? target.triggerOnHomepage ?? false;
    const dryRun = options.dryRun ?? false;

    let browser: Browser;
    try {
      browser = await this.launchBrowser();
    } catch (error) {
      console.error(
        `Browser failed to launch - ${displayName} hunter failed:`,
        error,
      );
      await logHunterEvent(
        hunterType,
        "error",
        `Browser launch failed: ${error}`,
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

    if (!browser.isConnected()) {
      await this.close();
      console.error(
        `Browser disconnected immediately - ${displayName} hunter failed`,
      );
      await logHunterEvent(
        hunterType,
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

    await logHunterEvent(hunterType, "cycle_start", `Starting ${displayName} hunt`, {
      site: target.url,
      target: target.name,
    });

    const popupPromises: Promise<void>[] = [];
    const capturedAds: PopunderCapturedAd[] = [];
    const handledPages = new WeakSet<Page>();
    let popupsCaptured = 0;
    let context: Awaited<ReturnType<Browser["newContext"]>> | null = null;
    let activePage: Page | null = null;

    try {
      const spoofed = await createWindowsChromeContext(browser, {
        proxy: await parseProxy("hunter"),
        viewport: null,
      });
      context = spoofed.context;
      const userAgent = spoofed.userAgent;

      activePage = await context.newPage();

      await spoofWindowsChrome(context, activePage, userAgent, {
        skipWebGL: true,
      });
      await blockGoogleAnalytics(activePage);
      await blockMailtoLinks(activePage);

      console.log(`${displayName} hunter visiting ${target.url}`);
      await activePage.goto(target.url, {
        waitUntil: "domcontentloaded",
        timeout: PAGE_GOTO_TIMEOUT_MS,
      });
      await activePage.waitForTimeout(2_000);

      // Navigate directly to a video/content subpage without clicking so we
      // don't fire popunders before our popup listener is attached, unless the
      // target specifically triggers its popunder on homepage thumbnail clicks.
      const subpageUrl = triggerOnHomepage
        ? null
        : await this.findSubpageUrl(activePage, target);
      const publisherUrl = subpageUrl ?? activePage.url();
      if (subpageUrl) {
        console.log(`${displayName} navigating to subpage: ${subpageUrl}`);
        try {
          await activePage.goto(subpageUrl, {
            waitUntil: "domcontentloaded",
            timeout: SUBPAGE_GOTO_TIMEOUT_MS,
          });
        } catch (navError) {
          console.log(
            `${displayName} subpage load failed, staying on landing page: ${navError}`,
          );
        }
      }

      // Many popunder loaders (including ExoClick's popMagic/popunder1000.js)
      // defer initialization and vendor checks until window.load fires.
      await activePage
        .waitForLoadState("load", { timeout: PUBLISHER_LOAD_TIMEOUT_MS })
        .catch(() => undefined);
      await activePage.waitForTimeout(2_000);

      // Attach popup listener BEFORE any clicks. Handle both popunders (new tab
      // gets the ad) and tabunders (original tab gets hijacked to the ad while
      // the new tab stays on the publisher).
      context.on("page", (newPage: Page) => {
        const task = (async () => {
          try {
            // Attach high-entropy CDP Client Hints immediately; context-level
            // userAgent, Sec-CH-UA-Platform, navigator.platform, and WebGL are
            // already active from the first packet via createWindowsChromeContext.
            if (context != null) {
              void spoofWindowsChrome(context, newPage, userAgent, {
                skipWebGL: true,
              }).catch(() => undefined);
            }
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
            if (currentOriginal == null) return;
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

              const outcome = await withPopupDeadline(
                () =>
                  this.handleAdClick(
                    newPage,
                    userAgent,
                    target,
                    dryRun,
                    newPageTracker,
                  ),
                POPUP_HANDLE_TIMEOUT_MS,
                () => {
                  console.warn(
                    `${displayName} popup handling timed out after ${POPUP_HANDLE_TIMEOUT_MS}ms; closing tab`,
                  );
                  if (!newPage.isClosed()) {
                    void newPage.close().catch(() => undefined);
                  }
                },
              );
              if (outcome.value) capturedAds.push(outcome.value);
              return;
            }

            // Tabunder: swap activePage to the new publisher tab, process the
            // original tab as the ad.
            if (handledPages.has(currentOriginal)) return;
            handledPages.add(currentOriginal);
            popupsCaptured += 1;
            activePage = newPage;

            if (context != null) {
              await spoofWindowsChrome(context, activePage, userAgent, {
                skipWebGL: true,
              }).catch(() => undefined);
            }
            await blockGoogleAnalytics(activePage).catch(() => undefined);
            await blockMailtoLinks(activePage).catch(() => undefined);

            const outcome = await withPopupDeadline(
              () =>
                this.handleAdClick(
                  currentOriginal,
                  userAgent,
                  target,
                  dryRun,
                ),
              POPUP_HANDLE_TIMEOUT_MS,
              () => {
                console.warn(
                  `${displayName} tabunder handling timed out after ${POPUP_HANDLE_TIMEOUT_MS}ms; closing tab`,
                );
                if (!currentOriginal.isClosed()) {
                  void currentOriginal.close().catch(() => undefined);
                }
              },
            );
            if (outcome.value) capturedAds.push(outcome.value);
          } catch (error) {
            console.error(`Error handling ${displayName} ad popup:`, error);
          }
        })();

        popupPromises.push(task);
      });

      // Trigger clicks with human-like delays; stop early once maxPopups reached.
      for (let i = 0; i < maxClicks && popupsCaptured < maxPopups && !this.huntCancelled; i++) {
        if (activePage.isClosed()) {
          break;
        }
        try {
          await this.performTriggerClick(activePage, target, i);
          const delayMs = randomInt(4, 8) * 1000;
          const waitUntil = Date.now() + delayMs;
          while (
            Date.now() < waitUntil &&
            popupsCaptured < maxPopups &&
            !this.huntCancelled &&
            !activePage.isClosed()
          ) {
            await activePage
              .waitForTimeout(Math.min(500, waitUntil - Date.now()))
              .catch(() => undefined);
          }
        } catch (clickError) {
          if (!this.huntCancelled) {
            console.log(`${displayName} click ${i + 1} failed:`, clickError);
          }
        }
      }
    } catch (error) {
      if (this.huntCancelled) {
        return {
          status: "failed",
          target: target.name,
          url: target.url,
          popupsCaptured,
          ads: capturedAds,
          reason: "cancelled",
        };
      }
      console.error(`Error navigating to site with ${displayName} ads:`, error);
      await logHunterEvent(hunterType, "error", `Navigation error: ${error}`, {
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
      await activePage?.close().catch(() => undefined);
      await context?.close().catch(() => undefined);
      await this.close();
    }

    if (this.huntCancelled) {
      return {
        status: "failed",
        target: target.name,
        url: target.url,
        popupsCaptured,
        ads: capturedAds,
        reason: "cancelled",
      };
    }

    await logHunterEvent(hunterType, "cycle_end", `${displayName} hunt complete`, {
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
    target: PopunderTarget,
    dryRun: boolean,
    existingTracker?: Awaited<ReturnType<typeof trackRedirectionPath>>,
  ): Promise<PopunderCapturedAd | null> {
    const { hunterType, displayName } = this.hunterConfig;
    const initialPopupUrl = page.url();
    const redirectTracker =
      existingTracker ?? (await trackRedirectionPath(page, initialPopupUrl));

    const skipWhitelistedEarly = async (whitelistedUrl: string): Promise<null> => {
      const tracked = redirectTracker
        .getPath()
        .filter((u) => typeof u === "string" && /^https?:\/\//i.test(u));
      const adUrl =
        tracked[0] ||
        (/^https?:\/\//i.test(initialPopupUrl) ? initialPopupUrl : whitelistedUrl);
      console.log(
        `✅ Whitelisted domain detected early: ${whitelistedUrl} - Skipping ${displayName} popup load/classification`,
      );
      if (!dryRun) {
        await logHunterEvent(
          hunterType,
          "whitelisted",
          `Whitelisted: ${whitelistedUrl}`,
          {
            target: target.name,
            url: adUrl,
            final_url: whitelistedUrl,
          },
        );
      }
      return null;
    };

    try {
      if (!page.isClosed() && aiClassifierService.isWhitelisted(page.url())) {
        return await skipWhitelistedEarly(page.url());
      }

      await spoofWindowsChrome(page.context(), page, userAgent, {
        skipWebGL: true,
      }).catch(() => undefined);
      await blockGoogleAnalytics(page).catch(() => undefined);
      await blockMailtoLinks(page).catch(() => undefined);

      const signalService = createSignalService();
      let screenshot: Buffer | null = null;
      let html: string | null = null;
      let redirectionPath: string[] = [];
      let signals: DetectedSignals = createEmptySignals();

      await signalService.attachApiListeners(page);
      const loadOutcome = await waitForPopupLoadOrWhitelist(
        page,
        POPUP_LOAD_TIMEOUT_MS,
      );
      if (loadOutcome.whitelisted) {
        return await skipWhitelistedEarly(loadOutcome.url);
      }

      await simulateRandomMouseMovements(page).catch(() => undefined);
      await page.waitForTimeout(POPUP_SETTLE_MS);

      if (!page.isClosed() && aiClassifierService.isWhitelisted(page.url())) {
        return await skipWhitelistedEarly(page.url());
      }

      const gateResult = await followClickGates(page);
      if (gateResult.hops > 0) {
        const gateLoad = await waitForPopupLoadOrWhitelist(
          page,
          POPUP_GATE_LOAD_TIMEOUT_MS,
        );
        if (gateLoad.whitelisted) {
          return await skipWhitelistedEarly(gateLoad.url);
        }
        await simulateRandomMouseMovements(page).catch(() => undefined);
        await page.waitForTimeout(3_000);
      }

      if (!page.isClosed() && aiClassifierService.isWhitelisted(page.url())) {
        return await skipWhitelistedEarly(page.url());
      }

      screenshot = await page.screenshot({ timeout: POPUP_SCREENSHOT_TIMEOUT_MS });
      html = await raceWithTimeout(
        page.content(),
        POPUP_CONTENT_TIMEOUT_MS,
        `${displayName} popup page.content()`,
      );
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
        console.log(`${displayName} popup never committed an http(s) URL, skipping`);
        return null;
      }

      if (aiClassifierService.isWhitelisted(finalUrl)) {
        return await skipWhitelistedEarly(finalUrl);
      }

      await raceWithTimeout(
        signalService.detectAllSignals(page, finalUrl),
        POPUP_SIGNALS_TIMEOUT_MS,
        `${displayName} popup detectAllSignals()`,
      ).catch(() => undefined);
      signals = signalService.getSignals();

      if (signalService.hasWeightedSignal()) {
        console.log(`🚨 Weighted signals detected for ${displayName} popup:`, signals);
      }

      const adUrl =
        redirectionPath[0] ||
        (/^https?:\/\//i.test(initialPopupUrl) ? initialPopupUrl : finalUrl);
      const cookies = await page.context().cookies([finalUrl]).catch(() => []);
      console.log(`${displayName} popup captured: ${adUrl} -> ${finalUrl}`);

      return await this.processCapturedAd(
        target,
        adUrl,
        screenshot,
        html,
        redirectionPath,
        signals,
        dryRun,
        cookies,
      );
    } catch (error) {
      if (!this.huntCancelled) {
        console.log(`Error handling ${displayName} ad popup: ${error}`);
      }
      return null;
    } finally {
      await page.close().catch(() => undefined);
    }
  }

  private async processCapturedAd(
    target: PopunderTarget,
    adUrl: string,
    screenshot: Buffer,
    html: string,
    redirectionPath: string[],
    signals: DetectedSignals,
    dryRun: boolean,
    cookies?: Cookie[],
  ): Promise<PopunderCapturedAd | null> {
    const { hunterType, displayName, alertType } = this.hunterConfig;
    const finalUrl = redirectionPath[redirectionPath.length - 1] || adUrl;

    console.log(`${displayName} ad ${adUrl} redirected to ${finalUrl}`);

    // A popunder/tabunder already left the publisher origin, so a 1-hop path
    // (e.g. fast 302 before listener attached) is still a real ad destination.
    if (redirectionPath.length === 0 || !/^https?:\/\//i.test(finalUrl)) {
      console.log(
        `${displayName} ad ${adUrl} had no valid http(s) destination, skipping`,
      );
      await logHunterEvent(hunterType, "ad_skipped", `No valid destination URL`, {
        target: target.name,
        url: adUrl,
        final_url: finalUrl,
      });
      return null;
    }

    if (aiClassifierService.isWhitelisted(finalUrl)) {
      console.log(
        `✅ Whitelisted domain detected: ${finalUrl} - Skipping ${displayName} ad processing`,
      );
      await logHunterEvent(hunterType, "whitelisted", `Whitelisted: ${finalUrl}`, {
        target: target.name,
        url: adUrl,
        final_url: finalUrl,
      });
      return null;
    }

    const classifierResult = await aiClassifierService.runInference(screenshot);

    const { isScam: rawIsScam, confidenceScore } = classifierResult;
    const decision = decideScam(rawIsScam, confidenceScore, signals);
    const isScam = decision.isScam;

    await logHunterEvent(hunterType, "classification", `Classified ${finalUrl}`, {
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
        `[${hunterType} dry-run] ${adUrl} -> ${finalUrl} ` +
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
          sourceType: hunterType,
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
      let preservedConfirmedScam = false;

      try {
        await client.query("BEGIN");

        const existingDestId = await hunterService.findExistingDestination(
          finalUrl,
          hunterType,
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
              hunterType,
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

          console.log(`New ${displayName} record: ${adUrl} -> ${finalUrl}`);
          await logHunterEvent(
            hunterType,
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
          // Never downgrade an already-confirmed scam back to clean when a
          // follow-up revisit (e.g. a decoy/unkeyed popup) loads clean.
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
          preservedConfirmedScam =
            !finalIsScam && updateResult.rows[0]?.is_scam === true;

          console.log(
            `Updated last_seen for existing destination: ${finalUrl}`,
          );
        }

        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK");
        console.error(`Database error: ${error}`);
        await logHunterEvent(hunterType, "error", `Database error: ${error}`, {
          target: target.name,
          url: adUrl,
        });
        throw error;
      } finally {
        client.release();
      }

      if (persistedAdId != null && !preservedConfirmedScam) {
        await decisionModelService.updateAdSummary(
          persistedAdId,
          savedDecisionModel,
        );
      }

      // Alerting and adding happen outside the DB transaction so browser work
      // never holds Postgres locks.
      if (!finalIsScam) {
        maybeEnqueuePushCandidate({
          finalUrl,
          initialUrl: adUrl,
          html,
          signals,
          sourceHunter: hunterType,
          isScam: finalIsScam,
          referer: extractRefererFromRedirectPath(redirectionPath, finalUrl, adUrl),
          cookies,
        });
      }

      if (finalIsScam) {
        const cloakerCandidate = hunterService.findCloakerCandidate(
          redirectionPath,
          finalUrl,
        );

        if (isNewDestination) {
          await sendAlert({
            type: alertType,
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
            hunterType,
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
            await sendCloakerAddedAlert(cloakerCandidate, displayName, strategy);
            console.log(
              `Added cloaker to redirect checker: ${cloakerCandidate}`,
            );
            await logHunterEvent(
              hunterType,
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
      console.error(`Error in ${displayName} hunter: ${error}`);
      await logHunterEvent(hunterType, "error", `Error: ${error}`, {
        target: target.name,
        url: adUrl,
      });
      return null;
    }
  }
}
