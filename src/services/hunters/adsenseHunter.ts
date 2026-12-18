import crypto from "crypto";
import { Browser, Frame, Page } from "patchright";
import { readConfig, type AdsenseTargetConfig } from "../../config.js";
import {
  blockGoogleAnalytics,
  parseProxy,
  spoofWindowsChrome,
} from "../../utils/playwrightUtilities.js";
import {
  canonicalizeAdDestinationForDedupe,
  extractAdDestinationUrl,
} from "../../utils/urlUtils.js";
import { BrowserManagerService } from "../browser/browserManagerService.js";
import { decideScam } from "../classification/scamDecision.js";
import { decisionModelService } from "../classification/decisionModelService.js";
import { logHunterEvent } from "../logging/hunterEventLogger.js";
import { aiClassifierService } from "../classification/aiClassifierService.js";
import {
  hunterService,
  ProcessAdResult,
} from "./hunterService.js";
import { sendAlert, sendCloakerAddedAlert } from "../core/alertService.js";
import { trySightingAdd } from "../redirects/redirectAddService.js";
import pool from "../../dbPool.js";

export interface AdsenseTarget {
  name: string;
  url: string;
  /** Present with a data-google-query-id attribute only once GPT filled the slot. */
  filledSlotSelector: string;
  /** Consent control to dismiss before waiting for fill, when the target shows one. */
  consentSelector?: string;
  /**
   * Selector for the ad iframes to inspect. When present, only these frames
   * and their descendants are scanned; the rest of the page is usually a
   * forest of cookie-sync/tracking frames.
   */
  adFrameSelector?: string;
  /** Navigation wait strategy. Defaults to "load" for older targets. */
  waitUntil?: "load" | "domcontentloaded";
  /** Extra time after a slot fills so sibling slots can fill too. */
  postFillSettleMs?: number;
}

export const IZITO_TARGET: AdsenseTarget = {
  name: "izito",
  url: "https://www.izito.com/",
  filledSlotSelector: "div#slot-1[data-google-query-id]",
  consentSelector: "#cookie-consent__accept",
};

/**
 * 123greetings uses Google Ad Manager slots with AdPushup header bidding.
 * The GPT slot divs receive data-google-query-id when filled, and the
 * creatives expose Google click URLs with the landing page in `adurl`.
 */
export const GREETINGS_123_TARGET: AdsenseTarget = {
  name: "123greetings",
  url: "https://www.123greetings.com/",
  filledSlotSelector: [
    "div#div-gpt-mrec1[data-google-query-id]",
    "div#div-gpt-mrec2[data-google-query-id]",
    "div#div-gpt-topbanner[data-google-query-id]",
    'iframe[name*="/Anchor_"][data-load-complete="true"]',
  ].join(", "),
  adFrameSelector: [
    'div[id^="div-gpt"] iframe',
    'iframe[name^="google_ads_iframe_"]',
    'iframe[id^="google_ads_iframe_"]',
  ].join(", "),
  waitUntil: "domcontentloaded",
  postFillSettleMs: 1_500,
};

export const GENERIC_GPT_ADSENSE_FILLED_SELECTOR = [
  "[data-google-query-id]",
  'ins.adsbygoogle[data-ad-status="filled"]',
  'iframe[id^="google_ads_iframe_"]',
  'iframe[name^="google_ads_iframe_"]',
].join(", ");

export const GENERIC_GPT_ADSENSE_FRAME_SELECTOR = [
  'iframe[id^="google_ads_iframe_"]',
  'iframe[name^="google_ads_iframe_"]',
  "ins.adsbygoogle iframe",
  "[data-google-query-id] iframe",
].join(", ");

/** Default target used by the scheduled hunter when adsenseTargets is omitted. */
export const DEFAULT_ADSENSE_TARGET = GREETINGS_123_TARGET;

export function createAdsenseTarget(entry: AdsenseTargetConfig): AdsenseTarget {
  if (typeof entry === "string") {
    const trimmed = entry.trim();
    const host = new URL(trimmed).hostname.replace(/^www\./i, "").toLowerCase();
    if (host === "123greetings.com" && (trimmed === GREETINGS_123_TARGET.url || trimmed === "https://www.123greetings.com")) {
      return GREETINGS_123_TARGET;
    }
    return {
      name: host,
      url: trimmed,
      filledSlotSelector: GENERIC_GPT_ADSENSE_FILLED_SELECTOR,
      adFrameSelector: GENERIC_GPT_ADSENSE_FRAME_SELECTOR,
      waitUntil: "domcontentloaded",
      postFillSettleMs: 2_000,
    };
  }

  const trimmed = entry.url.trim();
  const host = new URL(trimmed).hostname.replace(/^www\./i, "").toLowerCase();
  const isDefaultGreetings =
    host === "123greetings.com" &&
    entry.filledSlotSelector === undefined &&
    entry.adFrameSelector === undefined;

  return {
    name: entry.name?.trim() || host,
    url: trimmed,
    filledSlotSelector:
      entry.filledSlotSelector ??
      (isDefaultGreetings
        ? GREETINGS_123_TARGET.filledSlotSelector
        : GENERIC_GPT_ADSENSE_FILLED_SELECTOR),
    consentSelector: entry.consentSelector,
    adFrameSelector:
      entry.adFrameSelector ??
      (isDefaultGreetings
        ? GREETINGS_123_TARGET.adFrameSelector
        : GENERIC_GPT_ADSENSE_FRAME_SELECTOR),
    waitUntil: entry.waitUntil ?? "domcontentloaded",
    postFillSettleMs: entry.postFillSettleMs ?? (isDefaultGreetings ? 1_500 : 2_000),
  };
}

export function resolveAdsenseTargets(
  configured?: AdsenseTargetConfig[],
): AdsenseTarget[] {
  if (!configured || configured.length === 0) {
    return [DEFAULT_ADSENSE_TARGET];
  }
  return configured.map(createAdsenseTarget);
}

export type AdsenseHuntStatus = "no_fill" | "processed" | "skipped" | "failed";

export interface AdsenseHuntOptions {
  target?: AdsenseTarget;
  /** Maximum number of extracted ad links to visit in one cycle. */
  maxAds?: number;
  /** Classify and log only; skip database writes, alerts, and redirect adds. */
  dryRun?: boolean;
}

export interface AdsenseHuntResult {
  status: AdsenseHuntStatus;
  target: string;
  initialUrl?: string;
  finalUrl?: string;
  redirectionPath?: string[];
  isScam?: boolean;
  confidenceScore?: number;
  reason?: string;
}

export interface ExtractedAdLink {
  url: string;
  source: "adurl" | "ds_dest_url" | "maxdest" | "redir" | "raw";
  text: string;
}

export interface AdClickCandidate {
  text: string;
  href: string | null;
  area: number;
  hasImage: boolean;
  visible: boolean;
}

const AD_FILL_TIMEOUT_MS = 20_000;
const PAGE_LOAD_TIMEOUT_MS = 30_000;
const CONSENT_CLICK_TIMEOUT_MS = 5_000;
const FRAME_EVAL_TIMEOUT_MS = 3_000;
const WINDOW_STOP_TIMEOUT_MS = 2_000;
const RECENT_CLEAN_COOLDOWN_HOURS = 24;
export const MAX_ADS_PER_CYCLE = 3;
/** Navigation + classification budget for one hunt, under the scheduler's 150s cap. */
const CYCLE_BUDGET_MS = 60_000;
const ANCHOR_SELECTOR = "a[href]";

function withFallbackTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  fallback: T,
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise.catch(() => fallback),
    new Promise<T>((resolve) => {
      timer = setTimeout(() => resolve(fallback), timeoutMs);
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

/**
 * Selects up to `maxAds` links to process this cycle, preferring destinations
 * not recently seen clean. If every link on the page was seen clean recently,
 * falls back to checking at most one link so rotation still samples creatives.
 */
export function selectLinksForCycle(
  links: ExtractedAdLink[],
  recentCleanKeys: Set<string>,
  maxAds: number = MAX_ADS_PER_CYCLE,
): ExtractedAdLink[] {
  if (links.length === 0 || maxAds <= 0) {
    return [];
  }

  const unseen: ExtractedAdLink[] = [];
  const recent: ExtractedAdLink[] = [];

  for (const link of links) {
    const key = canonicalizeAdDestinationForDedupe(link.url);
    if (recentCleanKeys.has(key)) {
      recent.push(link);
    } else {
      unseen.push(link);
    }
  }

  if (unseen.length > 0) {
    return unseen.slice(0, maxAds);
  }

  return recent.slice(0, 1);
}

const CTA_TEXT_PATTERN = /c[o0]ntinue|download|learn more|click here|visit/i;
const UTILITY_HREF_PATTERN =
  /adssettings\.google|google\.com\/settings\/ads|myadcenter|support\.google|\/privacy/i;
const MIN_CANDIDATE_AREA = 400;

function isUtilityHref(href: string | null): boolean {
  return href != null && UTILITY_HREF_PATTERN.test(href);
}

/**
 * Orders eligible creative anchors most-likely-to-be-a-link first: CTA text,
 * then image-bearing, then largest. Utility links (AdChoices, ad settings,
 * privacy) are excluded so they are never extracted as destinations.
 */
export function rankAdCandidatesOrdered(
  candidates: AdClickCandidate[],
): number[] {
  const eligible = candidates
    .map((candidate, index) => ({ candidate, index }))
    .filter(({ candidate }) => candidate.visible)
    .filter(({ candidate }) => candidate.area >= MIN_CANDIDATE_AREA)
    .filter(({ candidate }) => !isUtilityHref(candidate.href));

  eligible.sort((a, b) => {
    const ctaA = CTA_TEXT_PATTERN.test(a.candidate.text) ? 1 : 0;
    const ctaB = CTA_TEXT_PATTERN.test(b.candidate.text) ? 1 : 0;
    if (ctaA !== ctaB) return ctaB - ctaA;

    const imageA = a.candidate.hasImage ? 1 : 0;
    const imageB = b.candidate.hasImage ? 1 : 0;
    if (imageA !== imageB) return imageB - imageA;

    return b.candidate.area - a.candidate.area;
  });

  return eligible.map(({ index }) => index);
}

/**
 * Picks the index of the element most likely to be the creative's call to
 * action. Kept for ranking unit coverage; extraction uses the ordered list.
 */
export function rankAdCandidates(candidates: AdClickCandidate[]): number | null {
  const ordered = rankAdCandidatesOrdered(candidates);
  return ordered.length > 0 ? ordered[0] : null;
}

/**
 * Returns the visible area of a frame. Some creatives (notably 123greetings'
 * bottom anchor and side rails) have anchors with a 0x0 rect even though the
 * containing iframe is visible, so the frame area is the useful fallback.
 */
async function getFrameArea(frame: Frame): Promise<number> {
  const boxArea = await withFallbackTimeout(
    (async () => {
      const element = await frame.frameElement();
      const box = await element.boundingBox();
      if (box != null && box.width > 0 && box.height > 0) {
        return box.width * box.height;
      }
      return 0;
    })(),
    FRAME_EVAL_TIMEOUT_MS,
    0,
  );
  if (boxArea > 0) {
    return boxArea;
  }

  return withFallbackTimeout(
    frame
      .evaluate(() => ({
        width: window.innerWidth,
        height: window.innerHeight,
      }))
      .then((viewport) => Math.max(0, viewport.width * viewport.height)),
    FRAME_EVAL_TIMEOUT_MS,
    0,
  );
}

/**
 * Collects the ad-slot frames to scan. When a target supplies an ad-frame
 * selector, only those frames and their descendants are used; scanning every
 * frame on an ad-heavy page mostly finds cookie-sync and tracking iframes.
 */
async function collectAdFrames(
  page: Page,
  target?: AdsenseTarget,
): Promise<Frame[]> {
  const mainFrame = page.mainFrame();
  const roots: Frame[] = [];

  if (target?.adFrameSelector != null) {
    const handles = await page.$$(target.adFrameSelector);
    for (const handle of handles) {
      try {
        const frame = await handle.contentFrame();
        if (frame != null) {
          roots.push(frame);
        }
      } catch {
        // The iframe may be detached while the ad slot refreshes.
      }
    }
  }

  if (roots.length === 0) {
    return page.frames().filter((frame) => frame !== mainFrame);
  }

  const seen = new Set<Frame>();
  const frames: Frame[] = [];
  const walk = (frame: Frame) => {
    if (frame === mainFrame || seen.has(frame)) {
      return;
    }
    seen.add(frame);
    frames.push(frame);
    for (const child of frame.childFrames()) {
      walk(child);
    }
  };

  for (const root of roots) {
    walk(root);
  }

  return frames;
}

async function collectAdCandidates(
  page: Page,
  target?: AdsenseTarget,
): Promise<AdClickCandidate[]> {
  const candidates: AdClickCandidate[] = [];
  const frames = await collectAdFrames(page, target);

  for (const frame of frames) {
    const frameArea = await getFrameArea(frame);
    if (frameArea <= 0) {
      continue;
    }

    try {
      const frameCandidates = await withFallbackTimeout<AdClickCandidate[] | null>(
        frame.evaluate((selector) => {
          return Array.from(document.querySelectorAll(selector)).map((element) => {
            const rect = element.getBoundingClientRect();
            const style = window.getComputedStyle(element);
            return {
              text: (element.textContent ?? "").trim().slice(0, 120),
              href: (element as HTMLAnchorElement).href,
              area: rect.width * rect.height,
              hasImage: element.querySelector("img, svg, picture") != null,
              visible:
                style.visibility !== "hidden" &&
                style.display !== "none" &&
                style.opacity !== "0",
            };
          });
        }, ANCHOR_SELECTOR),
        FRAME_EVAL_TIMEOUT_MS,
        null,
      );

      if (frameCandidates == null) {
        continue;
      }

      for (const candidate of frameCandidates) {
        candidates.push({
          ...candidate,
          // A 0x0 anchor inside a visible ad iframe is still a real ad link.
          area: candidate.area > 0 ? candidate.area : frameArea,
        });
      }
    } catch (error) {
      console.warn(`Failed to read ad candidates from frame: ${error}`);
    }
  }

  return candidates;
}

/**
 * Extracts the destinations advertised in the creative frames, ranked best
 * first and deduplicated by a stable destination key. No clicking: the anchor
 * href is the exact URL the browser would have opened.
 */
export async function extractAdLinks(
  page: Page,
  target?: AdsenseTarget,
): Promise<ExtractedAdLink[]> {
  const candidates = await collectAdCandidates(page, target);
  const ordered = rankAdCandidatesOrdered(candidates);
  const links: ExtractedAdLink[] = [];
  const seen = new Set<string>();

  for (const index of ordered) {
    const { href, text } = candidates[index];
    if (href == null) {
      continue;
    }

    // Keep landing-page query params (e.g. gclid/utm/campaignid) intact on the
    // unwrapped URL so landing-page cloakers still trigger, while canonicalizing
    // separately for deduplication.
    const extracted = extractAdDestinationUrl(href, {
      fallbackToRawHref: true,
      stripTrackingParams: false,
    });
    if (extracted == null) {
      continue;
    }

    const dedupeKey = canonicalizeAdDestinationForDedupe(extracted.url);
    if (seen.has(dedupeKey)) {
      continue;
    }

    seen.add(dedupeKey);
    links.push({ url: extracted.url, source: extracted.source, text });
  }

  // Prefer destinations we could unwrap; raw tracker URLs are the fallback.
  const sourcePriority: Record<ExtractedAdLink["source"], number> = {
    adurl: 0,
    ds_dest_url: 0,
    maxdest: 0,
    redir: 0,
    raw: 1,
  };
  links.sort((a, b) => sourcePriority[a.source] - sourcePriority[b.source]);

  return links;
}

export async function isSlotFilled(
  page: Page,
  target: AdsenseTarget,
): Promise<boolean> {
  return (await page.$(target.filledSlotSelector)) != null;
}

export async function waitForSlotFill(
  page: Page,
  target: AdsenseTarget,
  timeoutMs: number = AD_FILL_TIMEOUT_MS,
): Promise<boolean> {
  try {
    await page.waitForSelector(target.filledSlotSelector, { timeout: timeoutMs });
    return true;
  } catch {
    return false;
  }
}

export class AdsenseHunter {
  private browser: Browser | null = null;

  async init(): Promise<void> {
    // Browser is launched lazily per hunt and closed once ad links are extracted.
  }

  private async launchBrowser(): Promise<Browser> {
    await this.close();
    const browser = await BrowserManagerService.createBrowserWithRetry(
      false,
      3,
      "AdsenseHunter",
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
    console.warn("Cancelling AdsenseHunter browser...");
    const browser = this.browser;
    this.browser = null;
    await BrowserManagerService.cancelBrowser(browser, "AdsenseHunter");
  }

  async huntAdsenseAds(options: AdsenseHuntOptions = {}) {
    return this.huntAdsenseAdsInternal(options);
  }

  private async pickTarget(override?: AdsenseTarget): Promise<AdsenseTarget> {
    if (override != null) {
      return override;
    }

    try {
      const config = await readConfig();
      const targets = resolveAdsenseTargets(config.adsenseTargets);
      return targets[crypto.randomInt(targets.length)];
    } catch (error) {
      console.warn(`Failed to read adsenseTargets config, using default target: ${error}`);
      return DEFAULT_ADSENSE_TARGET;
    }
  }

  private async huntAdsenseAdsInternal(
    options: AdsenseHuntOptions,
  ): Promise<AdsenseHuntResult> {
    const target = await this.pickTarget(options.target);
    const maxAds = options.maxAds ?? MAX_ADS_PER_CYCLE;

    let browser: Browser;
    try {
      browser = await this.launchBrowser();
    } catch (error) {
      console.error("Browser failed to launch - adsense hunter failed:", error);
      await logHunterEvent("adsense", "error", `Browser launch failed: ${error}`);
      return { status: "failed", target: target.name, reason: "browser unavailable" };
    }

    if (!browser.isConnected()) {
      await this.close();
      console.error("Browser disconnected immediately - adsense hunter failed");
      await logHunterEvent("adsense", "error", "Browser not initialized or crashed");
      return { status: "failed", target: target.name, reason: "browser unavailable" };
    }

    let links: ExtractedAdLink[] = [];

    // Phase 1: Load the publisher page, extract ad links, and immediately close
    // the publisher page/context AND browser so heavy ad iframes stop consuming
    // CPU/RAM/GPU before hunterService.processAd() launches its processor browser.
    let context: Awaited<ReturnType<Browser["newContext"]>> | null = null;
    let page: Page | null = null;

    try {
      context = await browser.newContext({
        proxy: await parseProxy("hunter"),
        viewport: null,
      });
      page = await context.newPage();

      await spoofWindowsChrome(context, page);
      await blockGoogleAnalytics(page);

      console.log(`Adsense hunter visiting ${target.url}`);
      await logHunterEvent("adsense", "cycle_start", `Visiting ${target.name}`, {
        target: target.name,
        url: target.url,
      });

      await page.goto(target.url, {
        waitUntil: target.waitUntil ?? "load",
        timeout: PAGE_LOAD_TIMEOUT_MS,
      });
      await this.acceptConsent(page, target);

      if (!(await waitForSlotFill(page, target))) {
        console.log(`Adsense hunter: no fill on ${target.name}`);
        await logHunterEvent("adsense", "ad_skipped", "no_fill", {
          target: target.name,
        });
        return { status: "no_fill", target: target.name };
      }

      // Let the other slots on the page fill after the first one appears.
      await page.waitForTimeout(target.postFillSettleMs ?? 3_000);

      // Freeze ongoing header-bidding refreshes while we inspect ad frames.
      await withFallbackTimeout(
        page.evaluate(() => window.stop()),
        WINDOW_STOP_TIMEOUT_MS,
        undefined,
      );

      links = await extractAdLinks(page, target);
    } catch (error) {
      console.error(`Adsense hunter error: ${error}`);
      await logHunterEvent("adsense", "error", `Hunt failed: ${error}`, {
        target: target.name,
      });
      return { status: "failed", target: target.name, reason: String(error) };
    } finally {
      await page?.close().catch(() => undefined);
      await context?.close().catch(() => undefined);
      await this.close();
    }

    try {
      console.log(
        `Adsense hunter extracted ${links.length} ad link(s) from ${target.name}`,
      );

      if (links.length === 0) {
        await logHunterEvent("adsense", "ads_found", `Extracted 0 ad link(s)`, {
          target: target.name,
          count: 0,
          urls: [],
        });
        await logHunterEvent("adsense", "ad_skipped", "no ad links extracted", {
          target: target.name,
        });
        return { status: "skipped", target: target.name, reason: "no ad links extracted" };
      }

      const recentCleanKeys = options.dryRun
        ? new Set<string>()
        : await this.getRecentlySeenCleanKeys(links);
      const selectedLinks = selectLinksForCycle(links, recentCleanKeys, maxAds);

      await logHunterEvent("adsense", "ads_found", `Extracted ${links.length} ad link(s)`, {
        target: target.name,
        count: links.length,
        selected_count: selectedLinks.length,
        recent_clean_skipped: links.length - selectedLinks.length,
        urls: selectedLinks.map((link) => link.url),
      });

      const deadline = Date.now() + CYCLE_BUDGET_MS;
      let lastResult: AdsenseHuntResult | null = null;

      for (const link of selectedLinks) {
        if (Date.now() >= deadline) {
          await logHunterEvent("adsense", "ad_skipped", "cycle budget exhausted", {
            target: target.name,
            url: link.url,
          });
          break;
        }

        await logHunterEvent("adsense", "link_extracted", "Extracted ad link", {
          target: target.name,
          source: link.source,
          url: link.url,
          text: link.text,
        });

        if (!options.dryRun && (await this.isKnownScamAd(link.url))) {
          console.log(`Skipping already known scam ad: ${link.url}`);
          await logHunterEvent("adsense", "ad_skipped", "known scam", {
            target: target.name,
            url: link.url,
          });
          continue;
        }

        const result = await hunterService.processAd(link.url, target.url);
        if (result == null) {
          console.log(`Adsense hunter failed to process ${link.url}`);
          await logHunterEvent("adsense", "ad_skipped", "navigation failed", {
            target: target.name,
            url: link.url,
          });
          continue;
        }

        lastResult = await this.processAdResult(
          target,
          link.url,
          result,
          options.dryRun ?? false,
        );
      }

      return (
        lastResult ?? {
          status: "skipped",
          target: target.name,
          reason: "no ads processed",
        }
      );
    } catch (error) {
      console.error(`Adsense hunter error: ${error}`);
      await logHunterEvent("adsense", "error", `Hunt failed: ${error}`, {
        target: target.name,
      });
      return { status: "failed", target: target.name, reason: String(error) };
    }
  }

  private async processAdResult(
    target: AdsenseTarget,
    adUrl: string,
    result: ProcessAdResult,
    dryRun: boolean,
  ): Promise<AdsenseHuntResult> {
    const { screenshot, html, redirectionPath, signals } = result;
    const finalUrl = redirectionPath[redirectionPath.length - 1] || adUrl;

    if (aiClassifierService.isWhitelisted(finalUrl)) {
      console.log(`✅ Whitelisted domain detected: ${finalUrl} - Skipping adsense processing`);
      await logHunterEvent("adsense", "whitelisted", `Whitelisted: ${finalUrl}`, {
        target: target.name,
        url: adUrl,
        final_url: finalUrl,
      });
      return { status: "skipped", target: target.name, initialUrl: adUrl, finalUrl, reason: "whitelisted" };
    }

    const { isScam: rawIsScam, confidenceScore } = await aiClassifierService.runInference(screenshot);
    const decision = decideScam(rawIsScam, confidenceScore, signals);
    const isScam = decision.isScam;

    await logHunterEvent("adsense", "classification", `Classified ${finalUrl}`, {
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
        `[adsense dry-run] ${adUrl} -> ${finalUrl} ` +
          `(isScam=${isScam}, confidence=${confidenceScore.toFixed(3)}, ` +
          `signals=${decision.hasSignal}, reason=${decision.reason ?? "none"})`,
      );
      return {
        status: "processed",
        target: target.name,
        initialUrl: adUrl,
        finalUrl,
        redirectionPath,
        isScam,
        confidenceScore,
        reason: "dry run",
      };
    }

    const savedDecisionModel = await aiClassifierService.saveData(
      finalUrl,
      screenshot,
      html,
      rawIsScam,
      confidenceScore,
      {
        sourceType: "adsense",
        sourceId: target.name,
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
    let isStatusChange = false;
    let persistedAdId: string | null = null;

    const client = await pool.connect();
    try {
      await client.query("BEGIN");

      const canonicalAdUrl = canonicalizeAdDestinationForDedupe(adUrl);
      const existingResult = await client.query(
        `SELECT id, is_scam
         FROM ads
         WHERE ad_type = 'adsense'
           AND (
             initial_url = $1
             OR regexp_replace(initial_url, '\\?.*$', '')
                = regexp_replace($1, '\\?.*$', '')
           )
         ORDER BY last_seen DESC
         LIMIT 1`,
        [canonicalAdUrl],
      );
      const existingAd = existingResult.rows[0];

      if (existingAd) {
        persistedAdId = existingAd.id;
        await client.query(
          `UPDATE ads SET
             last_seen = CURRENT_TIMESTAMP,
             last_updated = CURRENT_TIMESTAMP,
             final_url = $1,
             redirect_path = $2,
             classifier_is_scam = $3,
             confidence_score = $4,
             signal_fullscreen = $5,
             signal_keyboard_lock = $6,
             signal_pointer_lock = $7,
             signal_third_party_hosting = $8,
             signal_ip_address = $9,
             signal_page_frozen = $10,
             signal_worker_bomb = $11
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
          ],
        );

        if (existingAd.is_scam !== finalIsScam) {
          isStatusChange = true;
          await client.query(`UPDATE ads SET is_scam = $1 WHERE id = $2`, [
            finalIsScam,
            existingAd.id,
          ]);

          const reason = finalIsScam
            ? `Changed to scam with confidence ${(confidenceScore * 100).toFixed(1)}%`
            : `No longer classified as scam (confidence: ${(confidenceScore * 100).toFixed(1)}%)`;

          await client.query(
            `INSERT INTO ad_status_history
               (ad_id, previous_status, new_status, classifier_is_scam, confidence_score, reason)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [existingAd.id, existingAd.is_scam, finalIsScam, rawIsScam, confidenceScore, reason],
          );
        }

        console.log(`Updated existing adsense ad: ${existingAd.id}`);
      } else {
        isNewDestination = true;
        const adId = crypto.randomUUID();
        persistedAdId = adId;
        await client.query(
          `INSERT INTO ads
           (id, ad_type, initial_url, final_url, redirect_path, classifier_is_scam, confidence_score, is_scam,
            signal_fullscreen, signal_keyboard_lock, signal_pointer_lock, signal_third_party_hosting, signal_ip_address, signal_page_frozen, signal_worker_bomb)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)`,
          [
            adId,
            "adsense",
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

        console.log(`New adsense record: ${adUrl} -> ${finalUrl}`);
      }

      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      console.error(`Adsense database error: ${error}`);
      await logHunterEvent("adsense", "error", `Database error: ${error}`, {
        target: target.name,
        url: adUrl,
      });
      return {
        status: "failed",
        target: target.name,
        initialUrl: adUrl,
        finalUrl,
        reason: String(error),
      };
    } finally {
      client.release();
    }

    if (persistedAdId != null) {
      await decisionModelService.updateAdSummary(
        persistedAdId,
        savedDecisionModel,
      );
    }

    if (isNewDestination) {
      await logHunterEvent("adsense", "ad_processed", `New ad: ${finalIsScam ? "SCAM" : "clean"}`, {
        target: target.name,
        url: adUrl,
        final_url: finalUrl,
        is_scam: finalIsScam,
        confidence: confidenceScore,
      });
    }

    if (isStatusChange) {
      await logHunterEvent("adsense", "status_changed", `Status changed to ${finalIsScam}`, {
        target: target.name,
        url: adUrl,
        final_url: finalUrl,
        confidence: confidenceScore,
      });
    }

    // Alerting and adding happen outside the transaction: adding involves
    // browser work that can take minutes and must not hold database locks.
    if (finalIsScam) {
      const cloakerCandidate = hunterService.findCloakerCandidate(redirectionPath, finalUrl);

      if (isNewDestination) {
        await logHunterEvent("adsense", "scam_detected", `New scam: ${finalUrl}`, {
          target: target.name,
          url: adUrl,
          final_url: finalUrl,
          confidence: confidenceScore,
          cloaker: cloakerCandidate,
        });
        await sendAlert({
          type: "adsense",
          initialUrl: adUrl,
          finalUrl,
          isNew: true,
          confidenceScore,
          redirectionPath,
          cloakerCandidate,
          decisionReason: finalDecisionReason,
          decisionModel: savedDecisionModel ?? undefined,
        });
      } else if (isStatusChange) {
        await sendAlert({
          type: "adsense",
          initialUrl: adUrl,
          finalUrl,
          isNew: false,
          confidenceScore,
          redirectionPath,
          cloakerCandidate,
          decisionReason: finalDecisionReason,
          decisionModel: savedDecisionModel ?? undefined,
        });
      }

      if (cloakerCandidate != null) {
        const { attempted, added, strategy } = await trySightingAdd(cloakerCandidate);
        if (added) {
          await sendCloakerAddedAlert(cloakerCandidate, "AdSense", strategy);
          await logHunterEvent("adsense", "added_to_checker", `Added ${cloakerCandidate} to redirect checker`, {
            target: target.name,
            url: cloakerCandidate,
          });
          console.log(`Auto-add to redirect checker for scam: Success`);
        } else if (attempted) {
          console.log(
            `Auto-add to redirect checker failed, will retry on a later sighting`,
          );
        }
      }
    }

    return {
      status: "processed",
      target: target.name,
      initialUrl: adUrl,
      finalUrl,
      redirectionPath,
      isScam: finalIsScam,
      confidenceScore,
    };
  }

  /**
   * Returns canonical dedupe keys for extracted links that were already
   * classified clean within the recent cooldown window.
   */
  private async getRecentlySeenCleanKeys(
    links: ExtractedAdLink[],
  ): Promise<Set<string>> {
    const keys = Array.from(
      new Set(links.map((link) => canonicalizeAdDestinationForDedupe(link.url))),
    );
    if (keys.length === 0) {
      return new Set();
    }

    const stripped = Array.from(
      new Set(keys.map((key) => key.replace(/\?.*$/, ""))),
    );

    const client = await pool.connect();
    try {
      const result = await client.query(
        `SELECT initial_url
         FROM ads
         WHERE ad_type = 'adsense'
           AND is_scam = false
           AND last_seen > NOW() - ($1::int * INTERVAL '1 hour')
           AND (
             initial_url = ANY($2::text[])
             OR regexp_replace(initial_url, '\\?.*$', '') = ANY($3::text[])
           )`,
        [RECENT_CLEAN_COOLDOWN_HOURS, keys, stripped],
      );

      const seenStripped = new Set<string>();
      const seenCanonical = new Set<string>();
      for (const row of result.rows as { initial_url: string }[]) {
        const canonical = canonicalizeAdDestinationForDedupe(row.initial_url);
        seenCanonical.add(canonical);
        seenStripped.add(canonical.replace(/\?.*$/, ""));
      }

      const matched = new Set<string>();
      for (const key of keys) {
        if (seenCanonical.has(key) || seenStripped.has(key.replace(/\?.*$/, ""))) {
          matched.add(key);
        }
      }
      return matched;
    } catch (error) {
      console.warn(`Failed to check recent clean adsense ads: ${error}`);
      return new Set();
    } finally {
      client.release();
    }
  }

  /**
   * Returns true when this destination was already confirmed as a scam.
   * The query-stripped fallback matches rows written before rotating click
   * identifiers were removed from the dedupe key.
   */
  private async isKnownScamAd(adUrl: string): Promise<boolean> {
    const canonicalAdUrl = canonicalizeAdDestinationForDedupe(adUrl);
    const client = await pool.connect();
    try {
      const result = await client.query(
        `SELECT id
         FROM ads
         WHERE ad_type = 'adsense'
           AND is_scam = true
           AND (
             initial_url = $1
             OR regexp_replace(initial_url, '\\?.*$', '')
                = regexp_replace($1, '\\?.*$', '')
           )
         ORDER BY last_seen DESC
         LIMIT 1`,
        [canonicalAdUrl],
      );
      if (result.rowCount === 0) {
        return false;
      }

      await client.query(`UPDATE ads SET last_seen = CURRENT_TIMESTAMP WHERE id = $1`, [
        result.rows[0].id,
      ]);
      return true;
    } finally {
      client.release();
    }
  }

  private async acceptConsent(page: Page, target: AdsenseTarget): Promise<void> {
    if (target.consentSelector == null) {
      return;
    }

    try {
      await page.click(target.consentSelector, { timeout: CONSENT_CLICK_TIMEOUT_MS });
      console.log(`Adsense hunter dismissed consent on ${target.name}`);
    } catch {
      // No consent banner on this visit.
    }
  }
}

export const adsenseHunter = new AdsenseHunter();
