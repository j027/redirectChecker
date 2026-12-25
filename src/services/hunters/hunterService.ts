import { Browser, BrowserContext, type Cookie } from "patchright";
import {
  blockGoogleAnalytics,
  blockMailtoLinks,
  parseProxy,
  spoofWindowsChrome,
  simulateRandomMouseMovements,
  trackRedirectionPath,
  redactIpAddressesFromPage,
} from "../../utils/playwrightUtilities.js";
import { followClickGates } from "../../utils/clickGate.js";
import {
  aiClassifierService,
  ClassificationResult,
} from "../classification/aiClassifierService.js";
import pool from "../../dbPool.js";
import {
  getInPlaceClassifyOptions,
  handleRedirect,
} from "../redirects/redirectHandlerService.js";
import { cleanCloakerUrl, hasStrictRedirectToken } from "../../utils/urlUtils.js";
import { RedirectType } from "../../redirectType.js";
import { BrowserManagerService } from "../browser/browserManagerService.js";
import { SearchAdHunter } from "./searchAdHunter.js";
import { TyposquatHunter } from "./typosquatHunter.js";
import { PornhubAdHunter } from "./pornhubAdHunter.js";
import { AdSpyGlassHunter } from "./adSpyGlassHunter.js";
import { ExoClickHunter } from "./exoclickHunter.js";
import { TrafficStarsHunter } from "./trafficStarsHunter.js";
import { ClickAdillaHunter } from "./clickadillaHunter.js";
import { HilltopAdsHunter } from "./hilltopadsHunter.js";
import { AdsenseHunter } from "./adsenseHunter.js";
import { TaboolaHunter } from "./taboolaHunter.js";
import { WebPushHunter } from "./webPushHunter.js";
import { createSignalService, DetectedSignals, createEmptySignals } from "../classification/signalService.js";
import { decideScam } from "../classification/scamDecision.js";
import { HUNTER_NAMES, HunterName } from "../../config.js";

export { CONFIDENCE_THRESHOLD } from "../classification/scamDecision.js";

export interface AddToRedirectCheckerResult {
  added: boolean;
  strategy: string | null;
}

export interface ProcessAdResult {
  screenshot: Buffer;
  html: string;
  redirectionPath: string[];
  signals: DetectedSignals;
  cookies?: Cookie[];
}

// Individual hunter instances - each with their own browser
export const searchAdHunter = new SearchAdHunter();
export const typosquatHunter = new TyposquatHunter();
export const pornhubAdHunter = new PornhubAdHunter();
export const adSpyGlassHunter = new AdSpyGlassHunter();
export const exoclickHunter = new ExoClickHunter();
export const trafficStarsHunter = new TrafficStarsHunter();
export const clickadillaHunter = new ClickAdillaHunter();
export const hilltopAdsHunter = new HilltopAdsHunter();
export const adsenseHunter = new AdsenseHunter();
export const taboolaHunter = new TaboolaHunter();
export const webPushHunter = new WebPushHunter();

export class HunterService {
  private browser: Browser | null = null;
  private launchPromise: Promise<Browser> | null = null;
  private isHeadless: boolean = false;

  async init(headless = false, huntersToInit: HunterName[] = [...HUNTER_NAMES]) {
    this.isHeadless = headless;

    // Initialize only non-browser state (target lists, etc.) for requested hunters.
    // Browsers are launched lazily per hunt and closed immediately afterward.
    if (huntersToInit.includes("search")) {
      await searchAdHunter.init();
    }
    if (huntersToInit.includes("typosquat")) {
      await typosquatHunter.init();
    }
    if (huntersToInit.includes("pornhub")) {
      await pornhubAdHunter.init();
    }
    if (huntersToInit.includes("adspyglass")) {
      await adSpyGlassHunter.init();
    }
    if (huntersToInit.includes("exoclick")) {
      await exoclickHunter.init();
    }
    if (huntersToInit.includes("trafficstars")) {
      await trafficStarsHunter.init();
    }
    if (huntersToInit.includes("clickadilla")) {
      await clickadillaHunter.init();
    }
    if (huntersToInit.includes("hilltopads")) {
      await hilltopAdsHunter.init();
    }
    if (huntersToInit.includes("adsense")) {
      await adsenseHunter.init();
    }
    if (huntersToInit.includes("taboola")) {
      await taboolaHunter.init();
    }
    if (huntersToInit.includes("webpush")) {
      await webPushHunter.init();
    }
  }

  /**
   * Closes only the shared ad-processing browser without closing individual
   * hunter instances. Called between hunters and at the end of each cycle.
   */
  public async closeProcessorBrowser(): Promise<void> {
    this.launchPromise = null;
    const browser = this.browser;
    this.browser = null;
    await BrowserManagerService.closeBrowser(browser);
  }

  /**
   * Closes the shared ad-processing browser without recreating it. Used when a
   * hunt exceeds its deadline so the in-flight page operations are cancelled.
   */
  public async cancel(): Promise<void> {
    console.warn("Cancelling hunter service browser...");
    this.launchPromise = null;
    const browser = this.browser;
    this.browser = null;
    await BrowserManagerService.cancelBrowser(
      browser,
      "HunterService"
    );
  }

  private async ensureProcessorBrowser(): Promise<Browser> {
    if (this.browser != null && this.browser.isConnected()) {
      return this.browser;
    }

    if (this.launchPromise == null) {
      this.launchPromise = (async () => {
        await BrowserManagerService.closeBrowser(this.browser);
        this.browser = null;
        const browser = await BrowserManagerService.createBrowserWithRetry(
          this.isHeadless,
          3,
          "HunterService"
        );
        this.browser = browser;
        return browser;
      })().finally(() => {
        this.launchPromise = null;
      });
    }

    return await this.launchPromise;
  }

  // Legacy methods that delegate to individual hunters (kept for backward compatibility)
  public async huntSearchAds() {
    return await searchAdHunter.huntSearchAds();
  }

  public async huntTyposquat() {
    return await typosquatHunter.huntTyposquat();
  }

  public async huntPornhubAds() {
    return await pornhubAdHunter.huntPornhubAds();
  }

  public async huntAdSpyGlassAds() {
    return await adSpyGlassHunter.huntAdSpyGlassAds();
  }

  public async huntExoClickAds() {
    return await exoclickHunter.huntExoClickAds();
  }

  public async huntTrafficStarsAds() {
    return await trafficStarsHunter.huntTrafficStarsAds();
  }

  public async huntClickAdillaAds() {
    return await clickadillaHunter.huntClickAdillaAds();
  }

  public async huntHilltopAdsAds() {
    return await hilltopAdsHunter.huntHilltopAdsAds();
  }

  public async huntAdsenseAds() {
    return await adsenseHunter.huntAdsenseAds();
  }

  public async huntTaboolaAds() {
    return await taboolaHunter.huntTaboolaAds();
  }

  public async huntWebPush() {
    return await webPushHunter.huntWebPush();
  }

  public async processAd(
    adDestination: string,
    referer?: string,
    options: { context?: BrowserContext } = {}
  ): Promise<ProcessAdResult | null> {
    // Create signal service for this ad processing
    const signalService = createSignalService();

    // Hunters can pass an existing context when the click URL is bound to a
    // logged-in session (for example, a Yahoo Mail ad click). In that case the
    // caller owns the context and we must not launch an unused processor browser.
    const ownsContext = options.context == null;
    let context: BrowserContext;
    if (options.context != null) {
      context = options.context;
    } else {
      let browser: Browser;
      try {
        browser = await this.ensureProcessorBrowser();
      } catch (error) {
        console.error(
          `Failed to launch ad hunter processor browser: ${error}`
        );
        return null;
      }

      if (!browser.isConnected()) {
        console.error(
          "Browser has not been initialized or has crashed - ad hunter processor failed"
        );
        return null;
      }

      context = await browser.newContext({
        proxy: await parseProxy("hunter"),
        viewport: null,
      });
    }

    const page = await context.newPage();
    let screenshot: Buffer | null = null;
    let html: string | null = null;
    let redirectionPath: string[] | null = null;
    let signals: DetectedSignals = createEmptySignals();
    let cookies: Cookie[] = [];

    try {
      await spoofWindowsChrome(context, page);
      await blockGoogleAnalytics(page);
      await blockMailtoLinks(page);
      
      // Attach signal listeners before navigation
      await signalService.attachApiListeners(page);
      
      const redirectTracker = await trackRedirectionPath(page, adDestination);
      await page.goto(adDestination, { referer });

      await simulateRandomMouseMovements(page);
      await page.waitForTimeout(5000);

      // Follow click-gate interstitials (e.g. fake age gates) from inside the
      // page so gate cookies & Referer carry over to the real landing page.
      const gateResult = await followClickGates(page);
      if (gateResult.hops > 0) {
        await page.waitForLoadState("load", { timeout: 10000 }).catch(() => {});
        await simulateRandomMouseMovements(page).catch(() => {});
        await page.waitForTimeout(3000);
      }

      await page.mouse.click(0, 0);

      // Redact server IPs from the rendered page before capturing
      await redactIpAddressesFromPage(page);

      screenshot = await page.screenshot();
      html = await page.content();
      redirectionPath = redirectTracker.getPath();
      
      // Collect signals from the final URL
      const finalUrl = redirectionPath[redirectionPath.length - 1] || adDestination;
      await signalService.detectAllSignals(page, finalUrl);
      signals = signalService.getSignals();
      cookies = await context.cookies([finalUrl]).catch(() => []);
      
      if (signalService.hasWeightedSignal()) {
        console.log(`🚨 Weighted signals detected for ad ${adDestination}:`, signals);
      }
    } catch (error) {
      console.log(`There was an error when processing ad destination ${error}`);
      return null;
    } finally {
      await page.close().catch(() => {});
      if (ownsContext) {
        await context.close().catch(() => {});
      }
    }

    return { screenshot, html, redirectionPath, signals, cookies };
  }

  /**
   * Attempts to automatically add a scam URL to the redirect checker
   * by trying different redirect strategies in sequence
   *
   * @param url The URL to add to the redirect checker
   * @returns True if successfully added, false if all strategies failed
   */
  public async tryAddToRedirectChecker(
    url: string
  ): Promise<AddToRedirectCheckerResult> {
    url = cleanCloakerUrl(url);
    console.log(`Attempting to add ${url} to redirect checker automatically`);

    // Extract domain from the incoming URL
    const domain = new URL(url).hostname.toLowerCase();

    // Check if domain already exists in the database
    const checkClient = await pool.connect();
    try {
      // Compare only hostnames (ignoring http/https). Live rows win over retired ones.
      const query = `
        SELECT id, source_url, deleted_at 
        FROM redirects 
        WHERE lower(
          regexp_replace(source_url, '^https?://([^/]+)/?.*$', '\\1')
        ) = $1
        ORDER BY deleted_at IS NULL DESC, id DESC
        LIMIT 1
      `;
      const result = await checkClient.query(query, [domain]);

      if (result.rowCount && result.rowCount > 0) {
        const existing = result.rows[0];

        if (existing.deleted_at != null) {
          // Revive the retired redirect instead of inserting a duplicate row
          const reviveQuery = `
            UPDATE redirects
            SET source_url = $1, deleted_at = NULL, deleted_reason = NULL
            WHERE id = $2
          `;
          await checkClient.query(reviveQuery, [url, existing.id]);
          console.log(`Revived retired redirect for ${domain} with ${url}`);
          return { added: true, strategy: "revived" };
        }

        console.log(`Domain ${domain} already exists in redirect checker. Updating URL.`);
        
        // Update the existing record with the new URL
        const updateQuery = `UPDATE redirects SET source_url = $1 WHERE id = $2`;
        await checkClient.query(updateQuery, [url, existing.id]);
        
        console.log(`Updated redirect for ${domain} from ${existing.source_url} to ${url}`);
        return { added: true, strategy: "existing" };
      }
    } finally {
      checkClient.release();
    }

    // Try each redirect type in priority order
    const redirectTypesToTry = [
      //RedirectType.HTTP, 
      // disabled for now as it might be getting detected
      // and causing the redirects to get burned after finding the first scam destination
      // not sure why this is happening
      RedirectType.BrowserRedirect,
      RedirectType.BrowserRedirectPornhub,
      RedirectType.BrowserRedirectHunterProxy
    ];

    const evaluateClassification = (result: ClassificationResult) => {
      const decision = decideScam(
        result.isScam,
        result.confidenceScore,
        result.signals
      );
      const isScam = result.decisionModel?.finalIsScam ?? decision.isScam;
      const reason = result.decisionModel?.applied
        ? result.decisionModel.action === "rescue"
          ? "drex_rescue"
          : result.decisionModel.action === "affiliate_suppression"
            ? "affiliate_veto"
            : result.decisionModel.action === "veto"
              ? "drex_veto"
              : decision.reason
        : decision.reason;
      return { isScam, reason };
    };

    const leftSourceHost = (landedUrl: string): boolean => {
      try {
        return new URL(landedUrl).hostname.toLowerCase() !== domain;
      } catch {
        return false;
      }
    };

    for (const redirectType of redirectTypesToTry) {
      try {
        console.log(`Trying ${redirectType} for ${url}`);
        const redirectDestination = await handleRedirect(url, redirectType);

        if (redirectDestination) {
          console.log(`Got destination ${redirectDestination}, classifying...`);

          // Classify the destination URL
          try {
            let classificationResult: ClassificationResult | null = null;
            let evaluated: { isScam: boolean; reason: string | null } | null =
              null;

            if (hasStrictRedirectToken(redirectDestination)) {
              console.log(
                `Strict redirect token detected on ${redirectDestination}; classifying in-place via ${redirectType}`
              );
              const inPlaceResult = await aiClassifierService.classifyUrl(
                url,
                getInPlaceClassifyOptions(redirectType)
              );
              if (inPlaceResult != null && leftSourceHost(inPlaceResult.url)) {
                classificationResult = inPlaceResult;
                evaluated = evaluateClassification(inPlaceResult);
              }
            } else {
              classificationResult =
                await aiClassifierService.classifyUrl(redirectDestination);
              if (classificationResult != null) {
                evaluated = evaluateClassification(classificationResult);
              }

              // Fallback: if classifierProxy returned null/clean for a cloaker
              // already seen serving a scam, try one media-blocked in-place load
              // on this strategy's proxy in case the landing page is IP-bound.
              if (evaluated == null || !evaluated.isScam) {
                console.log(
                  `Destination ${redirectDestination} returned ${evaluated == null ? "no result" : `clean (reason=${evaluated.reason ?? "none"})`} over classifier proxy; trying in-place fallback via ${redirectType}`
                );
                const inPlaceResult = await aiClassifierService.classifyUrl(
                  url,
                  getInPlaceClassifyOptions(redirectType)
                );
                if (inPlaceResult != null && leftSourceHost(inPlaceResult.url)) {
                  classificationResult = inPlaceResult;
                  evaluated = evaluateClassification(inPlaceResult);
                }
              }
            }

            if (classificationResult == null || evaluated == null) {
              console.log("Failed to get classification result");
              continue; // Try next redirect type
            }

            if (!evaluated.isScam) {
              console.log(
                `Destination ${classificationResult.url} not classified as scam (reason=${evaluated.reason ?? "none"}), trying next redirect type`
              );
              continue; // Try next redirect type
            }
            console.log(
              `Destination ${classificationResult.url} classified as scam via ${evaluated.reason ?? "unknown"}`
            );

            // Found a working redirect that leads to a scam, add to database
            const client = await pool.connect();
            try {
              const insertQuery =
                "INSERT INTO redirects (source_url, type) VALUES ($1, $2)";
              await client.query(insertQuery, [url, redirectType]);
              console.log(
                `Successfully added ${url} to redirect checker as ${redirectType}`
              );
              return { added: true, strategy: redirectType };
            } finally {
              client.release();
            }
          } catch (classificationError) {
            console.log(`Classification failed: ${classificationError}`);
            continue; // Try next redirect type
          }
        }
      } catch (error) {
        console.log(`Failed with ${redirectType}: ${error}`);
        // Continue to next type
      }
    }

    console.log(
      `All redirect strategies failed or destinations were not classified as scams for ${url}`
    );
    return { added: false, strategy: null };
  }

  public pgArray(values: string[]): string {
    if (!values || values.length === 0) return "{}";
    return (
      "{" + values.map((v) => `"${v.replace(/"/g, '""')}"`).join(",") + "}"
    );
  }

  /**
   * Strips query parameters from a URL for fuzzy matching
   * @param url The URL to strip query parameters from
   * @returns The base URL without query parameters
   */
  private stripQueryParameters(url: string): string {
    try {
      const parsedUrl = new URL(url);
      return `${parsedUrl.protocol}//${parsedUrl.host}${parsedUrl.pathname}`;
    } catch (e) {
      console.log(`Error stripping query parameters from URL: ${e}`);
      return url; // Return original if parsing fails
    }
  }

  /**
   * Finds existing record using fuzzy URL matching of destination
   * @param url The URL to find a match for
   * @param adType The type of ad
   * @returns The matching record ID or null if not found
   */
  public async findExistingDestination(url: string, adType: string, client: any): Promise<string | null> {
    // Strip query parameters for matching
    const strippedUrl = this.stripQueryParameters(url);
    
    try {
      // base URL matching without query parameters
      const query = `
        SELECT id, final_url FROM ads 
        WHERE ad_type = $1
        AND regexp_replace(final_url, '\\?.*$', '') = $2
        ORDER BY last_seen DESC
        LIMIT 1
      `;
      
      const result = await client.query(query, [adType, strippedUrl]);
      
      if (result.rowCount && result.rowCount > 0) {
        console.log(`Found fuzzy match for ${url}: ${result.rows[0].final_url}`);
        return result.rows[0].id;
      }
      
      return null;
    } catch (e) {
      console.error(`Error during fuzzy URL matching: ${e}`);
      return null;
    }
  }

  /**
   * Finds existing record using fuzzy URL matching of source
   * @param url The URL to find a match for
   * @param adType The type of ad
   * @returns The matching record ID or null if not found
   */
  public async findExistingSource(url: string, adType: string, client: any): Promise<string | null> {
    // Strip query parameters for matching
    const strippedUrl = this.stripQueryParameters(url);
    
    try {
      // base URL matching without query parameters
      const query = `
        SELECT id, initial_url FROM ads 
        WHERE ad_type = $1
        AND regexp_replace(initial_url, '\\?.*$', '') = $2
        ORDER BY last_seen DESC
        LIMIT 1
      `;
      
      const result = await client.query(query, [adType, strippedUrl]);
      
      if (result.rowCount && result.rowCount > 0) {
        console.log(`Found fuzzy match for ${url}: ${result.rows[0].initial_url}`);
        return result.rows[0].id;
      }
      
      return null;
    } catch (e) {
      console.error(`Error during fuzzy URL matching: ${e}`);
      return null;
    }
  }

  /**
   * Identifies a potential cloaker by finding the last URL in the redirect chain
   * that has a different hostname than the final URL
   */
  public findCloakerCandidate(
    redirectionPath: string[],
    finalUrl: string
  ): string | null {
    if (!redirectionPath || redirectionPath.length < 2) {
      return null;
    }

    try {
      const finalHostname = new URL(finalUrl).hostname;

      // Search from the end of the path (excluding final URL) to find last different hostname
      for (let i = redirectionPath.length - 2; i >= 0; i--) {
        try {
          const redirectUrl = redirectionPath[i];
          const redirectHostname = new URL(redirectUrl).hostname;

          if (redirectHostname !== finalHostname) {
            // Walk backward across contiguous hops on the same cloaker hostname
            // so we pick the clean entry URL before tracker JS-challenge self-redirects
            // (e.g. Binom's __bcid / __bjs hop).
            let candidate = redirectUrl;
            for (let j = i - 1; j >= 0; j--) {
              try {
                if (new URL(redirectionPath[j]).hostname === redirectHostname) {
                  candidate = redirectionPath[j];
                } else {
                  break;
                }
              } catch {
                break;
              }
            }
            return cleanCloakerUrl(candidate);
          }
        } catch (e) {
          console.error(`Invalid URL in redirect path: ${redirectionPath[i]}`);
          continue;
        }
      }
    } catch (e) {
      console.error(`Error identifying cloaker candidate: ${e}`);
    }

    return null;
  }

  async close() {
    await this.closeProcessorBrowser();
    
    // Close all individual hunters
    await searchAdHunter.close();
    await typosquatHunter.close();
    await pornhubAdHunter.close();
    await adSpyGlassHunter.close();
    await exoclickHunter.close();
    await trafficStarsHunter.close();
    await clickadillaHunter.close();
    await hilltopAdsHunter.close();
    await adsenseHunter.close();
    await taboolaHunter.close();
    await webPushHunter.close();
  }
}

export const hunterService = new HunterService();
