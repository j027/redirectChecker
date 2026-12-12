import { AsyncLocalStorage } from "node:async_hooks";
import { Browser } from "patchright";
import {
  blockGoogleAnalytics,
  blockMailtoLinks,
  blockPageResources,
  spoofWindowsChrome,
  parseProxy,
  simulateRandomMouseMovements,
  trackRedirectionPath,
} from "../utils/playwrightUtilities.js";
import { BrowserManagerService } from "./browserManagerService.js";

interface RedirectCycleScope {
  browser: Browser | null;
  launchPromise: Promise<Browser> | null;
}

export class BrowserRedirectService {
  private readonly cycleStorage = new AsyncLocalStorage<RedirectCycleScope>();
  private readonly activeBrowsers = new Set<Browser>();

  async init(): Promise<void> {
    // Browsers are launched lazily per redirect cycle or per off-cycle call.
  }

  /**
   * Runs a scheduled redirect-check cycle with a cycle-scoped browser. The
   * browser is launched lazily on the first browser-based redirect in the cycle
   * and closed in finally when the cycle finishes. Concurrent off-cycle calls
   * (such as /add or trySightingAdd) run outside this AsyncLocalStorage scope
   * and use their own isolated ephemeral browsers.
   */
  async runWithCycleBrowser<T>(fn: () => Promise<T>): Promise<T> {
    const scope: RedirectCycleScope = {
      browser: null,
      launchPromise: null,
    };

    return await this.cycleStorage.run(scope, async () => {
      try {
        return await fn();
      } finally {
        scope.launchPromise = null;
        const browser = scope.browser;
        scope.browser = null;
        if (browser != null) {
          this.activeBrowsers.delete(browser);
          await BrowserManagerService.closeBrowser(browser);
        }
      }
    });
  }

  private async ensureCycleBrowser(scope: RedirectCycleScope): Promise<Browser> {
    if (scope.browser != null && scope.browser.isConnected()) {
      return scope.browser;
    }

    if (scope.launchPromise == null) {
      scope.launchPromise = (async () => {
        if (scope.browser != null) {
          this.activeBrowsers.delete(scope.browser);
          await BrowserManagerService.closeBrowser(scope.browser);
          scope.browser = null;
        }
        const browser = await BrowserManagerService.createBrowserWithRetry(
          false,
          3,
          "BrowserRedirectService",
        );
        scope.browser = browser;
        this.activeBrowsers.add(browser);
        return browser;
      })().finally(() => {
        scope.launchPromise = null;
      });
    }

    return await scope.launchPromise;
  }

  async handleRedirect(
    redirectUrl: string,
    referrer?: string,
    useHunterProxy?: boolean,
  ): Promise<string | null> {
    const cycleScope = this.cycleStorage.getStore();
    let browser: Browser | null = null;
    let ownsBrowser = false;

    try {
      if (cycleScope != null) {
        browser = await this.ensureCycleBrowser(cycleScope);
      } else {
        browser = await BrowserManagerService.createBrowserWithRetry(
          false,
          3,
          "BrowserRedirectService(ephemeral)",
        );
        ownsBrowser = true;
        this.activeBrowsers.add(browser);
      }
    } catch (error) {
      console.error(
        `Failed to launch redirect browser for ${redirectUrl}: ${error}`,
      );
      return null;
    }

    if (!browser.isConnected()) {
      console.error(
        "Browser has not been initialized or has crashed - redirect handling failed",
      );
      if (ownsBrowser) {
        this.activeBrowsers.delete(browser);
        await BrowserManagerService.closeBrowser(browser);
      }
      return null;
    }

    let context: Awaited<ReturnType<Browser["newContext"]>> | null = null;
    let page: Awaited<
      ReturnType<Awaited<ReturnType<Browser["newContext"]>>["newPage"]>
    > | null = null;
    let loopDetected = false;

    try {
      context = await browser.newContext({
        proxy: await parseProxy(useHunterProxy ? "hunter" : "main"),
        viewport: null,
      });
      page = await context.newPage();

      // Inside try so a spoof failure fails closed (and still hits
      // the finally cleanup) like every other spoof call site.
      await spoofWindowsChrome(context, page);
      await blockGoogleAnalytics(page);
      await blockMailtoLinks(page);
      await blockPageResources(page);

      const redirectTracker = await trackRedirectionPath(page, redirectUrl);

      // Loop detection: track hostname frequency across navigations.
      // If any hostname appears too many times, abort by closing the page.
      const MAX_HOSTNAME_HITS = 4;
      const hostnameHits = new Map<string, number>();

      page.on("framenavigated", (frame) => {
        if (frame !== page!.mainFrame()) return;
        try {
          const hostname = new URL(frame.url()).hostname;
          const count = (hostnameHits.get(hostname) ?? 0) + 1;
          hostnameHits.set(hostname, count);
          if (count >= MAX_HOSTNAME_HITS) {
            loopDetected = true;
            console.log(
              `Redirect loop detected: ${hostname} appeared ${count} times — aborting`,
            );
            page!.close().catch(() => {});
          }
        } catch {}
      });

      await page.goto(redirectUrl, { waitUntil: "commit", referer: referrer });

      // wait for the url to change
      await page.waitForURL("**");

      // randomly move mouse a bit (some redirects check for this)
      // then wait to ensure the new page loads
      await simulateRandomMouseMovements(page);
      await page.waitForTimeout(2000);

      let destinationUrl = page.url();

      // get last url with the same hostname as final destination
      // on error parsing the url, fall back to the final destination
      try {
        const redirectionPath = redirectTracker.getPath();
        const finalHostname = new URL(destinationUrl).hostname;
        let matchedUrl: string | null = null;

        for (let i = redirectionPath.length - 1; i >= 0; i--) {
          try {
            if (new URL(redirectionPath[i]).hostname === finalHostname) {
              matchedUrl = redirectionPath[i];
              break;
            }
          } catch {}
        }

        if (matchedUrl) {
          destinationUrl = matchedUrl;
        }
      } catch {
        // Fallback to page.url() if hostname can't be grabbed
        destinationUrl = page.url();
      }

      return destinationUrl != redirectUrl ? destinationUrl : null;
    } catch (error) {
      if (loopDetected) {
        console.log(`Redirect loop aborted for ${redirectUrl}`);
      } else {
        console.log(`Error when handling redirect: ${error}`);
      }
      return null;
    } finally {
      await page?.close().catch(() => {});
      await context?.close().catch(() => {});
      if (ownsBrowser && browser != null) {
        this.activeBrowsers.delete(browser);
        await BrowserManagerService.closeBrowser(browser);
      }
    }
  }

  async close(): Promise<void> {
    const browsers = Array.from(this.activeBrowsers);
    this.activeBrowsers.clear();
    await Promise.allSettled(
      browsers.map((browser) => BrowserManagerService.closeBrowser(browser)),
    );
  }
}

export const browserRedirectService = new BrowserRedirectService();
