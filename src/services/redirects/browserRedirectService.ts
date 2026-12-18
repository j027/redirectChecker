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
} from "../../utils/playwrightUtilities.js";
import { followClickGates } from "../../utils/clickGate.js";
import { BrowserManagerService } from "../browser/browserManagerService.js";

interface RedirectCycleScope {
  browser: Browser | null;
  launchPromise: Promise<Browser> | null;
}

/**
 * Returns true only when candidateUrl is an http(s) URL on a different
 * hostname than startUrl. Prevents cloaker self-redirects (e.g. Binom
 * reordering its own query parameters) or chrome-error:// pages from being
 * returned as landed destinations.
 */
export function didLeaveStartHost(
  startUrl: string,
  candidateUrl: string,
): boolean {
  try {
    const startParsed = new URL(startUrl);
    const candidateParsed = new URL(candidateUrl);
    if (
      candidateParsed.protocol !== "http:" &&
      candidateParsed.protocol !== "https:"
    ) {
      return false;
    }
    return (
      candidateParsed.hostname.toLowerCase() !==
      startParsed.hostname.toLowerCase()
    );
  } catch {
    return false;
  }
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
    let settledTrapUrl: string | null = null;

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

      // Loop detection:
      // - Count cross-hostname bounces (a.com -> b.com -> a.com) toward
      //   MAX_HOSTNAME_HITS so real redirect loops abort cleanly.
      // - Allow repeated same-host navigations on a *different* landed
      //   hostname (e.g. scam history.pushState back-button traps) to settle
      //   and return the landed destination instead of aborting to null.
      // - Still abort if the starting hostname loops on itself indefinitely.
      const MAX_HOSTNAME_HITS = 4;
      const MAX_SAME_HOST_TRAP_HITS = 4;
      const MAX_START_SELF_HITS = 8;
      let startHostname: string | null = null;
      try {
        startHostname = new URL(redirectUrl).hostname.toLowerCase();
      } catch {}

      const crossHostVisits = new Map<string, number>();
      let lastHostname: string | null = null;
      let lastNonHashUrl: string | null = null;
      let consecutiveSameHostHits = 0;

      page.on("framenavigated", (frame) => {
        if (frame !== page!.mainFrame()) return;
        if (loopDetected || settledTrapUrl != null) return;
        try {
          const frameUrl = frame.url();
          const parsed = new URL(frameUrl);
          const hostname = parsed.hostname.toLowerCase();
          const urlWithoutHash = `${parsed.origin}${parsed.pathname}${parsed.search}`;

          if (hostname !== lastHostname) {
            lastHostname = hostname;
            lastNonHashUrl = frameUrl;
            consecutiveSameHostHits = 1;
            const count = (crossHostVisits.get(hostname) ?? 0) + 1;
            crossHostVisits.set(hostname, count);
            if (count >= MAX_HOSTNAME_HITS) {
              loopDetected = true;
              console.log(
                `Redirect loop detected: ${hostname} visited ${count} times across hosts — aborting`,
              );
              page!.close().catch(() => {});
            }
            return;
          }

          // Same hostname navigated again. Keep the previous URL if only the
          // fragment/no-op state changed (typical history.pushState trap).
          let prevWithoutHash: string | null = null;
          if (lastNonHashUrl != null) {
            try {
              const prevParsed = new URL(lastNonHashUrl);
              prevWithoutHash = `${prevParsed.origin}${prevParsed.pathname}${prevParsed.search}`;
            } catch {}
          }
          if (prevWithoutHash !== urlWithoutHash) {
            lastNonHashUrl = frameUrl;
          }

          consecutiveSameHostHits++;
          if (startHostname != null && hostname === startHostname) {
            if (consecutiveSameHostHits >= MAX_START_SELF_HITS) {
              loopDetected = true;
              console.log(
                `Redirect self-loop detected on ${hostname} (${consecutiveSameHostHits} hits) — aborting`,
              );
              page!.close().catch(() => {});
            }
          } else if (consecutiveSameHostHits >= MAX_SAME_HOST_TRAP_HITS) {
            settledTrapUrl = lastNonHashUrl ?? frameUrl;
            console.log(
              `Same-host navigation trap detected on ${hostname} (${consecutiveSameHostHits} hits) — returning landed destination`,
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

      // If the cloaker is still performing a JS self-redirect on the starting
      // hostname (e.g. Binom query-param reorder), give it a brief extra chance
      // to leave the starting host before settling.
      if (
        settledTrapUrl == null &&
        startHostname != null &&
        !didLeaveStartHost(redirectUrl, page.url())
      ) {
        await page
          .waitForURL(
            (targetUrl) =>
              (targetUrl.protocol === "http:" ||
                targetUrl.protocol === "https:") &&
              targetUrl.hostname.toLowerCase() !== startHostname,
            { timeout: 4000 },
          )
          .catch(() => {});
      }

      // Click-gate interstitials (e.g. fake age gates whose every button calls
      // window.location.href = '<offer>') never navigate on their own. Read
      // the target from the page's HTML and follow it from inside the page so
      // gate cookies and Referer travel with the hop.
      const clickGateResult = await followClickGates(page, {
        shouldStop: () => settledTrapUrl != null || loopDetected,
      });

      if (settledTrapUrl != null) {
        return didLeaveStartHost(redirectUrl, settledTrapUrl)
          ? settledTrapUrl
          : null;
      }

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

      // If following a click gate failed (e.g. chrome-error page), report the
      // gate itself rather than nothing.
      if (
        clickGateResult.fallbackUrl != null &&
        !/^https?:/i.test(destinationUrl)
      ) {
        destinationUrl = clickGateResult.fallbackUrl;
      }

      return didLeaveStartHost(redirectUrl, destinationUrl)
        ? destinationUrl
        : null;
    } catch (error) {
      if (settledTrapUrl != null && !loopDetected) {
        return didLeaveStartHost(redirectUrl, settledTrapUrl)
          ? settledTrapUrl
          : null;
      }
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
