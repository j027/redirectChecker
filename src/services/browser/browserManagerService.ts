import { chromium, Browser } from "patchright";
import { setTimeout as setTimeoutPromise } from "timers/promises";

export type BrowserRenderer = "swiftshader" | "mesa";

export interface BrowserLaunchOptions {
  /**
   * Disable Chrome's HTTPS-First / HTTPS-Upgrades interstitials so plain-HTTP
   * bare-IP origins and HTTP-only scam landers are not aborted with
   * `net::ERR_BLOCKED_BY_CLIENT`. Opt-in only (used by AiClassifierService).
   */
  allowInsecureHttp?: boolean;
}

export const ALLOW_INSECURE_HTTP_ARGS: readonly string[] = [
  "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,HttpsFirstModeV2,HttpsFirstModeV2ForTypicallySecureUsers,HttpsFirstModeV2ForEngagedSites,HttpsFirstModeIncognito",
];

export function getBrowserRenderer(): BrowserRenderer {
  return process.env.BROWSER_RENDERER?.trim().toLowerCase() === "mesa"
    ? "mesa"
    : "swiftshader";
}

export function getBrowserLaunchArgs(
  renderer: BrowserRenderer = getBrowserRenderer(),
  options?: BrowserLaunchOptions
): string[] {
  const baseArgs =
    renderer === "mesa"
      ? ["--use-gl=angle", "--use-angle=gl", "--ignore-gpu-blocklist"]
      : ["--enable-unsafe-swiftshader"];
  if (options?.allowInsecureHttp) {
    return [...baseArgs, ...ALLOW_INSECURE_HTTP_ARGS];
  }
  return baseArgs;
}

export class BrowserManagerService {
  /**
   * Creates a new browser instance.
   */
  static async createBrowser(
    isHeadless: boolean = false,
    options?: BrowserLaunchOptions
  ): Promise<Browser> {
    return await chromium.launch({
      headless: isHeadless,
      chromiumSandbox: true,
      channel: "chrome",
      args: getBrowserLaunchArgs(undefined, options),
    });
  }

  /**
   * Launches a fresh browser with bounded retries. Used by services that
   * launch browsers on demand and close them once their turn or idle window
   * ends, avoiding persistent idle health checks and restart loops.
   */
  static async createBrowserWithRetry(
    isHeadless: boolean = false,
    maxRetries: number = 3,
    label: string = "Browser",
    options?: BrowserLaunchOptions
  ): Promise<Browser> {
    let lastError: Error | null = null;

    for (let attempt = 1; attempt <= maxRetries; attempt++) {
      try {
        console.log(
          `Launching ${label} browser (attempt ${attempt}/${maxRetries})...`
        );
        return await BrowserManagerService.createBrowser(isHeadless, options);
      } catch (error) {
        lastError = error as Error;
        console.error(
          `${label} browser launch attempt ${attempt} failed:`,
          error
        );

        if (attempt < maxRetries) {
          console.log("Waiting 2 seconds before retry...");
          await setTimeoutPromise(2000);
        }
      }
    }

    throw new Error(
      `Failed to launch ${label} browser after ${maxRetries} attempts. Last error: ${lastError?.message}`
    );
  }

  /**
   * Safely closes a browser instance.
   */
  static async closeBrowser(browser: Browser | null): Promise<void> {
    if (browser) {
      try {
        await browser.close();
      } catch (error) {
        console.warn("Error closing browser:", error);
      }
    }
  }

  /**
   * Closes a browser with a hard ceiling. Returns false when the close is still
   * running after the timeout, in which case it is left to finish in the
   * background (the caller has already dropped its reference).
   */
  static async closeBrowserWithTimeout(
    browser: Browser | null,
    timeoutMs: number
  ): Promise<boolean> {
    if (browser == null) {
      return true;
    }

    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        BrowserManagerService.closeBrowser(browser).then(() => true),
        new Promise<boolean>((resolve) => {
          timer = setTimeout(() => resolve(false), timeoutMs);
        }),
      ]);
    } finally {
      if (timer) {
        clearTimeout(timer);
      }
    }
  }

  /**
   * Closes a browser with a short deadline so a broken browser cannot block a
   * hunt timeout or shutdown path.
   */
  static async cancelBrowser(
    browser: Browser | null,
    label: string,
    timeoutMs: number = 10000
  ): Promise<void> {
    if (browser == null) {
      return;
    }

    const closed = await BrowserManagerService.closeBrowserWithTimeout(
      browser,
      timeoutMs
    );
    if (!closed) {
      console.warn(
        `${label} browser did not close within ${timeoutMs}ms; abandoning it`
      );
    }
  }
}
