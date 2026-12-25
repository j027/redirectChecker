import { Browser, BrowserContext, Locator, Page } from "patchright";
import { promises as fs } from "fs";
import { setTimeout } from "timers/promises";
import path from "path";
import { readConfig } from "../../config.js";
import { parseProxy, spoofWindowsChrome } from "../../utils/playwrightUtilities.js";
import { BrowserManagerService } from '../browser/browserManagerService.js';
import {
  ReportContext,
  abandonStaleReports,
  finishReport,
  logSkippedReport,
  markReportStarted,
  reportInput,
  startReport,
  trackReport,
  updateReportProgress,
} from "./reportLogService.js";

const SMARTSCREEN_REPORT_URL =
  "https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site";

const SAFE_BROWSING_REPORT_URL =
  "https://safebrowsing.google.com/safebrowsing/report-url";

const SAFE_BROWSING_MAX_ATTEMPTS = 3;
const SAFE_BROWSING_RETRY_BASE_DELAY_MS = 30_000;
const SAFE_BROWSING_ROTATION_WAIT_TIMEOUT_MS = 10 * 60 * 1000;
const SAFE_BROWSING_POST_ROTATION_SETTLE_MS = 5_000;
const SAFE_BROWSING_SUCCESS_TIMEOUT_MS = 60_000;

// Cookies for the reporting account. Git-ignored with the rest of data/.
const SESSION_FILE = path.join(process.cwd(), "data", "smartscreen", "session.json");
const FAILURE_SCREENSHOT_DIR = path.join(process.cwd(), "data", "smartscreen");
const SAFE_BROWSING_SCREENSHOT_DIR = path.join(process.cwd(), "data", "safebrowsing");

type StorageState = NonNullable<
  Parameters<Browser["newContext"]>[0]
>["storageState"];

// How long to wait for the WDSI landing page (report form or Sign In button).
const SMARTSCREEN_READY_TIMEOUT_MS = 10_000;
// How long to keep clearing optional Microsoft login prompts before giving up.
const LOGIN_SETTLE_TIMEOUT_MS = 25000;

const MICROSOFT_AUTH_HOSTS = [
  "login.live.com",
  "login.microsoftonline.com",
  "login.microsoft.com",
  "account.live.com",
];

export type SafeBrowsingReportStatus =
  | "success"
  | "captcha"
  | "blocked"
  | "rejected"
  | "error";

export interface BrowserReportServiceOptions {
  retryBaseDelayMs?: number;
  rotationWaitTimeoutMs?: number;
  postRotationSettleMs?: number;
  runSafeBrowsingReportFn?: (
    url: string,
    details?: string
  ) => Promise<SafeBrowsingReportStatus>;
}

interface SafeBrowsingReportTask {
  url: string;
  details: string;
  attempts: number;
  submissionId: number | null;
}

export class BrowserReportService {
  private browser: Browser | null;
  private context: BrowserContext | null;
  private launchPromise: Promise<Browser> | null;
  private activeBrowserOps: number;
  private idleCloseTimer: NodeJS.Timeout | null;
  public idleCloseMs: number;
  private safeBrowsingContext: BrowserContext | null;
  private safeBrowsingContextRotationGen: number;
  private safeBrowsingQueue: SafeBrowsingReportTask[];
  private safeBrowsingPendingUrls: Set<string>;
  private safeBrowsingPendingRetries: Map<
    SafeBrowsingReportTask,
    { cancel: () => void }
  >;
  private safeBrowsingProcessing: boolean;
  private safeBrowsingInFlight: Promise<void> | null;
  private safeBrowsingActiveTask: SafeBrowsingReportTask | null;
  private safeBrowsingStopped: boolean;
  private safeBrowsingPaused: boolean;
  private safeBrowsingResumeWaiters: Set<() => void>;
  private rotationGeneration: number;
  private rotationWaiters: Set<() => void>;
  private readonly retryBaseDelayMs: number;
  private readonly rotationWaitTimeoutMs: number;
  private readonly postRotationSettleMs: number;
  private readonly runSafeBrowsingReportOverride?: (
    url: string,
    details?: string
  ) => Promise<SafeBrowsingReportStatus>;
  private safeBrowsingCounters: {
    submitted: number;
    captcha: number;
    blocked: number;
    gaveUp: number;
  };

  constructor(options: BrowserReportServiceOptions = {}) {
    this.browser = null;
    this.context = null;
    this.launchPromise = null;
    this.activeBrowserOps = 0;
    this.idleCloseTimer = null;
    this.idleCloseMs = 30_000;
    this.safeBrowsingContext = null;
    this.safeBrowsingContextRotationGen = -1;
    this.safeBrowsingQueue = [];
    this.safeBrowsingPendingUrls = new Set();
    this.safeBrowsingPendingRetries = new Map();
    this.safeBrowsingProcessing = false;
    this.safeBrowsingInFlight = null;
    this.safeBrowsingActiveTask = null;
    this.safeBrowsingStopped = false;
    this.safeBrowsingPaused = false;
    this.safeBrowsingResumeWaiters = new Set();
    this.rotationGeneration = 0;
    this.rotationWaiters = new Set();
    this.retryBaseDelayMs =
      options.retryBaseDelayMs ?? SAFE_BROWSING_RETRY_BASE_DELAY_MS;
    this.rotationWaitTimeoutMs =
      options.rotationWaitTimeoutMs ?? SAFE_BROWSING_ROTATION_WAIT_TIMEOUT_MS;
    this.postRotationSettleMs =
      options.postRotationSettleMs ?? SAFE_BROWSING_POST_ROTATION_SETTLE_MS;
    this.runSafeBrowsingReportOverride = options.runSafeBrowsingReportFn;
    this.safeBrowsingCounters = { submitted: 0, captcha: 0, blocked: 0, gaveUp: 0 };
  }

  async init() {
    // Browser is launched lazily on the first report and closed after
    // idleCloseMs once all active reports and queued Safe Browsing jobs drain.
  }

  private clearIdleCloseTimer(): void {
    if (this.idleCloseTimer != null) {
      globalThis.clearTimeout(this.idleCloseTimer);
      this.idleCloseTimer = null;
    }
  }

  private scheduleIdleClose(): void {
    this.clearIdleCloseTimer();
    if (
      this.browser == null ||
      this.activeBrowserOps > 0 ||
      this.safeBrowsingQueue.length > 0
    ) {
      return;
    }

    this.idleCloseTimer = globalThis.setTimeout(() => {
      this.idleCloseTimer = null;
      if (
        this.activeBrowserOps > 0 ||
        this.safeBrowsingQueue.length > 0 ||
        this.browser == null
      ) {
        return;
      }
      console.log("[Report] Closing idle report browser");
      void this.closeBrowserAndContexts();
    }, this.idleCloseMs);
    this.idleCloseTimer.unref?.();
  }

  private async closeBrowserAndContexts(): Promise<void> {
    this.launchPromise = null;
    const sbCtx = this.safeBrowsingContext;
    const ctx = this.context;
    const browser = this.browser;
    this.safeBrowsingContext = null;
    this.safeBrowsingContextRotationGen = -1;
    this.context = null;
    this.browser = null;

    if (sbCtx) {
      await sbCtx.close().catch(() => {});
    }
    if (ctx) {
      await ctx.close().catch(() => {});
    }
    if (browser) {
      await BrowserManagerService.closeBrowser(browser);
    }
  }

  private async acquireBrowser(): Promise<Browser> {
    this.activeBrowserOps++;
    this.clearIdleCloseTimer();

    try {
      if (this.browser != null && this.browser.isConnected()) {
        return this.browser;
      }

      if (this.launchPromise == null) {
        this.launchPromise = (async () => {
          await this.closeBrowserAndContexts();
          const browser = await BrowserManagerService.createBrowserWithRetry(
            false,
            3,
            "BrowserReportService"
          );
          this.browser = browser;
          return browser;
        })().finally(() => {
          this.launchPromise = null;
        });
      }

      return await this.launchPromise;
    } catch (error) {
      this.releaseBrowser();
      throw error;
    }
  }

  private releaseBrowser(): void {
    this.activeBrowserOps = Math.max(0, this.activeBrowserOps - 1);
    if (this.activeBrowserOps === 0) {
      this.scheduleIdleClose();
    }
  }

  /**
   * Reuses the single browser context so a signed-in session survives across
   * reports. The context is recreated if the browser was restarted.
   */
  private async getContext(): Promise<BrowserContext> {
    if (this.context != null) {
      return this.context;
    }

    const browser = this.browser;
    if (browser == null) {
      throw new Error("Browser has not been initialized - reporting to smartscreen failed");
    }

    this.context = await browser.newContext({
      storageState: await this.loadStoredSession(),
    });
    return this.context;
  }

  async reportToSmartScreen(
    url: string,
    reportContext?: ReportContext
  ): Promise<boolean> {
    const outcome = await trackReport(
      reportInput("smartscreen", "threat_intel", url, reportContext),
      async () => {
        try {
          await this.acquireBrowser();
        } catch (error) {
          console.error(
            `Browser failed to launch - reporting to smartscreen failed: ${error}`,
          );
          return { status: "error", errorMessage: String(error) };
        }

        let page: Page | null = null;
        try {
          const browserContext = await this.getContext();
          page = await browserContext.newPage();

          await spoofWindowsChrome(browserContext, page);
          await page.goto(SMARTSCREEN_REPORT_URL);

          const landingState = await this.waitForSmartScreenLandingState(page);
          if (landingState === "sign_in") {
            const signedIn = await this.signIn(page);
            if (signedIn) {
              await this.saveSession(browserContext);
            }
          }

          // Fill out the report form. The form fields are custom widgets that only
          // update their model on real keystrokes, so keep pressSequentially here.
          await this.smartScreenFormField(page).pressSequentially(url, { delay: 20 });
          await page.getByText("Malware or other threats").check();
          await page.getByRole("button", { name: "Submit" }).click();

          // ensure that the submission was successful
          await page.getByText("Thank you for your submission").waitFor({ timeout: 30000 });
          // Persist refreshed cookies (such as WDSI's .AspNet.Cookies) before idle close.
          await this.saveSession(browserContext);
          console.log(`Successfully reported to microsoft smartscreen: ${url}`);
          return { status: "success" };
        } catch (error) {
          console.error(`Error when reporting to microsoft smartscreen (${url}): ${error}`);
          const screenshot = page ? await this.takeFailureScreenshot(page, url) : null;
          return {
            status: "error",
            errorMessage: String(error),
            metadata: screenshot ? { screenshot_path: screenshot } : {},
          };
        } finally {
          await page?.close().catch(() => {});
          this.releaseBrowser();
        }
      }
    );

    return outcome.status === "success";
  }

  /**
   * Reports a URL through the Google Safe Browsing web form
   * (https://safebrowsing.google.com/safebrowsing/report-url). The form uses
   * an invisible reCAPTCHA that passes for a normal headful Chrome; a shown
   * challenge or an absent reCAPTCHA token is terminal and not retried.
   */
  async reportToGoogleSafeBrowsing(
    url: string,
    details?: string
  ): Promise<SafeBrowsingReportStatus> {
    try {
      await this.acquireBrowser();
    } catch (error) {
      console.error(
        `[safe-browsing] browser failed to launch - report failed: ${error}`,
      );
      return "error";
    }

    let page: Page | null = null;
    try {
      const context = await this.getSafeBrowsingContext();
      page = await context.newPage();

      await spoofWindowsChrome(context, page);
      await page.goto(SAFE_BROWSING_REPORT_URL);

      await this.selectSafeBrowsingOption(page, "Report Type", "This page is not safe");
      await this.selectSafeBrowsingOption(page, "Threat Type", "Social Engineering");
      await this.selectSafeBrowsingOption(page, "Threat Category", "Fake Support Scam");

      await page.getByLabel("URL to report").pressSequentially(url, { delay: 10 });
      if (details) {
        await page.getByLabel("Additional details").pressSequentially(details.slice(0, 800), { delay: 2 });
      }

      await page.getByRole("button", { name: "Submit" }).click();

      const outcome = await this.waitForSafeBrowsingOutcome(page);

      if (outcome === "captcha") {
        const screenshot = await this.takeFailureScreenshot(page, url, "safebrowsing_captcha", SAFE_BROWSING_SCREENSHOT_DIR);
        console.error(
          `[safe-browsing] reCAPTCHA CHALLENGE for ${url} - not retrying (unsolvable)` +
            (screenshot ? `; screenshot: ${screenshot}` : ""),
        );
        return "captcha";
      }

      if (outcome === "blocked") {
        const screenshot = await this.takeFailureScreenshot(page, url, "safebrowsing_captcha", SAFE_BROWSING_SCREENSHOT_DIR);
        console.error(
          `[safe-browsing] reCAPTCHA did not issue a token for ${url} - not retrying` +
            (screenshot ? `; screenshot: ${screenshot}` : ""),
        );
        return "blocked";
      }

      if (outcome === "rejected") {
        const screenshot = await this.takeFailureScreenshot(page, url, "safebrowsing_failure", SAFE_BROWSING_SCREENSHOT_DIR);
        console.error(
          `[safe-browsing] submission was rejected for ${url} (retryable after proxy rotation)` +
            (screenshot ? `; screenshot: ${screenshot}` : ""),
        );
        return "rejected";
      }

      if (outcome === "error") {
        const screenshot = await this.takeFailureScreenshot(page, url, "safebrowsing_failure", SAFE_BROWSING_SCREENSHOT_DIR);
        console.error(
          `[safe-browsing] submission timed out for ${url}` +
            (screenshot ? ` (screenshot: ${screenshot})` : ""),
        );
        return "error";
      }

      return "success";
    } catch (error) {
      const screenshot = page
        ? await this.takeFailureScreenshot(page, url, "safebrowsing_failure", SAFE_BROWSING_SCREENSHOT_DIR)
        : null;
      console.error(
        `[safe-browsing] error while reporting ${url}: ${error}` +
          (screenshot ? ` (screenshot: ${screenshot})` : ""),
      );
      return "error";
    } finally {
      await page?.close().catch(() => {});
      this.releaseBrowser();
    }
  }

  /**
   * Waits for the Safe Browsing form to resolve. Resolves "success" on the
   * confirmation banner and "captcha" when the challenge iframe appears. On
   * timeout an absent reCAPTCHA token means the invisible challenge never
   * resolved ("blocked"); anything else is a retryable "error".
   */
  private async waitForSafeBrowsingOutcome(
    page: Page
  ): Promise<"success" | "captcha" | "blocked" | "rejected" | "error"> {
    const success = page
      .getByText("Submission was successful")
      .first()
      .waitFor({ state: "visible", timeout: SAFE_BROWSING_SUCCESS_TIMEOUT_MS })
      .then(() => "success" as const);

    const challenge = page
      .locator('iframe[src*="bframe"], iframe[title*="challenge" i]')
      .first()
      .waitFor({ state: "visible", timeout: SAFE_BROWSING_SUCCESS_TIMEOUT_MS })
      .then(() => "captcha" as const);

    const rejected = page
      .getByText("Something went wrong")
      .first()
      .waitFor({ state: "visible", timeout: SAFE_BROWSING_SUCCESS_TIMEOUT_MS })
      .then(() => "rejected" as const);

    const outcome = await Promise.race([success, challenge, rejected]).catch(
      () => "timeout" as const
    );

    if (outcome !== "timeout") {
      return outcome;
    }

    const tokenLength = await page
      .evaluate(() => {
        const el = document.querySelector<HTMLTextAreaElement>(
          'textarea[name="g-recaptcha-response"]'
        );
        return el ? el.value.length : -1;
      })
      .catch(() => -1);

    return tokenLength > 0 ? "error" : "blocked";
  }

  private async selectSafeBrowsingOption(
    page: Page,
    fieldLabel: string,
    optionName: string
  ): Promise<void> {
    const field = page.getByLabel(fieldLabel);
    await field.waitFor({ state: "visible" });
    await field.click();
    await page.locator("mat-option").filter({ hasText: optionName }).first().click();
  }

  /**
   * Reuses the Safe Browsing context across reports on the same hunter proxy IP,
   * recreating it whenever the shared browser restarts or the proxy rotates.
   */
  private async getSafeBrowsingContext(): Promise<BrowserContext> {
    const browser = this.browser;
    if (browser == null) {
      throw new Error(
        "Browser has not been initialized - reporting to safe browsing failed",
      );
    }

    if (
      this.safeBrowsingContext != null &&
      this.safeBrowsingContext.browser() === browser &&
      this.safeBrowsingContextRotationGen === this.rotationGeneration
    ) {
      return this.safeBrowsingContext;
    }

    if (this.safeBrowsingContext != null) {
      await this.safeBrowsingContext.close().catch(() => {});
      this.safeBrowsingContext = null;
      this.safeBrowsingContextRotationGen = -1;
    }

    this.safeBrowsingContext = await browser.newContext({
      proxy: await parseProxy("hunter"),
    });
    this.safeBrowsingContextRotationGen = this.rotationGeneration;
    console.log("Safe browsing report context created (hunter proxy)");
    return this.safeBrowsingContext;
  }

  /**
   * Waits for the in-flight Safe Browsing report (if any) to finish so the
   * hunter proxy can rotate without cutting a submission mid-flight.
   */
  async pauseForRotation(timeoutMs: number = 60000): Promise<void> {
    this.safeBrowsingPaused = true;

    const inFlight = this.safeBrowsingInFlight;
    if (inFlight != null) {
      await Promise.race([inFlight, setTimeout(timeoutMs)]).catch(() => {});
    }
  }

  resume(options?: { rotated?: boolean }): void {
    this.safeBrowsingPaused = false;
    const resumeWaiters = [...this.safeBrowsingResumeWaiters];
    this.safeBrowsingResumeWaiters.clear();
    for (const wake of resumeWaiters) {
      wake();
    }

    if (options?.rotated) {
      this.rotationGeneration++;
      if (this.safeBrowsingInFlight == null && this.safeBrowsingContext != null) {
        const staleCtx = this.safeBrowsingContext;
        this.safeBrowsingContext = null;
        this.safeBrowsingContextRotationGen = -1;
        void staleCtx.close().catch(() => {});
      }
      const waiters = [...this.rotationWaiters];
      this.rotationWaiters.clear();
      for (const wake of waiters) {
        wake();
      }
    }
  }

  private async waitWhileSafeBrowsingPaused(): Promise<void> {
    while (this.safeBrowsingPaused && !this.safeBrowsingStopped) {
      await new Promise<void>((resolve) => {
        this.safeBrowsingResumeWaiters.add(resolve);
      });
    }
  }

  /**
   * Queues a Google Safe Browsing browser report. A single worker submits
   * reports sequentially; transient failures are retried with backoff while
   * captcha blocks are terminal and logged for visibility.
   */
  async enqueueSafeBrowsingReport(
    url: string,
    details: string,
    reportContext?: ReportContext
  ): Promise<void> {
    const input = reportInput(
      "safe_browsing_web_form",
      "threat_intel",
      url,
      reportContext
    );

    if (this.safeBrowsingStopped) {
      await logSkippedReport(input, "service_stopped");
      return;
    }

    if (this.safeBrowsingPendingUrls.has(url)) {
      console.log(`[safe-browsing] ${url} is already queued, skipping duplicate`);
      await logSkippedReport(input, "already_queued");
      return;
    }

    const submissionId = await startReport(input, { startedAt: null });

    this.safeBrowsingPendingUrls.add(url);
    this.safeBrowsingQueue.push({ url, details, attempts: 0, submissionId });
    console.log(`[safe-browsing] queued report for ${url} (${this.safeBrowsingQueue.length} in queue)`);
    void this.processSafeBrowsingQueue();
  }

  private async processSafeBrowsingQueue(): Promise<void> {
    if (this.safeBrowsingProcessing || this.safeBrowsingStopped) {
      return;
    }

    this.safeBrowsingProcessing = true;
    try {
      while (this.safeBrowsingQueue.length > 0 && !this.safeBrowsingStopped) {
        await this.waitWhileSafeBrowsingPaused();
        if (this.safeBrowsingStopped) {
          break;
        }

        const task = this.safeBrowsingQueue.shift()!;
        task.attempts++;
        this.safeBrowsingActiveTask = task;
        const rotationGenBeforeAttempt = this.rotationGeneration;
        await markReportStarted(task.submissionId);

        let status: SafeBrowsingReportStatus = "error";
        const run = (async () => {
          status = this.runSafeBrowsingReportOverride
            ? await this.runSafeBrowsingReportOverride(task.url, task.details)
            : await this.reportToGoogleSafeBrowsing(task.url, task.details);
        })();

        this.safeBrowsingInFlight = run;
        try {
          await run;
        } finally {
          this.safeBrowsingInFlight = null;
          this.safeBrowsingActiveTask = null;
        }

        await this.handleSafeBrowsingResult(
          task,
          status,
          rotationGenBeforeAttempt
        );
      }
    } finally {
      this.safeBrowsingProcessing = false;
    }
  }

  private scheduleSafeBrowsingRetry(
    task: SafeBrowsingReportTask,
    options: { delayMs: number; waitForRotationFromGen?: number }
  ): void {
    if (this.safeBrowsingStopped) {
      return;
    }

    let settled = false;
    let timer: NodeJS.Timeout | undefined;
    let rotationWake: (() => void) | undefined;

    const cleanup = () => {
      if (timer != null) {
        globalThis.clearTimeout(timer);
        timer = undefined;
      }
      if (rotationWake != null) {
        this.rotationWaiters.delete(rotationWake);
        rotationWake = undefined;
      }
      this.safeBrowsingPendingRetries.delete(task);
    };

    const requeue = () => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
      if (this.safeBrowsingStopped) {
        return;
      }
      this.safeBrowsingQueue.push(task);
      void this.processSafeBrowsingQueue();
    };

    const cancel = () => {
      if (settled) {
        return;
      }
      settled = true;
      cleanup();
    };

    this.safeBrowsingPendingRetries.set(task, { cancel });

    if (options.waitForRotationFromGen !== undefined) {
      const targetGen = options.waitForRotationFromGen;
      rotationWake = () => {
        if (this.rotationGeneration > targetGen) {
          requeue();
        }
      };
      this.rotationWaiters.add(rotationWake);
    }

    timer = globalThis.setTimeout(requeue, options.delayMs);
    timer.unref?.();
  }

  private async handleSafeBrowsingResult(
    task: SafeBrowsingReportTask,
    status: SafeBrowsingReportStatus,
    rotationGenBeforeAttempt: number
  ): Promise<void> {
    if (status === "success") {
      this.safeBrowsingPendingUrls.delete(task.url);
      this.safeBrowsingCounters.submitted++;
      await finishReport(task.submissionId, {
        status: "success",
        metadata: { attempts: task.attempts },
      });
      console.log(
        `[safe-browsing] report succeeded for ${task.url} (attempt ${task.attempts}/${SAFE_BROWSING_MAX_ATTEMPTS})`,
      );
    } else if (status === "captcha" || status === "blocked") {
      this.safeBrowsingPendingUrls.delete(task.url);
      if (status === "captcha") {
        this.safeBrowsingCounters.captcha++;
      } else {
        this.safeBrowsingCounters.blocked++;
      }
      await finishReport(task.submissionId, {
        status,
        metadata: { attempts: task.attempts },
      });
    } else if (
      status === "rejected" &&
      task.attempts < SAFE_BROWSING_MAX_ATTEMPTS &&
      !this.safeBrowsingStopped
    ) {
      const alreadyRotated = this.rotationGeneration > rotationGenBeforeAttempt;
      if (alreadyRotated) {
        console.warn(
          `[safe-browsing] submission rejected for ${task.url} (attempt ${task.attempts}/${SAFE_BROWSING_MAX_ATTEMPTS}); proxy already rotated, retrying in ${this.postRotationSettleMs / 1000}s`,
        );
      } else {
        console.warn(
          `[safe-browsing] submission rejected for ${task.url} (attempt ${task.attempts}/${SAFE_BROWSING_MAX_ATTEMPTS}); waiting for next hunter proxy rotation (fallback ${this.rotationWaitTimeoutMs / 1000}s)`,
        );
      }
      await updateReportProgress(task.submissionId, {
        attempts: task.attempts,
        last_status: status,
        waiting_for_rotation: !alreadyRotated,
        last_attempt_at: new Date().toISOString(),
      });
      if (alreadyRotated) {
        this.scheduleSafeBrowsingRetry(task, {
          delayMs: this.postRotationSettleMs,
        });
      } else {
        this.scheduleSafeBrowsingRetry(task, {
          delayMs: this.rotationWaitTimeoutMs,
          waitForRotationFromGen: rotationGenBeforeAttempt,
        });
      }
    } else if (task.attempts < SAFE_BROWSING_MAX_ATTEMPTS && !this.safeBrowsingStopped) {
      const delayMs = this.retryBaseDelayMs * task.attempts;
      console.warn(
        `[safe-browsing] report failed for ${task.url} (attempt ${task.attempts}/${SAFE_BROWSING_MAX_ATTEMPTS}); retrying in ${delayMs / 1000}s`,
      );
      await updateReportProgress(task.submissionId, {
        attempts: task.attempts,
        last_status: status,
        last_attempt_at: new Date().toISOString(),
      });
      this.scheduleSafeBrowsingRetry(task, { delayMs });
    } else {
      this.safeBrowsingPendingUrls.delete(task.url);
      this.safeBrowsingCounters.gaveUp++;
      const reasonSuffix = status === "rejected" ? " (rejected)" : "";
      await finishReport(task.submissionId, {
        status: "error",
        errorMessage: `gave up after ${task.attempts} attempt(s)${reasonSuffix}`,
        metadata: { attempts: task.attempts, gave_up: true, last_status: status },
      });
      console.error(
        `[safe-browsing] gave up on ${task.url} after ${task.attempts} attempt(s)${reasonSuffix}`,
      );
    }

    const counters = this.safeBrowsingCounters;
    console.log(
      `[safe-browsing] lifetime: ${counters.submitted} submitted, ${counters.captcha} captcha, ${counters.blocked} blocked, ${counters.gaveUp} gave up`,
    );
  }

  private smartScreenFormField(page: Page): Locator {
    return page.getByLabel("Which site do you want to report?");
  }

  private smartScreenSignInButton(page: Page): Locator {
    // exact: true avoids colliding with the Universal Header's "ME Sign In" button.
    return page.getByRole("button", { name: "Sign In", exact: true });
  }

  private isMicrosoftAuthUrl(rawUrl: string): boolean {
    try {
      const host = new URL(rawUrl).hostname.toLowerCase();
      return MICROSOFT_AUTH_HOSTS.some(
        (authHost) => host === authHost || host.endsWith(`.${authHost}`),
      );
    } catch {
      return false;
    }
  }

  /**
   * Waits for the WDSI landing page to render either the signed-in report form
   * or the Sign In gate, surfacing underlying locator errors instead of masking them.
   */
  private async waitForSmartScreenLandingState(
    page: Page,
    timeoutMs: number = SMARTSCREEN_READY_TIMEOUT_MS,
  ): Promise<"form" | "sign_in"> {
    const formReady = this.smartScreenFormField(page)
      .waitFor({ state: "visible", timeout: timeoutMs })
      .then(() => "form" as const);

    const signInReady = this.smartScreenSignInButton(page)
      .waitFor({ state: "visible", timeout: timeoutMs })
      .then(() => "sign_in" as const);

    try {
      return await Promise.any([formReady, signInReady]);
    } catch (error) {
      const reasons =
        error instanceof AggregateError
          ? error.errors.map((e) => String(e)).join("; ")
          : String(error);
      throw new Error(
        `Unable to sign in to report to smartscreen (page: "${await this.pageTitle(page)}"): ${reasons}`,
      );
    }
  }

  /** Returns true when the report form is already available (signed in). */
  private async isReportFormAvailable(page: Page): Promise<boolean> {
    return await this.smartScreenFormField(page)
      .isVisible()
      .catch(() => false);
  }

  /**
   * Signs in to the Microsoft account used for reporting. Sign-in is needed
   * when the stored session is missing or when WDSI's short-lived app cookie
   * has expired (in which case clicking Sign In may silently SSO back to the
   * form using long-lived login.live.com cookies).
   * Returns true when a refreshed session should be persisted.
   */
  private async signIn(page: Page): Promise<boolean> {
    const signInButton = this.smartScreenSignInButton(page);

    try {
      await signInButton.waitFor({
        state: "visible",
        timeout: SMARTSCREEN_READY_TIMEOUT_MS,
      });
    } catch (error) {
      throw new Error(
        `Unable to sign in to report to smartscreen (page: "${await this.pageTitle(page)}"): ${error}`,
      );
    }

    await signInButton.click();

    const nextStep = await this.waitForPostSignInStep(page);
    if (nextStep === "form") {
      console.log("SmartScreen silent SSO re-authentication succeeded");
      return true;
    }

    if (nextStep === "email") {
      const loginField = await this.findVisibleEmailField(page);
      if (loginField == null) {
        throw new Error(
          `Unable to find Microsoft email input (page: "${await this.pageTitle(page)}")`,
        );
      }
      await loginField.fill((await readConfig()).microsoftUsername);
      await loginField.press("Enter");
    }

    await this.enterMicrosoftPassword(page);
    await this.clearLoginInterruptions(page);

    return true;
  }

  private async findVisibleEmailField(page: Page): Promise<Locator | null> {
    const candidates = [
      page.getByPlaceholder("Email, phone, or Skype"),
      page.getByPlaceholder("Email or phone"),
    ];
    for (const candidate of candidates) {
      if (await candidate.isVisible().catch(() => false)) {
        return candidate;
      }
    }
    return null;
  }

  private async findVisiblePasswordPrompt(page: Page): Promise<boolean> {
    const candidates = [
      page.getByRole("button", { name: "Use your password" }),
      page.getByPlaceholder("Password"),
      page.getByRole("textbox", { name: "Password" }),
    ];
    for (const candidate of candidates) {
      if (await candidate.isVisible().catch(() => false)) {
        return true;
      }
    }
    return false;
  }

  /**
   * After clicking WDSI's Sign In button, Microsoft either silently re-auths
   * straight back to the report form (using persistent SSO cookies), shows an
   * intermediate SSO prompt (Stay signed in / account confirmation), or asks
   * for email and/or password.
   */
  private async waitForPostSignInStep(
    page: Page,
  ): Promise<"form" | "email" | "password"> {
    const deadline = Date.now() + LOGIN_SETTLE_TIMEOUT_MS;

    while (Date.now() < deadline) {
      if (await this.isReportFormAvailable(page)) {
        return "form";
      }
      if ((await this.findVisibleEmailField(page)) != null) {
        return "email";
      }
      if (await this.findVisiblePasswordPrompt(page)) {
        return "password";
      }
      if (
        this.isMicrosoftAuthUrl(page.url()) &&
        (await this.clickFirstVisible(page, this.loginInterruptionLocators(page)))
      ) {
        continue;
      }
      await setTimeout(250);
    }

    throw new Error(
      `Timed out waiting for Microsoft sign-in or report form (page: "${await this.pageTitle(page)}", url: "${page.url()}")`,
    );
  }

  private async enterMicrosoftPassword(page: Page): Promise<void> {
    // Microsoft may show a sign-in method picker - use the password instead
    const usePasswordButton = page.getByRole("button", { name: "Use your password" });
    const passwordField = page.getByPlaceholder("Password");
    await Promise.race([
      usePasswordButton
        .waitFor({ state: "visible", timeout: 15000 })
        .then(() => usePasswordButton.click()),
      passwordField.waitFor({ state: "visible", timeout: 15000 }),
    ]).catch(() => {});

    const activePasswordField = await Promise.any([
      page
        .getByRole("textbox", { name: "Password" })
        .waitFor({ state: "visible", timeout: 10000 })
        .then(() => page.getByRole("textbox", { name: "Password" })),
      page
        .getByPlaceholder("Password")
        .waitFor({ state: "visible", timeout: 10000 })
        .then(() => page.getByPlaceholder("Password")),
    ]);

    await activePasswordField.fill((await readConfig()).microsoftPassword);
    await activePasswordField.press("Enter");
  }

  /**
   * After the password is submitted, Microsoft may show prompts that need to
   * be cleared before the report form appears. Instead of waiting for each
   * one in turn, poll them together and click whichever shows up first.
   */
  private async clearLoginInterruptions(page: Page): Promise<void> {
    const deadline = Date.now() + LOGIN_SETTLE_TIMEOUT_MS;

    while (Date.now() < deadline) {
      if (await this.isReportFormAvailable(page)) {
        return;
      }
      if (await this.clickFirstVisible(page, this.loginInterruptionLocators(page))) {
        continue;
      }
      await setTimeout(500);
    }
  }

  private loginInterruptionLocators(page: Page): Locator[] {
    return [
      // Microsoft may ask "Stay signed in?" or confirm the reporting account
      page.getByRole("button", { name: "Yes", exact: true }),
      // Microsoft may fail to create a passkey and show an error dialog
      page.getByRole("button", { name: "Cancel", exact: true }),
      // Microsoft may ask "Is your security info still accurate?"
      page.getByRole("button", { name: "Looks good!" }),
      // Updated terms of use must be acknowledged before the account can be used
      page.getByRole("button", { name: "Next", exact: true }),
    ];
  }

  private async clickFirstVisible(page: Page, candidates: Locator[]): Promise<boolean> {
    for (const candidate of candidates) {
      try {
        if (await candidate.isVisible({ timeout: 500 })) {
          await candidate.click();
          return true;
        }
      } catch {
        // Not visible, try the next candidate
      }
    }
    return false;
  }

  private async pageTitle(page: Page): Promise<string> {
    return await page.title().catch(() => "unknown");
  }

  private async takeFailureScreenshot(
    page: Page,
    url: string,
    prefix: string = "smartscreen_failure",
    dir: string = FAILURE_SCREENSHOT_DIR
  ): Promise<string | null> {
    try {
      if (page.isClosed()) return null;

      await fs.mkdir(dir, { recursive: true });
      const hostname = new URL(url).hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
      const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
      const filePath = path.join(
        dir,
        `${prefix}_${hostname}_${timestamp}.png`
      );

      await page.screenshot({ path: filePath, fullPage: true });
      console.error(`Saved ${prefix} screenshot to ${filePath}`);
      return filePath;
    } catch (error) {
      console.error(`Failed to save ${prefix} screenshot: ${error}`);
      return null;
    }
  }

  private async loadStoredSession(): Promise<StorageState> {
    try {
      const contents = await fs.readFile(SESSION_FILE, "utf8");
      console.log("Loaded stored smartscreen session");
      return JSON.parse(contents) as StorageState;
    } catch {
      console.log("No stored smartscreen session found, a sign-in will be needed");
      return undefined;
    }
  }

  private async saveSession(context: BrowserContext): Promise<void> {
    try {
      await fs.mkdir(path.dirname(SESSION_FILE), { recursive: true });
      await fs.writeFile(SESSION_FILE, JSON.stringify(await context.storageState()));
      console.log("Saved smartscreen session for future reports");
    } catch (error) {
      console.error(`Failed to save smartscreen session: ${error}`);
    }
  }

  /**
   * The Safe Browsing queue is in memory, so any row still queued from a
   * previous process can never be picked up. Mark old rows abandoned at
   * startup to keep the ledger honest.
   */
  async reconcileQueuedReports(): Promise<void> {
    const abandoned = await abandonStaleReports(15, "safe_browsing_web_form");
    if (abandoned > 0) {
      console.log(
        `[safe-browsing] marked ${abandoned} stale queued report(s) abandoned`
      );
    }
  }

  async close() {
    this.clearIdleCloseTimer();
    this.safeBrowsingStopped = true;
    const resumeWaiters = [...this.safeBrowsingResumeWaiters];
    this.safeBrowsingResumeWaiters.clear();
    for (const wake of resumeWaiters) {
      wake();
    }

    const parkedRetries = [...this.safeBrowsingPendingRetries.entries()];
    for (const [, handle] of parkedRetries) {
      handle.cancel();
    }

    const queuedTasks = [
      ...this.safeBrowsingQueue.splice(0),
      ...parkedRetries.map(([task]) => task),
    ];
    for (const task of queuedTasks) {
      await finishReport(task.submissionId, {
        status: "abandoned",
        errorMessage: "service stopped before submission",
        metadata: { attempts: task.attempts, reason: "shutdown" },
      });
    }
    this.safeBrowsingPendingUrls.clear();

    if (this.safeBrowsingInFlight) {
      await Promise.race([
        this.safeBrowsingInFlight,
        setTimeout(15000),
      ]).catch(() => {});
      this.safeBrowsingInFlight = null;
    }

    if (this.safeBrowsingActiveTask) {
      await finishReport(this.safeBrowsingActiveTask.submissionId, {
        status: "abandoned",
        errorMessage: "service stopped while submission was in flight",
        metadata: {
          attempts: this.safeBrowsingActiveTask.attempts,
          reason: "shutdown",
        },
      });
      this.safeBrowsingActiveTask = null;
    }

    await this.closeBrowserAndContexts();
  }
}

export const browserReportService = new BrowserReportService();
