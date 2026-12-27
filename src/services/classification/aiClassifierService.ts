import * as onnx from "onnxruntime-node";
import { promises as fs } from "fs";
import { Browser, BrowserContext, Page } from "patchright";
import path from "path";
import pool from "../../dbPool.js";
import {
  spoofWindowsChrome,
  blockGoogleAnalytics,
  blockMailtoLinks,
  blockMediaAndFonts,
  parseProxy,
  ProxyTarget,
  redactIpAddressesFromPage,
  simulateRandomMouseMovements,
} from "../../utils/playwrightUtilities.js";
import { followClickGates } from "../../utils/clickGate.js";
import crypto from "crypto";
import sharp from "sharp";
import { BrowserManagerService } from '../browser/browserManagerService.js';
import { BombGuard, BOMB_WORKER_THRESHOLD } from './bombGuard.js';
import { logHunterEvent } from '../logging/hunterEventLogger.js';
import { URL } from 'url';
import { createSignalService, DetectedSignals, createEmptySignals, hasWeightedSignal, SignalService } from './signalService.js';
import { CONFIDENCE_THRESHOLD, decideScam } from './scamDecision.js';
import {
  DecisionModelResult,
  decisionModelService,
  hashScreenshot,
} from './decisionModelService.js';
import {
  buildTrainingDataFingerprint,
  decideTrainingDataSave,
  ExistingTrainingFingerprint,
  readTrainingDataDedupeConfig,
  TrainingDataDedupeConfig,
} from "../../utils/trainingDataDedupe.js";

// Constants for the model
const INPUT_WIDTH = 224;
const INPUT_HEIGHT = 224;
export { CONFIDENCE_THRESHOLD } from './scamDecision.js';

// ImageNet normalization constants
const IMAGENET_MEAN = [0.485, 0.456, 0.406];
const IMAGENET_STD = [0.229, 0.224, 0.225];

export interface ClassificationResult {
  isScam: boolean;
  confidenceScore: number;
  screenshot: Buffer;
  html: string;
  url: string;
  signals: DetectedSignals;
  /** True when the page tried to fork-bomb the browser while leaving. */
  bombDetected: boolean;
  /** Advisory target probability from the configured decision model. */
  decisionModel?: DecisionModelResult | null;
  /** Rendered visible body text captured across all frames right beside the screenshot. */
  visibleText?: string;
  /** Deduplicated `tel:` href values captured across all frames right beside the screenshot. */
  telHrefs?: string[];
}

export interface ClassifyUrlOptions {
  /** Proxy profile to route through. Defaults to the free "classifier" proxy. */
  proxy?: ProxyTarget;
  /** Optional Referer header for cloakers that require a specific referrer. */
  referer?: string;
  /** Abort heavy media/font requests while keeping CSS + images for visual classification. */
  blockMediaAndFonts?: boolean;
  /** Wait briefly after load so JS-challenge cloakers (e.g. Binom) can finish redirecting. */
  waitForRedirectSettle?: boolean;
}

export class AiClassifierService {
  private model: onnx.InferenceSession | null = null;
  private browser: Browser | null = null;
  private classificationChain: Promise<unknown> = Promise.resolve();
  private pendingClassifications: number = 0;
  private idleCloseTimer: NodeJS.Timeout | null = null;
  public idleCloseMs: number = 30_000;
  private whitelist: Set<string> = new Set();
  private dedupeConfigPromise: Promise<TrainingDataDedupeConfig> | null = null;

  async init() {
    try {
      // Load the ONNX model (browser is launched lazily on demand when
      // classifyUrl() runs and shut down after idleCloseMs once the queue drains).
      const modelPath = path.join(
        process.cwd(),
        "models",
        "scam_classifier.onnx"
      );
      this.model = await onnx.InferenceSession.create(modelPath);

      // Load whitelist
      await this.loadWhitelist();
    } catch (error) {
      console.error("Error initializing AI Classifier:", error);
      throw error;
    }
  }

  private async loadWhitelist(): Promise<void> {
    try {
      const whitelistPath = path.join(process.cwd(), "whitelist.json");
      const whitelistData = await fs.readFile(whitelistPath, "utf-8");
      const whitelist = JSON.parse(whitelistData);
      this.whitelist = new Set(whitelist.domains);
      console.log(`Loaded ${this.whitelist.size} domains into whitelist`);
    } catch (error) {
      console.error("Error loading whitelist:", error);
      this.whitelist = new Set(); // Empty set if file doesn't exist
    }
  }

  public isWhitelisted(url: string): boolean {
    try {
      const parsedUrl = new URL(url);
      const hostname = parsedUrl.hostname.toLowerCase();
      
      // Check exact match and also check if it's a subdomain of whitelisted domain
      for (const domain of this.whitelist) {
        if (hostname === domain || hostname.endsWith(`.${domain}`)) {
          return true;
        }
      }
      return false;
    } catch (error) {
      console.error(`Error parsing URL ${url}:`, error);
      return false;
    }
  }

  async close() {
    this.clearIdleCloseTimer();
    const browser = this.browser;
    this.browser = null;
    await BrowserManagerService.closeBrowser(browser);
  }

  private clearIdleCloseTimer(): void {
    if (this.idleCloseTimer != null) {
      clearTimeout(this.idleCloseTimer);
      this.idleCloseTimer = null;
    }
  }

  private scheduleIdleClose(): void {
    this.clearIdleCloseTimer();
    if (this.browser == null || this.pendingClassifications > 0) {
      return;
    }

    this.idleCloseTimer = setTimeout(() => {
      this.idleCloseTimer = null;
      if (this.pendingClassifications > 0 || this.browser == null) {
        return;
      }
      const browser = this.browser;
      this.browser = null;
      console.log("[Classifier] Closing idle classifier browser");
      void BrowserManagerService.closeBrowser(browser);
    }, this.idleCloseMs);
    this.idleCloseTimer.unref?.();
  }

  private async ensureClassifierBrowser(): Promise<Browser> {
    if (this.browser != null && this.browser.isConnected()) {
      return this.browser;
    }
    const stale = this.browser;
    this.browser = null;
    if (stale != null) {
      await BrowserManagerService.closeBrowser(stale);
    }
    const browser = await BrowserManagerService.createBrowserWithRetry(
      false,
      3,
      "AiClassifierService",
      { allowInsecureHttp: true }
    );
    this.browser = browser;
    return browser;
  }

  async classifyUrl(
    url: string,
    options?: ClassifyUrlOptions
  ): Promise<ClassificationResult | null> {
    return this.enqueueClassification(() =>
      this.classifyUrlInternal(url, options)
    );
  }

  /**
   * Serializes classifications. Only one classifier page exists at a time, so
   * bomb teardown can safely retire the shared browser without disturbing
   * another in-flight classification. The chain never rejects, so one failure
   * cannot poison the queue; callers still see their own result/rejection.
   */
  private enqueueClassification<T>(fn: () => Promise<T>): Promise<T> {
    this.pendingClassifications++;
    this.clearIdleCloseTimer();

    const run = async (): Promise<T> => {
      try {
        return await fn();
      } finally {
        this.pendingClassifications = Math.max(
          0,
          this.pendingClassifications - 1
        );
        if (this.pendingClassifications === 0) {
          this.scheduleIdleClose();
        }
      }
    };

    const result = this.classificationChain.then(run);
    this.classificationChain = result.catch(() => undefined);
    return result;
  }

  private async classifyUrlInternal(
    url: string,
    options?: ClassifyUrlOptions
  ): Promise<ClassificationResult | null> {
    if (!this.model) {
      console.error("Classifier model not initialized");
      return null;
    }

    let browser: Browser;
    try {
      browser = await this.ensureClassifierBrowser();
    } catch (error) {
      console.error(`Failed to launch classifier browser for ${url}:`, error);
      return null;
    }

    // Create a signal service for this classification
    const signalService = createSignalService();
    const bombGuard = new BombGuard();

    // Setup page and navigation
    const proxyTarget: ProxyTarget = options?.proxy ?? "classifier";
    const context = await browser.newContext({
      proxy: await parseProxy(proxyTarget),
      viewport: null,
    });
    const page = await context.newPage();
    await blockGoogleAnalytics(page);
    if (options?.blockMediaAndFonts) {
      await blockMailtoLinks(page);
      await blockMediaAndFonts(page);
    }

    // Attach signal listeners before navigation
    await signalService.attachApiListeners(page);

    let bombDetected = false;

    try {
      await spoofWindowsChrome(context, page);
      
      // Navigate with timeout monitoring for frozen page detection
      const navigationPromise = options?.referer
        ? page.goto(url, { referer: options.referer })
        : page.goto(url);
      const loadMonitorPromise = signalService.monitorPageLoad(page, 30000);

      const response = await navigationPromise;
      await loadMonitorPromise;

      if (!response || response.status() >= 400) {
        console.warn(
          `Discarding classification for ${url}: navigation returned ${response ? response.status() : "no response"}`
        );
        return null;
      }

      if (options?.waitForRedirectSettle) {
        let startHostname: string | null = null;
        try {
          startHostname = new URL(url).hostname.toLowerCase();
        } catch {}

        await simulateRandomMouseMovements(page);

        if (startHostname != null) {
          let currentHost: string | null = null;
          try {
            currentHost = new URL(page.url()).hostname.toLowerCase();
          } catch {}
          if (currentHost === startHostname) {
            await page
              .waitForURL(
                (targetUrl) =>
                  targetUrl.hostname.toLowerCase() !== startHostname,
                { timeout: 8000 }
              )
              .catch(() => {});
          }
        }

        await page
          .waitForLoadState("load", { timeout: 10000 })
          .catch(() => {});

        const gateResult = await followClickGates(page);
        if (gateResult.hops > 0) {
          await page
            .waitForLoadState("load", { timeout: 10000 })
            .catch(() => {});
        }
      }

      if (!/^https?:/i.test(page.url())) {
        console.warn(
          `Discarding classification for ${url}: landed on non-http page ${page.url()}`
        );
        return null;
      }

      if (options?.waitForRedirectSettle) {
        await page.mouse.click(0, 0).catch(() => {});
        // Allow click-triggered fullscreen transitions and multi-stage scam
        // intros (e.g. fake CMD scan -> fake BSOD -> Defender + phone overlay)
        // to finish painting before taking the screenshot.
        await page.waitForTimeout(12000).catch(() => {});
      } else {
        await page.mouse.click(0, 0).catch(() => {});
        // Allow click-triggered overlays and short fade-ins (e.g. delayed
        // phone number, footer, and call-support banners) to paint before capture.
        await page.waitForTimeout(2000).catch(() => {});
      }

      // Redact server IPs from the rendered page before capturing
      await redactIpAddressesFromPage(page);

      // Capture screenshot, HTML, and live rendered text/tel links across all frames
      // before anything can detonate: scam pages commonly fork-bomb on unload.
      const screenshot = await page.screenshot();
      const html = await page.content();
      const currentUrl = page.url();
      const { visibleText, telHrefs } = await this.captureVisibleTextAndTelLinks(page);

      // Check if URL is whitelisted
      if (this.isWhitelisted(currentUrl)) {
        console.log(`✅ Whitelisted domain detected: ${currentUrl} - Skipping AI classification`);
        return {
          isScam: false,
          confidenceScore: 1.0,
          screenshot,
          html,
          url: currentUrl,
          signals: createEmptySignals(),
          bombDetected: false,
          decisionModel: null,
        };
      }

      // Run inference before triggering navigation handlers so the verdict is
      // never lost to a bomb, then persist the sample while it is still valid.
      const prediction = await this.runInference(screenshot);
      const isScam = prediction.isScam;
      const confidenceScore = prediction.confidenceScore;

      // Save data regardless of classification. The advisory decision model is
      // run after the bomb check so its network latency cannot delay teardown.
      await this.saveData(
        currentUrl,
        screenshot,
        html,
        isScam,
        confidenceScore,
        { skipDecisionModel: true }
      );

      // Collect signals that are readable without leaving the page.
      const signals = await signalService.detectStaticSignals(page, currentUrl);

      // Trigger the unload handlers with the bomb disarmed: new child targets are
      // frozen before they execute, worker floods are counted from Node, and the
      // page is CPU-throttled while this happens.
      const bombDetectedOnPage = await this.checkForBomb(
        page,
        context,
        bombGuard,
        signalService
      );
      bombDetected = bombDetectedOnPage;

      if (bombDetected) {
        signals.workerBombDetected = true;
        console.warn(
          `💣 Worker bomb detected for ${currentUrl} (${bombGuard.getWorkerTargetCount()} worker targets); payloads were frozen`
        );
        void logHunterEvent(
          "classifier",
          "bomb_detected",
          `Worker bomb disarmed for ${currentUrl}`,
          {
            url: currentUrl,
            worker_targets: bombGuard.getWorkerTargetCount(),
          }
        );
      }

      // Log detected signals
      if (hasWeightedSignal(signals)) {
        console.log(`🚨 Weighted signals detected for ${currentUrl}:`, signals);
      }

      // Advisory target model runs after the page has been disarmed. It is
      // log-only for now; callers can consume the probability without changing
      // the existing scam decision.
      const baseDecision = decideScam(isScam, confidenceScore, signals);
      let decisionModel = await decisionModelService.classifyTarget(screenshot);
      if (decisionModel) {
        const policyResult = await decisionModelService.applyPolicy(
          baseDecision,
          decisionModel
        );
        decisionModel = policyResult.result;
        await decisionModelService.recordCheck({
          screenshotHash: hashScreenshot(screenshot),
          url: currentUrl,
          sourceType: "classifier",
          onnxIsScam: isScam,
          onnxEffectiveIsScam: baseDecision.isScam,
          onnxConfidence: confidenceScore,
          result: decisionModel,
        });
      }

      // Log prediction details
      const confidencePercent = (confidenceScore * 100).toFixed(2);
      if (confidenceScore >= CONFIDENCE_THRESHOLD) {
        console.log(
          `✅ Confident Prediction for ${currentUrl}: ${isScam ? "SCAM" : "NON_SCAM"} | Confidence: ${confidencePercent}%`
        );
      } else {
        console.log(
          `⚠️ Low Confidence Prediction for ${currentUrl}: ${isScam ? "SCAM" : "NON_SCAM"} | Confidence: ${confidencePercent}%`
        );
      }

      return {
        isScam,
        confidenceScore,
        screenshot,
        html,
        url: currentUrl,
        signals,
        bombDetected,
        decisionModel,
        visibleText,
        telHrefs,
      };
    } catch (error) {
      console.error(`Error classifying URL ${url}:`, error);
      return null;
    } finally {
      if (bombDetected) {
        // Frozen workers are killed by process death. Closing the context or
        // detaching the CDP session first would resume them (and closing the
        // targets can hang), so a bombed page is only ever retired.
        await this.retireBrowser();
      } else {
        const contextClosedCleanly = await this.closePageAndContext(page, context);

        if (contextClosedCleanly) {
          await bombGuard.dispose();
        } else {
          await this.retireBrowser();
        }
      }
    }
  }

  /**
   * Drops the shared classifier browser so the next classification builds a
   * fresh one. The old browser is closed (awaited with a ceiling; on timeout it
   * keeps closing in the background), which also releases any CDP sends still
   * stuck on a frozen target.
   */
  private async retireBrowser(): Promise<void> {
    this.clearIdleCloseTimer();
    const oldBrowser = this.browser;
    this.browser = null;

    if (oldBrowser == null) {
      return;
    }

    console.warn("[Classifier] Retiring classifier browser after bomb/teardown");
    const closed = await BrowserManagerService.closeBrowserWithTimeout(
      oldBrowser,
      15000
    );

    if (!closed) {
      console.warn(
        "[Classifier] Browser close timed out; leaving it to finish in background"
      );
    }
  }

  /**
   * Dispatches the page's unload handlers with the bomb guard armed. Resolves
   * once worker target creation settles; never throws on a frozen page.
   */
  private async checkForBomb(
    page: Page,
    context: BrowserContext,
    bombGuard: BombGuard,
    signalService: SignalService
  ): Promise<boolean> {
    try {
      await bombGuard.arm(context, page);
      await bombGuard.throttle(4);

      // From here on every Worker construction is an inert stub, so a bomb
      // cannot execute and cannot leave frozen targets behind at teardown.
      await bombGuard.setWorkerCap(0);

      const attemptsBefore = await this.readWorkerAttempts(page, signalService);

      const dispatch = bombGuard.dispatchUnloadEvent().catch(
        () => undefined
      );

      await Promise.race([
        dispatch,
        new Promise((resolve) => setTimeout(resolve, 3000)),
      ]);

      const targetBomb = await bombGuard.waitForSettle();
      const attemptsAfter = await this.readWorkerAttempts(page, signalService);
      const attempted =
        attemptsBefore != null && attemptsAfter != null
          ? attemptsAfter - attemptsBefore
          : 0;

      return targetBomb || attempted >= BOMB_WORKER_THRESHOLD;
    } catch (error) {
      console.warn("[BombGuard] Bomb check failed:", error);
      return bombGuard.isBombDetected();
    }
  }

  private async readWorkerAttempts(
    page: Page,
    signalService: SignalService
  ): Promise<number | null> {
    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        signalService.getWorkerAttemptCount(page),
        new Promise<null>((resolve) => {
          timer = setTimeout(() => resolve(null), 3000);
        }),
      ]);
    } finally {
      if (timer) {
        clearTimeout(timer);
      }
    }
  }

  /**
   * Closes the page and context with hard timeouts so a pinned renderer cannot
   * hold the classification operation open until the 300s proxy watchdog.
   */
  private async closePageAndContext(
    page: Page,
    context: BrowserContext
  ): Promise<boolean> {
    const withTimeout = async (promise: Promise<unknown>, label: string) => {
      try {
        await Promise.race([
          promise,
          new Promise((_, reject) =>
            setTimeout(() => reject(new Error(`${label} timed out`)), 5000)
          ),
        ]);
        return true;
      } catch (error) {
        console.warn(`[Classifier] ${label} failed or timed out:`, error);
        return false;
      }
    };

    const pageClosed = await withTimeout(page.close(), "page.close");
    const contextClosed = await withTimeout(context.close(), "context.close");
    return pageClosed && contextClosed;
  }

  private async captureVisibleTextAndTelLinks(
    page: Page
  ): Promise<{ visibleText: string; telHrefs: string[] }> {
    const textChunks: string[] = [];
    const telSet = new Set<string>();
    let totalLen = 0;
    const MAX_TEXT_LEN = 50_000;

    for (const frame of page.frames()) {
      try {
        if (frame.isDetached()) continue;
        const result = await frame.evaluate(() => {
          const text = document.body?.innerText || "";
          const tels = Array.from(document.querySelectorAll('a[href^="tel:"]'))
            .map((el) => el.getAttribute("href") || "")
            .filter(Boolean);
          return { text, tels };
        });
        for (const tel of result.tels) {
          telSet.add(tel);
        }
        if (result.text && totalLen < MAX_TEXT_LEN) {
          const remaining = MAX_TEXT_LEN - totalLen;
          const slice = result.text.slice(0, remaining);
          textChunks.push(slice);
          totalLen += slice.length;
        }
      } catch {
        // Ignore detached or cross-origin frames that fail evaluation.
      }
    }

    return {
      visibleText: textChunks.join("\n"),
      telHrefs: [...telSet],
    };
  }

  public async runInference(
    imageBuffer: Buffer
  ): Promise<{ isScam: boolean; confidenceScore: number }> {
    try {
      // Preprocess the image
      const preprocessedImage = await this.preprocessImage(imageBuffer);

      // Create input tensor with correct dimensions
      const inputTensor = new onnx.Tensor("float32", preprocessedImage, [
        1,
        3,
        INPUT_HEIGHT,
        INPUT_WIDTH,
      ]);

      // Get dynamic input name
      const inputName = this.model!.inputNames[0];

      // Run inference
      const feeds = { [inputName]: inputTensor };
      const results = await this.model!.run(feeds);

      // Get dynamic output name
      const outputName = this.model!.outputNames[0];

      // Process output tensor
      const output = results[outputName].data as Float32Array;

      // Apply softmax to convert logits to probabilities
      const maxLogit = Math.max(...Array.from(output));
      const expValues = Array.from(output).map(x => Math.exp(x - maxLogit));
      const sumExp = expValues.reduce((a, b) => a + b, 0);
      const probabilities = expValues.map(x => x / sumExp);

      // Find the class with highest probability
      let maxConfidenceIdx = 0;
      let maxConfidence = probabilities[0];

      for (let i = 1; i < probabilities.length; i++) {
        if (probabilities[i] > maxConfidence) {
          maxConfidence = probabilities[i];
          maxConfidenceIdx = i;
        }
      }

      // Map to class (0 = non_scam, 1 = scam)
      const isScam = maxConfidenceIdx === 1;
      const confidenceScore = maxConfidence;

      return { isScam, confidenceScore };
    } catch (error) {
      console.error("Error during model inference:", error);
      return { isScam: false, confidenceScore: 0 };
    }
  }

  private async preprocessImage(imageBuffer: Buffer): Promise<Float32Array> {
    try {
      // Resize to 256, then center crop to 224 (matching training transforms)
      const resized = await sharp(imageBuffer)
        .resize(256, 256)
        .removeAlpha()
        .raw()
        .toBuffer();

      // Center crop from 256x256 to 224x224
      const cropOffset = Math.floor((256 - INPUT_WIDTH) / 2); // 16 pixels
      const croppedBuffer = new Uint8Array(INPUT_WIDTH * INPUT_HEIGHT * 3);
      
      for (let y = 0; y < INPUT_HEIGHT; y++) {
        for (let x = 0; x < INPUT_WIDTH; x++) {
          const srcIdx = ((y + cropOffset) * 256 + (x + cropOffset)) * 3;
          const dstIdx = (y * INPUT_WIDTH + x) * 3;
          croppedBuffer[dstIdx] = resized[srcIdx];
          croppedBuffer[dstIdx + 1] = resized[srcIdx + 1];
          croppedBuffer[dstIdx + 2] = resized[srcIdx + 2];
        }
      }

      // Create tensor with proper dimensions
      const pixelCount = INPUT_WIDTH * INPUT_HEIGHT;
      const tensorData = new Float32Array(3 * pixelCount);

      // Convert from interleaved RGB to planar CHW format with ImageNet normalization
      for (let i = 0; i < pixelCount; i++) {
        // Sharp gives pixels in interleaved RGB format (R,G,B,R,G,B,...)
        const r = croppedBuffer[i * 3] / 255.0;
        const g = croppedBuffer[i * 3 + 1] / 255.0;
        const b = croppedBuffer[i * 3 + 2] / 255.0;

        // Apply ImageNet normalization: (pixel - mean) / std
        tensorData[i] = (r - IMAGENET_MEAN[0]) / IMAGENET_STD[0]; // R channel
        tensorData[i + pixelCount] = (g - IMAGENET_MEAN[1]) / IMAGENET_STD[1]; // G channel
        tensorData[i + 2 * pixelCount] = (b - IMAGENET_MEAN[2]) / IMAGENET_STD[2]; // B channel
      }

      return tensorData;
    } catch (error) {
      console.error("Error in preprocessImage:", error);
      throw error;
    }
  }

  public async saveData(
    url: string,
    screenshot: Buffer,
    html: string,
    isScam: boolean,
    confidenceScore: number,
    auditContext?: {
      sourceType?: string;
      sourceId?: string;
      adId?: string;
      redirectDestinationId?: number;
      signals?: DetectedSignals;
      onnxEffectiveIsScam?: boolean;
      skipDecisionModel?: boolean;
    }
  ): Promise<DecisionModelResult | null> {
    // Run the advisory decision model for every classification, not just the
    // low-confidence training samples. The audit row is written even when the
    // image itself is not retained. classifyUrl skips this path and runs the
    // model after the bomb check instead.
    let decisionModel = auditContext?.skipDecisionModel
      ? null
      : await decisionModelService.classifyTarget(screenshot);
    const baseDecision = auditContext?.signals
      ? decideScam(isScam, confidenceScore, auditContext.signals)
      : null;

    if (decisionModel) {
      if (baseDecision) {
        const policyResult = await decisionModelService.applyPolicy(
          baseDecision,
          decisionModel
        );
        decisionModel = policyResult.result;
      }
      await decisionModelService.recordCheck({
        screenshotHash: hashScreenshot(screenshot),
        url,
        sourceType: auditContext?.sourceType,
        sourceId: auditContext?.sourceId,
        adId: auditContext?.adId,
        redirectDestinationId: auditContext?.redirectDestinationId,
        onnxIsScam: isScam,
        onnxEffectiveIsScam:
          auditContext?.onnxEffectiveIsScam ?? baseDecision?.isScam,
        onnxConfidence: confidenceScore,
        result: decisionModel,
      });
    }

    // Only save true edge cases where the model is near the decision boundary.
    // Non-scam threshold is tighter since non-scams vastly outnumber scams.
    const saveThreshold = isScam ? 0.70 : 0.60;
    if (confidenceScore >= saveThreshold) {
      return decisionModel;
    }

    const client = await pool.connect();

    try {
      // Check if URL already exists in the dataset
      const checkResult = await client.query(
        "SELECT 1 FROM url_training_dataset WHERE url = $1",
        [url]
      );

      // If record already exists, abort
      if (checkResult.rows.length > 0) {
        console.log(`URL ${url} already exists in training dataset - skipping`);
        return decisionModel;
      }

      const [dedupeConfig, fingerprint] = await Promise.all([
        this.getTrainingDataDedupeConfig(),
        buildTrainingDataFingerprint(html, screenshot),
      ]);

      const existingResult = await client.query<{
        uuid: string;
        html_sha256: string | null;
        html_tlsh: string | null;
        image_sha256: string | null;
        image_dhash: string | null;
      }>(
        `SELECT uuid, html_sha256, html_tlsh, image_sha256, image_dhash
         FROM url_training_dataset
         WHERE is_scam = $1`,
        [isScam]
      );

      const dedupeDecision = decideTrainingDataSave(
        fingerprint,
        existingResult.rows.map<ExistingTrainingFingerprint>((row) => ({
          uuid: row.uuid,
          htmlSha256: row.html_sha256,
          htmlTlsh: row.html_tlsh,
          imageSha256: row.image_sha256,
          imageDhash: row.image_dhash,
        })),
        dedupeConfig
      );

      if (!dedupeDecision.shouldSave) {
        const matchedDetails = dedupeDecision.matchedUuid
          ? ` matched ${dedupeDecision.matchedUuid}`
          : "";
        const clusterDetails = dedupeDecision.clusterSize
          ? ` (cluster size: ${dedupeDecision.clusterSize})`
          : "";
        console.log(
          `Skipping training data for ${url}: ${dedupeDecision.reason}${matchedDetails}${clusterDetails}`
        );
        return decisionModel;
      }

      // Continue with saving new data
      const uuid = crypto.randomUUID();

      // Ensure directories exist
      const screenshotDir = path.join(
        process.cwd(),
        "data",
        "screenshots",
        isScam ? "scam" : "non_scam"
      );
      const htmlDir = path.join(
        process.cwd(),
        "data",
        "html",
        isScam ? "scam" : "non_scam"
      );

      await fs.mkdir(screenshotDir, { recursive: true });
      await fs.mkdir(htmlDir, { recursive: true });

      // Insert into database
      await client.query(
        `INSERT INTO url_training_dataset (
          uuid,
          url,
          is_scam,
          confidence_score,
          html_sha256,
          html_tlsh,
          image_sha256,
          image_dhash,
          dedupe_version
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          uuid,
          url,
          isScam,
          confidenceScore,
          fingerprint.htmlSha256,
          fingerprint.htmlTlsh,
          fingerprint.imageSha256,
          fingerprint.imageDhash,
          1,
        ]
      );

      // Save to filesystem
      await fs.writeFile(path.join(screenshotDir, `${uuid}.png`), screenshot);
      await fs.writeFile(path.join(htmlDir, `${uuid}.html`), html);

      console.log(
        `Saved low-confidence classification data for ${url} (${isScam ? "scam" : "non_scam"}, confidence: ${(confidenceScore * 100).toFixed(2)}%)`
      );
    } catch (error) {
      console.error(`Error saving classification data for ${url}:`, error);
    } finally {
      client.release();
    }
    return decisionModel;
  }

  private getTrainingDataDedupeConfig(): Promise<TrainingDataDedupeConfig> {
    if (!this.dedupeConfigPromise) {
      this.dedupeConfigPromise = readTrainingDataDedupeConfig();
    }

    return this.dedupeConfigPromise;
  }
}

export const aiClassifierService = new AiClassifierService();
