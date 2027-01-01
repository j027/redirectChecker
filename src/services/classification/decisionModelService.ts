import crypto from "crypto";
import { setTimeout as sleep } from "timers/promises";
import sharp from "sharp";
import pool from "../../dbPool.js";
import {
  Config,
  DecisionModelConfig,
  DecisionModelMode,
  readConfig,
  resolveNetcraftIssueReviewConfig,
} from "../../config.js";
import {
  assessDecisionModel,
  DecisionModelAction,
  DecisionModelAssessment,
  ScamDecision,
} from "./scamDecision.js";
import { sendSystemAlert } from "../core/alertService.js";
import { parseRetryAfterMs } from "../followups/followupHelpers.js";

const OPENROUTER_DECISIONS_URL = "https://openrouter.ai/api/alpha/decisions";
const OPENROUTER_MODELS_BASE_URL = "https://openrouter.ai/api/v1/models";
const DECISION_MODEL_PROMPT_VERSION = "target-v2-affiliate-v1";
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const CACHE_MAX_ENTRIES = 2000;
const ALERT_COOLDOWN_MS = 6 * 60 * 60 * 1000;
export const DEFAULT_MAX_RETRIES = 3;
export const FALLBACK_MAX_RETRIES_CAP = 1;
export const RETRY_AFTER_MIN_MS = 1000;
export const RETRY_AFTER_MAX_MS = 5000;
export const TRANSIENT_FALLBACK_ALERT_THRESHOLD = 8;
export const TRANSIENT_OUTAGE_ALERT_THRESHOLD = 3;

export function computeRetryDelayMs(
  attempt: number,
  retryAfterHeader?: string | null,
  random: () => number = Math.random
): number {
  const retryAfterMs = parseRetryAfterMs(retryAfterHeader);
  if (retryAfterMs != null) {
    return Math.min(
      RETRY_AFTER_MAX_MS,
      Math.max(RETRY_AFTER_MIN_MS, retryAfterMs)
    );
  }

  const baseMs = 1000 * 2 ** attempt;
  const jitterFactor = 0.8 + random() * 0.4;
  return Math.round(baseMs * jitterFactor);
}

interface ModelAttemptFailure {
  model: string;
  error: string;
  status: number | null;
  nonRetryable: boolean;
}

export const DECISION_MODEL_QUESTION = {
  is_target: {
    type: "noul",
    instructions:
      "Is this a Microsoft/Windows or Apple tech-support scareware page? Judge the page content, not the browser URL bar, tabs, or bookmarks.",
    criteria: {
      true:
        "The main content impersonates Microsoft/Windows or Apple and uses a security/virus scare, fake scan, device-locked warning, urgent error, or 'call support' tech-support scam pattern. A visible phone number is a strong indicator but is not required; cropped or partial screenshots still count if the scareware/tech-support scam pattern is clear.",
      false:
        "The page is not a Microsoft/Apple tech-support scareware page. This includes McAfee-branded pages even if they look like tech-support scams, other brands' tech-support scams, other scam types, legitimate Microsoft/Apple settings or support pages, phishing/login pages, and pages with no scareware or tech-support scam element.",
    },
  },
  is_affiliate_scareware: {
    type: "noul",
    instructions:
      "Is this a McAfee/Norton-style affiliate or lead-generation scareware page? These pages imitate security warnings or fake scans mainly to sell, renew, activate, or drive affiliate clicks. They are not a real remote-support tech-support scam.",
    criteria: {
      true:
        "The page uses security/virus scare copy, a fake scan, or an urgent device warning, but the main call to action is buying, renewing, activating, downloading, or clicking an affiliate offer. Common examples are McAfee or Norton branded landing pages and affiliate/lead-gen refill pages that look like security alerts. There is usually no actual remote-support session or fake support phone workflow.",
      false:
        "The page is a genuine Microsoft/Windows or Apple tech-support scam with a remote-support/call-support scareware pattern, or it is a legitimate brand page, or it is an unrelated page. A page should be false here if the primary goal is actual tech-support fraud rather than affiliate/lead generation.",
    },
  },
} as const;

export interface DecisionModelResult {
  targetProbability: number | null;
  affiliateProbability: number | null;
  threshold: number;
  isTarget: boolean | null;
  isAffiliateScareware: boolean | null;
  model: string;
  provider?: string;
  promptVersion: string;
  latencyMs: number;
  inputTokens?: number;
  outputTokens?: number;
  cost?: number;
  error?: string;
  cached?: boolean;
  /** Proposed action from the advisory policy. */
  action?: DecisionModelAction;
  /** True when active mode changed the final decision. */
  applied?: boolean;
  /** Final effective decision after applying the policy. */
  finalIsScam?: boolean;
  mode?: DecisionModelMode;
}

export interface DecisionModelCheckInput {
  screenshotHash: string;
  url: string;
  sourceType?: string;
  sourceId?: string;
  adId?: string;
  redirectDestinationId?: number;
  onnxIsScam: boolean;
  onnxEffectiveIsScam?: boolean;
  onnxConfidence: number;
  result: DecisionModelResult;
}

type CachedResult = {
  expiresAt: number;
  result: DecisionModelResult;
};

function sha256(value: Buffer): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

export class DecisionModelService {
  private configPromise: Promise<Config> | null = null;
  private cache = new Map<string, CachedResult>();
  private consecutiveFallbackCount = 0;
  private consecutiveTotalFailures = 0;
  private allModelsDown = false;
  private lastFallbackAlertAt = 0;
  private lastOutageAlertAt = 0;
  private alertedFallback = false;
  private alertedOutage = false;

  constructor(
    private readonly sleepFn: (ms: number) => Promise<void> = sleep
  ) {}

  public isHealthy(): boolean {
    return !this.allModelsDown;
  }

  private getConfig(): Promise<Config> {
    if (!this.configPromise) {
      this.configPromise = readConfig();
    }
    return this.configPromise;
  }

  private getModelChain(settings: DecisionModelConfig): string[] {
    const raw = [settings.model, ...(settings.fallbackModels ?? [])];
    const seen = new Set<string>();
    const chain: string[] = [];
    for (const model of raw) {
      const trimmed = model.trim();
      if (trimmed.length > 0 && !seen.has(trimmed)) {
        seen.add(trimmed);
        chain.push(trimmed);
      }
    }
    return chain;
  }

  private isNonRetryableStatus(status: number | null): boolean {
    return status != null && status >= 400 && status < 500 && status !== 429;
  }

  private notifySystemAlert(
    title: string,
    description: string,
    fields: Array<{ name: string; value: string; inline?: boolean }>,
    color: number
  ): void {
    void sendSystemAlert({ title, description, fields, color }).catch((err) => {
      console.error("[DecisionModel] Failed to send Discord system alert:", err);
    });
  }

  private async invokeModel(
    model: string,
    apiKey: string,
    settings: DecisionModelConfig,
    dataUrl: string,
    startedAt: number,
    maxRetries: number
  ): Promise<{ ok: true; result: DecisionModelResult } | { ok: false; failure: ModelAttemptFailure }> {
    const body = {
      model,
      state: [
        "Screenshot of a web page or popup captured from a browser.",
        {
          type: "image_url",
          image_url: {
            url: dataUrl,
          },
        },
      ],
      questions: DECISION_MODEL_QUESTION,
    };

    let text = "";
    let status: number | null = null;
    let ok = false;

    try {
      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        const response = await fetch(OPENROUTER_DECISIONS_URL, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${apiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(settings.timeoutMs),
        });

        status = response.status;
        text = await response.text();
        ok = response.ok;

        if (ok) {
          break;
        }

        const retryable = status === 429 || status >= 500;
        if (retryable && attempt < maxRetries) {
          const delayMs = computeRetryDelayMs(
            attempt,
            response.headers?.get?.("retry-after") ?? null
          );
          console.warn(
            `[DecisionModel] ${model} HTTP ${status}; retrying in ${delayMs}ms ` +
              `(${attempt + 1}/${maxRetries})`
          );
          await this.sleepFn(delayMs);
          continue;
        }

        break;
      }

      if (!ok) {
        const errMessage = `HTTP ${status}: ${text.slice(0, 500)}`;
        return {
          ok: false,
          failure: {
            model,
            error: errMessage,
            status,
            nonRetryable: this.isNonRetryableStatus(status),
          },
        };
      }

      const data = JSON.parse(text) as {
        model?: string;
        provider?: string;
        answers?: {
          is_target?: { noul?: number };
          is_affiliate_scareware?: { noul?: number };
        };
        usage?: {
          input_tokens?: number;
          output_tokens?: number;
          cost?: number;
        };
      };

      const probability = data.answers?.is_target?.noul;
      if (typeof probability !== "number" || !Number.isFinite(probability)) {
        return {
          ok: false,
          failure: {
            model,
            error: "response did not contain a numeric is_target.noul",
            status,
            nonRetryable: true,
          },
        };
      }

      const affiliateProbability =
        data.answers?.is_affiliate_scareware?.noul;
      if (
        affiliateProbability != null &&
        (typeof affiliateProbability !== "number" ||
          !Number.isFinite(affiliateProbability))
      ) {
        return {
          ok: false,
          failure: {
            model,
            error: "response contained a non-numeric is_affiliate_scareware.noul",
            status,
            nonRetryable: true,
          },
        };
      }

      return {
        ok: true,
        result: {
          targetProbability: probability,
          affiliateProbability: affiliateProbability ?? null,
          threshold: settings.strongThreshold,
          isTarget: probability >= settings.strongThreshold,
          isAffiliateScareware:
            affiliateProbability != null
              ? affiliateProbability >= settings.strongThreshold
              : null,
          model: data.model ?? model,
          provider: data.provider,
          promptVersion: DECISION_MODEL_PROMPT_VERSION,
          latencyMs: Date.now() - startedAt,
          inputTokens: data.usage?.input_tokens,
          outputTokens: data.usage?.output_tokens,
          cost: data.usage?.cost,
          cached: false,
        },
      };
    } catch (error) {
      return {
        ok: false,
        failure: {
          model,
          error: error instanceof Error ? error.message : String(error),
          status,
          nonRetryable: false,
        },
      };
    }
  }

  /**
   * Lightweight startup check against OpenRouter's model endpoints metadata
   * (zero inference cost). Router aliases (e.g. `~google/gemini-decision-latest`)
   * intentionally return `tokenizer: "Router"` with an empty `endpoints` array.
   */
  public async verifyConfiguredModels(): Promise<{
    ok: boolean;
    issues: string[];
  }> {
    let config: Config;
    try {
      config = await this.getConfig();
    } catch (error) {
      console.error("[DecisionModel] Could not read config for startup check:", error);
      return { ok: false, issues: [`config read failed: ${String(error)}`] };
    }

    const settings = config.decisionModel;
    const reviewConfig = resolveNetcraftIssueReviewConfig(
      config.netcraftIssueReview
    );
    const modelsToCheck: string[] = [];
    const seen = new Set<string>();
    const addModel = (m: string) => {
      const trimmed = m.trim();
      if (trimmed && !seen.has(trimmed)) {
        seen.add(trimmed);
        modelsToCheck.push(trimmed);
      }
    };

    if (settings?.enabled) {
      for (const m of this.getModelChain(settings)) {
        addModel(m);
      }
    }
    if (reviewConfig.enabled && config.openRouterApiKey) {
      for (const m of reviewConfig.models) {
        addModel(m);
      }
    }

    if (modelsToCheck.length === 0) {
      return { ok: true, issues: [] };
    }

    const models = modelsToCheck;
    const issues: string[] = [];
    const verified: string[] = [];

    for (const model of models) {
      const url = `${OPENROUTER_MODELS_BASE_URL}/${encodeURI(model)}/endpoints`;
      try {
        const response = await fetch(url, {
          signal: AbortSignal.timeout(10_000),
        });
        if (!response.ok) {
          issues.push(`${model}: HTTP ${response.status}`);
          continue;
        }
        const payload = (await response.json()) as {
          data?: {
            architecture?: { tokenizer?: string };
            endpoints?: unknown[];
          };
        };
        const isRouterAlias =
          model.startsWith("~") ||
          payload.data?.architecture?.tokenizer === "Router";
        const endpointCount = Array.isArray(payload.data?.endpoints)
          ? payload.data.endpoints.length
          : 0;
        if (!isRouterAlias && endpointCount === 0) {
          issues.push(`${model}: no active endpoints`);
          continue;
        }
        verified.push(model);
      } catch (error) {
        issues.push(
          `${model}: ${error instanceof Error ? error.message : String(error)}`
        );
      }
    }

    if (issues.length > 0) {
      console.warn(
        `[DecisionModel] Startup endpoint check issues: ${issues.join(" | ")}`
      );
      this.notifySystemAlert(
        "⚠️ Decision Model Startup Check Issue",
        "One or more configured OpenRouter decision models failed endpoint verification.",
        [
          { name: "Issues", value: issues.join("\n").slice(0, 1024) },
          {
            name: "Verified OK",
            value: verified.length > 0 ? verified.join("\n") : "none",
          },
        ],
        0xff9900
      );
      return { ok: false, issues };
    }

    console.log(
      `[DecisionModel] Startup endpoint check OK: ${verified.join(" -> ")}`
    );
    return { ok: true, issues: [] };
  }

  public async classifyTarget(screenshot: Buffer): Promise<DecisionModelResult | null> {
    let config: Config;
    try {
      config = await this.getConfig();
    } catch (error) {
      console.error("[DecisionModel] Could not read config:", error);
      return null;
    }

    const settings = config.decisionModel;
    if (!settings?.enabled) {
      return null;
    }

    const apiKey = config.openRouterApiKey;
    if (!apiKey) {
      console.error("[DecisionModel] openRouterApiKey is missing");
      return null;
    }

    const hash = sha256(screenshot);
    const cacheKey = `${hash}:${settings.model}:${DECISION_MODEL_PROMPT_VERSION}`;
    const cached = this.cache.get(cacheKey);
    if (cached && cached.expiresAt > Date.now()) {
      return { ...cached.result, cached: true };
    }

    const startedAt = Date.now();
    const models = this.getModelChain(settings);
    const failures: ModelAttemptFailure[] = [];

    try {
      const prepared = await this.prepareImage(screenshot);
      const dataUrl = `data:image/jpeg;base64,${prepared.jpeg.toString("base64")}`;

      const configuredMaxRetries = settings.maxRetries ?? DEFAULT_MAX_RETRIES;

      for (let i = 0; i < models.length; i++) {
        const model = models[i];
        const effectiveMaxRetries =
          i === 0
            ? configuredMaxRetries
            : Math.min(configuredMaxRetries, FALLBACK_MAX_RETRIES_CAP);
        const attempt = await this.invokeModel(
          model,
          apiKey,
          settings,
          dataUrl,
          startedAt,
          effectiveMaxRetries
        );

        if (attempt.ok) {
          const result = attempt.result;
          const now = Date.now();

          if (i === 0) {
            const wasAlerted = this.alertedFallback || this.alertedOutage;
            this.consecutiveFallbackCount = 0;
            this.consecutiveTotalFailures = 0;
            this.allModelsDown = false;
            this.remember(cacheKey, result);

            if (wasAlerted) {
              this.alertedFallback = false;
              this.alertedOutage = false;
              this.lastFallbackAlertAt = 0;
              this.lastOutageAlertAt = 0;
              this.notifySystemAlert(
                "✅ Decision Model Recovered",
                `Primary decision model \`${settings.model}\` is succeeding again.`,
                [
                  { name: "Resolved Model", value: result.model, inline: true },
                  {
                    name: "Provider",
                    value: result.provider ?? "unknown",
                    inline: true,
                  },
                ],
                0x2ecc71
              );
            }
          } else {
            // Do not cache fallback verdicts under the primary cache key so
            // subsequent screenshots probe primary recovery immediately.
            this.consecutiveTotalFailures = 0;
            this.allModelsDown = false;
            this.consecutiveFallbackCount++;

            const primaryFailure = failures[0];
            const shouldAlert =
              (primaryFailure?.nonRetryable ||
                this.consecutiveFallbackCount >=
                  TRANSIENT_FALLBACK_ALERT_THRESHOLD) &&
              now - this.lastFallbackAlertAt >= ALERT_COOLDOWN_MS;

            console.warn(
              `[DecisionModel] Primary ${settings.model} failed (${primaryFailure?.error ?? "unknown"}); ` +
                `fell back to ${result.model}`
            );

            if (shouldAlert) {
              this.lastFallbackAlertAt = now;
              this.alertedFallback = true;
              this.notifySystemAlert(
                "⚠️ Decision Model Fallback Active",
                `Primary model \`${settings.model}\` failed and fell back to \`${result.model}\`.`,
                [
                  {
                    name: "Primary Error",
                    value: (primaryFailure?.error ?? "unknown").slice(0, 1000),
                  },
                  {
                    name: "Fallback Used",
                    value: `${result.model}${result.provider ? ` (${result.provider})` : ""}`,
                    inline: true,
                  },
                  {
                    name: "Consecutive Fallbacks",
                    value: String(this.consecutiveFallbackCount),
                    inline: true,
                  },
                ],
                0xf39c12
              );
            }
          }

          return result;
        }

        failures.push(attempt.failure);
        if (i < models.length - 1) {
          console.warn(
            `[DecisionModel] ${model} failed (${attempt.failure.error}); trying fallback ${models[i + 1]}`
          );
        }
      }

      const errorSummary = failures
        .map((f) => `${f.model}: ${f.error}`)
        .join(" | ")
        .slice(0, 1500);
      throw Object.assign(new Error(errorSummary), {
        allNonRetryable:
          failures.length > 0 && failures.every((f) => f.nonRetryable),
      });
    } catch (error) {
      const errMessage = error instanceof Error ? error.message : String(error);
      const allNonRetryable = Boolean(
        error &&
          typeof error === "object" &&
          "allNonRetryable" in error &&
          (error as { allNonRetryable?: unknown }).allNonRetryable
      );

      this.consecutiveTotalFailures++;
      const now = Date.now();
      if (
        allNonRetryable ||
        this.consecutiveTotalFailures >= TRANSIENT_OUTAGE_ALERT_THRESHOLD
      ) {
        this.allModelsDown = true;
        if (now - this.lastOutageAlertAt >= ALERT_COOLDOWN_MS) {
          this.lastOutageAlertAt = now;
          this.alertedOutage = true;
          this.notifySystemAlert(
            "🚨 All Decision Models Failed",
            "Every configured decision model failed; falling back to legacy ONNX rules until recovery.",
            [
              {
                name: "Models Tried",
                value: models.join(" → "),
              },
              {
                name: "Consecutive Failures",
                value: String(this.consecutiveTotalFailures),
                inline: true,
              },
              {
                name: "Error",
                value: errMessage.slice(0, 1000),
              },
            ],
            0xe74c3c
          );
        }
      }

      const result: DecisionModelResult = {
        targetProbability: null,
        affiliateProbability: null,
        threshold: settings.strongThreshold,
        isTarget: null,
        isAffiliateScareware: null,
        model: settings.model,
        promptVersion: DECISION_MODEL_PROMPT_VERSION,
        latencyMs: Date.now() - startedAt,
        error: errMessage,
        cached: false,
      };
      console.warn(`[DecisionModel] Classification failed: ${result.error}`);
      return result;
    }
  }

  /**
   * Applies the advisory/active policy to a model result and returns the
   * effective decision. The result is enriched with action/applied/finalIsScam
   * so callers can store and display it without recomputing the policy.
   */
  public async applyPolicy(
    base: ScamDecision,
    result: DecisionModelResult
  ): Promise<{ decision: ScamDecision; result: DecisionModelResult }> {
    let config: Config;
    try {
      config = await this.getConfig();
    } catch (error) {
      console.error("[DecisionModel] Could not read config for policy:", error);
      return { decision: base, result };
    }

    const settings = config.decisionModel;
    if (!settings?.enabled) {
      return { decision: base, result };
    }

    const assessment: DecisionModelAssessment = assessDecisionModel(
      base,
      result,
      settings
    );
    const enriched: DecisionModelResult = {
      ...result,
      action: assessment.action,
      applied: assessment.applied,
      finalIsScam: assessment.isScam,
      mode: settings.mode,
    };

    return {
      decision: {
        ...base,
        isScam: assessment.isScam,
        reason: assessment.reason,
      },
      result: enriched,
    };
  }

  public async recordCheck(input: DecisionModelCheckInput): Promise<void> {
    let config: Config;
    try {
      config = await this.getConfig();
    } catch (error) {
      console.error("[DecisionModel] Could not read config for telemetry:", error);
      return;
    }

    const settings = config.decisionModel;
    if (!settings?.enabled) {
      return;
    }

    try {
      const probability = input.result.targetProbability;
      const affiliateProbability = input.result.affiliateProbability ?? null;
      if (input.onnxEffectiveIsScam == null) {
        console.warn(
          "[DecisionModel] Check missing effective ONNX verdict; treating raw ONNX as effective"
        );
      }
      const onnxEffectiveIsScam =
        input.onnxEffectiveIsScam ?? input.onnxIsScam;
      const assessment = assessDecisionModel(
        {
          isScam: onnxEffectiveIsScam,
          reason: null,
          hasSignal: false,
          hasStrongSignals: false,
          activeSignalCount: 0,
        },
        {
          targetProbability: probability,
          affiliateProbability,
        },
        settings
      );
      const action = input.result.action ?? assessment.action;
      const applied = input.result.applied ?? false;

      await pool.query(
        `INSERT INTO decision_model_checks (
           screenshot_hash, source_type, source_id, source_url,
           ad_id, redirect_destination_id,
           onnx_is_scam, onnx_effective_is_scam, onnx_confidence, onnx_verdict,
           decision_model_target_probability,
           decision_model_affiliate_probability,
           decision_model_threshold,
           decision_model_is_target, decision_model_affiliate_is_scareware,
           decision_model_model,
           decision_model_prompt_version, decision_model_latency_ms,
           decision_model_cost, decision_model_error,
           decision_model_action, decision_model_applied, decision_model_mode,
           verdict_diff
         ) VALUES (
           $1, $2, $3, $4,
           $5, $6,
           $7, $8, $9, $10,
           $11,
           $12,
           $13,
           $14, $15,
           $16,
           $17, $18,
           $19, $20,
           $21, $22, $23,
           $24
         )`,
        [
          input.screenshotHash,
          input.sourceType ?? "classifier",
          input.sourceId ?? null,
          input.url,
          input.adId ?? null,
          input.redirectDestinationId ?? null,
          input.onnxIsScam,
          onnxEffectiveIsScam,
          input.onnxConfidence,
          input.onnxIsScam ? "scam" : "non_scam",
          probability,
          affiliateProbability,
          input.result.threshold,
          input.result.isTarget,
          input.result.isAffiliateScareware,
          input.result.model,
          input.result.promptVersion,
          input.result.latencyMs,
          input.result.cost ?? null,
          input.result.error ?? null,
          action,
          applied,
          input.result.mode ?? settings.mode,
          assessment.wouldChange,
        ]
      );

      await this.updateSummary(input, settings);
    } catch (error) {
      console.error("[DecisionModel] Could not record telemetry:", error);
    }
  }

  public async updateRedirectDestinationSummary(
    redirectDestinationId: number,
    result: DecisionModelResult | null
  ): Promise<void> {
    if (!result) {
      return;
    }
    await this.updateSummaryForTable(
      "redirect_destinations",
      redirectDestinationId,
      result
    );
  }

  public async updateAdSummary(
    adId: string,
    result: DecisionModelResult | null
  ): Promise<void> {
    if (!result) {
      return;
    }
    await this.updateSummaryForTable("ads", adId, result);
  }

  private async updateSummary(
    input: DecisionModelCheckInput,
    settings: DecisionModelConfig
  ): Promise<void> {
    if (input.redirectDestinationId != null) {
      await this.updateSummaryForTable(
        "redirect_destinations",
        input.redirectDestinationId,
        input.result
      );
    }

    if (input.adId != null) {
      await this.updateSummaryForTable("ads", input.adId, input.result);
    }

    // Keep the setting referenced so future policy changes have an obvious
    // place to use it without changing the call signature.
    void settings;
  }

  private async updateSummaryForTable(
    table: "ads" | "redirect_destinations",
    id: string | number,
    result: DecisionModelResult
  ): Promise<void> {
    try {
      await pool.query(
        `UPDATE ${table} SET
           decision_model_target_probability = $2,
           decision_model_affiliate_probability = $3,
           decision_model_is_target = $4,
           decision_model_affiliate_is_scareware = $5,
           decision_model_threshold = $6,
           decision_model_model = $7,
           decision_model_prompt_version = $8,
           decision_model_latency_ms = $9,
           decision_model_cost = $10,
           decision_model_error = $11,
           decision_model_action = $12,
           decision_model_applied = $13,
           decision_model_mode = $14,
           decision_model_checked_at = NOW()
         WHERE id = $1`,
        [
          id,
          result.targetProbability,
          result.affiliateProbability ?? null,
          result.isTarget,
          result.isAffiliateScareware ?? null,
          result.threshold,
          result.model,
          result.promptVersion,
          result.latencyMs,
          result.cost ?? null,
          result.error ?? null,
          result.action ?? null,
          result.applied ?? false,
          result.mode ?? null,
        ]
      );
    } catch (error) {
      console.error(
        `[DecisionModel] Could not update ${table} summary:`,
        error
      );
    }
  }

  private async prepareImage(
    screenshot: Buffer
  ): Promise<{ jpeg: Buffer; width: number; height: number }> {
    const config = await this.getConfig();
    const maxSide = config.decisionModel?.maxImageSide ?? 1568;
    const { data, info } = await sharp(screenshot)
      .rotate()
      .resize({
        width: maxSide,
        height: maxSide,
        fit: "inside",
        withoutEnlargement: true,
      })
      .jpeg({ quality: 90 })
      .toBuffer({ resolveWithObject: true });

    return { jpeg: data, width: info.width, height: info.height };
  }

  private remember(cacheKey: string, result: DecisionModelResult): void {
    if (this.cache.size >= CACHE_MAX_ENTRIES) {
      const oldest = this.cache.keys().next().value;
      if (oldest) {
        this.cache.delete(oldest);
      }
    }
    this.cache.set(cacheKey, {
      expiresAt: Date.now() + CACHE_TTL_MS,
      result,
    });
  }
}

export function hashScreenshot(screenshot: Buffer): string {
  return sha256(screenshot);
}

export const decisionModelService = new DecisionModelService();
