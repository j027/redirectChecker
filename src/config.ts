import "dotenv/config";
import {promises as fs} from "fs";
import {
  DEFAULT_REDIRECT_PACING,
  POPUNDER_HUNTERS,
  type HunterPacingConfig,
  type PopunderHunterName,
  validateHunterPacingConfig,
} from "./utils/hunterSchedule.js";

export { POPUNDER_HUNTERS, type PopunderHunterName };
export type { HunterPacingConfig };

export const HUNTER_NAMES = [
  "search",
  "typosquat",
  "pornhub",
  "adspyglass",
  "exoclick",
  "trafficstars",
  "clickadilla",
  "hilltopads",
  "adsense",
  "taboola",
  "webpush",
] as const;

export type HunterName = (typeof HUNTER_NAMES)[number];

export type DecisionModelMode = "advisory" | "active";

export type AdsenseTargetConfig =
  | string
  | {
      name?: string;
      url: string;
      filledSlotSelector?: string;
      consentSelector?: string;
      adFrameSelector?: string;
      waitUntil?: "load" | "domcontentloaded";
      postFillSettleMs?: number;
    };

export type PopunderTargetConfig =
  | string
  | {
      name?: string;
      url: string;
      videoLinkSelector?: string;
      clickSelector?: string;
      maxClicks?: number;
      maxPopups?: number;
      /**
       * When true, stay on the landing URL and attach the popup listener before
       * clicking a video thumbnail/link (useful for first-click homepage popunders).
       */
      triggerOnHomepage?: boolean;
    };

export type AdSpyGlassTargetConfig = PopunderTargetConfig;

export interface TyposquatConfig {
  /** Number of typosquat domains to check per cycle during peak hours. Default: 4. */
  peakBatchSize?: number;
  /** Number of typosquat domains to check per cycle during off-peak hours. Default: 3. */
  offPeakBatchSize?: number;
  /** Minimum stagger delay in seconds between domains in a batch. Default: 2. */
  minStaggerSec?: number;
  /** Maximum stagger delay in seconds between domains in a batch. Default: 5. */
  maxStaggerSec?: number;
}

export interface ResolvedTyposquatConfig {
  peakBatchSize: number;
  offPeakBatchSize: number;
  minStaggerSec: number;
  maxStaggerSec: number;
}

export const DEFAULT_TYPOSQUAT_CONFIG: ResolvedTyposquatConfig = {
  peakBatchSize: 4,
  offPeakBatchSize: 3,
  minStaggerSec: 2,
  maxStaggerSec: 5,
};

export function resolveTyposquatConfig(
  config?: TyposquatConfig
): ResolvedTyposquatConfig {
  return {
    peakBatchSize:
      config?.peakBatchSize ?? DEFAULT_TYPOSQUAT_CONFIG.peakBatchSize,
    offPeakBatchSize:
      config?.offPeakBatchSize ?? DEFAULT_TYPOSQUAT_CONFIG.offPeakBatchSize,
    minStaggerSec:
      config?.minStaggerSec ?? DEFAULT_TYPOSQUAT_CONFIG.minStaggerSec,
    maxStaggerSec:
      config?.maxStaggerSec ?? DEFAULT_TYPOSQUAT_CONFIG.maxStaggerSec,
  };
}

export interface WebPushConfig {
  /** Persistent Chrome profile directory for FCM push subscriptions. */
  profileDir?: string;
  /** Maximum active subscribed push origins kept in the inbox profile. */
  maxSubscriptions?: number;
  /** Maximum queued push click URLs followed per hunter cycle. */
  maxClicksPerCycle?: number;
  /** Queued notifications older than this many minutes are expired instead of clicked. */
  maxNotificationAgeMin?: number;
  /** When false (default), subscribe/log 24/7 but only follow click URLs during peak hours. */
  offPeakProcess?: boolean;
}

export interface ResolvedWebPushConfig {
  profileDir: string;
  maxSubscriptions: number;
  maxClicksPerCycle: number;
  maxNotificationAgeMin: number;
  offPeakProcess: boolean;
}

export const DEFAULT_WEBPUSH_CONFIG: ResolvedWebPushConfig = {
  profileDir: "data/webpush-profile",
  maxSubscriptions: 50,
  maxClicksPerCycle: 3,
  maxNotificationAgeMin: 60,
  offPeakProcess: false,
};

export function resolveWebPushConfig(
  config?: WebPushConfig
): ResolvedWebPushConfig {
  return {
    profileDir:
      typeof config?.profileDir === "string" && config.profileDir.trim() !== ""
        ? config.profileDir.trim()
        : DEFAULT_WEBPUSH_CONFIG.profileDir,
    maxSubscriptions:
      config?.maxSubscriptions ?? DEFAULT_WEBPUSH_CONFIG.maxSubscriptions,
    maxClicksPerCycle:
      config?.maxClicksPerCycle ?? DEFAULT_WEBPUSH_CONFIG.maxClicksPerCycle,
    maxNotificationAgeMin:
      config?.maxNotificationAgeMin ??
      DEFAULT_WEBPUSH_CONFIG.maxNotificationAgeMin,
    offPeakProcess:
      config?.offPeakProcess ?? DEFAULT_WEBPUSH_CONFIG.offPeakProcess,
  };
}

export interface ChromeUnsafeSiteReportConfig {
  /** Enable/disable reporting via Chrome's built-in "Report an unsafe site" menu. Default: true. */
  enabled?: boolean;
  /** Persistent Chrome profile directory used by the reporter. Default: "data/chrome-unsafe-site-profile". */
  profileDir?: string;
  /** Use Enhanced Safe Browsing instead of Standard Safe Browsing. Default: true. */
  enhancedProtection?: boolean;
}

export interface ResolvedChromeUnsafeSiteReportConfig {
  enabled: boolean;
  profileDir: string;
  enhancedProtection: boolean;
}

export const DEFAULT_CHROME_UNSAFE_SITE_REPORT_CONFIG: ResolvedChromeUnsafeSiteReportConfig =
  {
    enabled: true,
    profileDir: "data/chrome-unsafe-site-profile",
    enhancedProtection: true,
  };

export function resolveChromeUnsafeSiteReportConfig(
  config?: ChromeUnsafeSiteReportConfig
): ResolvedChromeUnsafeSiteReportConfig {
  return {
    enabled:
      config?.enabled ?? DEFAULT_CHROME_UNSAFE_SITE_REPORT_CONFIG.enabled,
    profileDir:
      typeof config?.profileDir === "string" && config.profileDir.trim() !== ""
        ? config.profileDir.trim()
        : DEFAULT_CHROME_UNSAFE_SITE_REPORT_CONFIG.profileDir,
    enhancedProtection:
      config?.enhancedProtection ??
      DEFAULT_CHROME_UNSAFE_SITE_REPORT_CONFIG.enhancedProtection,
  };
}

export interface DecisionModelActions {
  /** Allow a strong target verdict to rescue a non-scam page. */
  rescue?: boolean;
  /** Allow an affiliate-scary page to veto an ONNX scam verdict. */
  affiliateVeto?: boolean;
  /** Allow a strong negative target verdict to veto any ONNX scam verdict. */
  blanketVeto?: boolean;
}

export interface DecisionModelConfig {
  enabled: boolean;
  mode: DecisionModelMode;
  actions?: DecisionModelActions;
  model: string;
  /** Optional ordered failover models tried when the primary model fails. */
  fallbackModels?: string[];
  strongThreshold: number;
  reviewThreshold: number;
  negativeThreshold?: number;
  timeoutMs: number;
  maxRetries?: number;
  maxImageSide?: number;
}

export interface NetcraftIssueReviewConfig {
  /** Enable automatic in-process second-pass decision-model review of Netcraft appeal candidates. Defaults to true when openRouterApiKey is configured. */
  enabled?: boolean;
  /** Ordered OpenRouter vision decision models used for second-pass review (candidates whose original classifying model/family matches are skipped automatically). */
  models?: string[];
  /** Auto-submit when analyst_verifiable_scam >= submitThreshold, affiliate < maxAffiliateForSubmit, and choice === 'tech_support_scam'. Default: 0.90. */
  submitThreshold?: number;
  /** Auto-reject when analyst_verifiable_scam <= rejectThreshold. Default: 0.20. */
  rejectThreshold?: number;
  /** Maximum affiliate probability allowed for auto-submit. Default: 0.30. */
  maxAffiliateForSubmit?: number;
  /** Affiliate probability at or above which candidate is auto-rejected as [affiliate_scareware]. Default: 0.70. */
  affiliateRejectThreshold?: number;
  /** Max candidates reviewed per scheduler sweep. Default: 10. */
  batchLimit?: number;
  /** Delay in ms between Netcraft report_issue API submissions. Default: 1500. */
  submitDelayMs?: number;
  /** Per-request OpenRouter timeout in ms. Default: 20000. */
  timeoutMs?: number;
}

export interface ResolvedNetcraftIssueReviewConfig {
  enabled: boolean;
  models: string[];
  submitThreshold: number;
  rejectThreshold: number;
  maxAffiliateForSubmit: number;
  affiliateRejectThreshold: number;
  batchLimit: number;
  submitDelayMs: number;
  timeoutMs: number;
}

export const DEFAULT_NETCRAFT_ISSUE_REVIEW_MODELS = [
  "~google/gemini-decision-latest",
  "baseten/mammoth-1",
  "~typesafe/jev-latest",
  "~perplexity/guardian-decider-latest",
] as const;

export const DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG: ResolvedNetcraftIssueReviewConfig =
  {
    enabled: true,
    models: [...DEFAULT_NETCRAFT_ISSUE_REVIEW_MODELS],
    submitThreshold: 0.9,
    rejectThreshold: 0.2,
    maxAffiliateForSubmit: 0.3,
    affiliateRejectThreshold: 0.7,
    batchLimit: 10,
    submitDelayMs: 1500,
    timeoutMs: 20_000,
  };

export function resolveNetcraftIssueReviewConfig(
  cfg?: NetcraftIssueReviewConfig
): ResolvedNetcraftIssueReviewConfig {
  const models = Array.isArray(cfg?.models)
    ? cfg.models
        .map((m) => (typeof m === "string" ? m.trim() : ""))
        .filter(Boolean)
    : [];
  return {
    enabled: cfg?.enabled ?? DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.enabled,
    models:
      models.length > 0
        ? models
        : [...DEFAULT_NETCRAFT_ISSUE_REVIEW_MODELS],
    submitThreshold:
      cfg?.submitThreshold ??
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.submitThreshold,
    rejectThreshold:
      cfg?.rejectThreshold ??
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.rejectThreshold,
    maxAffiliateForSubmit:
      cfg?.maxAffiliateForSubmit ??
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.maxAffiliateForSubmit,
    affiliateRejectThreshold:
      cfg?.affiliateRejectThreshold ??
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.affiliateRejectThreshold,
    batchLimit:
      cfg?.batchLimit ?? DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.batchLimit,
    submitDelayMs:
      cfg?.submitDelayMs ??
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.submitDelayMs,
    timeoutMs:
      cfg?.timeoutMs ?? DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.timeoutMs,
  };
}

export interface PhoneExtractionConfig {
  /** Whether OpenRouter vision fallback runs when URL + DOM extraction find 0 numbers. Defaults to true. */
  visionFallbackEnabled?: boolean;
  /** Ordered rolling OpenRouter vision models tried on fallback. */
  visionFallbackModels?: string[];
  /** Per-request timeout in ms for OpenRouter vision fallback. Defaults to 15000. */
  timeoutMs?: number;
}

export interface ResolvedPhoneExtractionConfig {
  visionFallbackEnabled: boolean;
  visionFallbackModels: string[];
  timeoutMs: number;
}

export const DEFAULT_PHONE_VISION_MODELS = [
  "~deepseek/deepseek-flash-latest",
  "~openai/gpt-luna-latest",
  "~anthropic/claude-haiku-latest",
] as const;

export function resolvePhoneExtractionConfig(
  cfg?: PhoneExtractionConfig
): ResolvedPhoneExtractionConfig {
  const models = Array.isArray(cfg?.visionFallbackModels)
    ? cfg.visionFallbackModels.map((m) => m.trim()).filter(Boolean)
    : [];
  return {
    visionFallbackEnabled: cfg?.visionFallbackEnabled ?? true,
    visionFallbackModels:
      models.length > 0 ? models : [...DEFAULT_PHONE_VISION_MODELS],
    timeoutMs:
      typeof cfg?.timeoutMs === "number" && cfg.timeoutMs > 0
        ? cfg.timeoutMs
        : 15_000,
  };
}

export interface SiblingDiscoveryConfig {
  /** Whether DOM sibling harvesting and throttled verification are enabled. Defaults to true. */
  enabled?: boolean;
  /** Base interval in ms between queue drain checks (jitter is added). Defaults to 300000 (5 min). */
  drainIntervalMs?: number;
  /** Max confirmed sibling scams promoted and reported per rolling 24h. Defaults to 30. */
  maxPromotionsPerDay?: number;
  /** Max total queue drain checks (including dead/clean) per rolling 24h. Defaults to 90. */
  maxChecksPerDay?: number;
  /** Max newly enqueued sibling hostnames accepted from a single scam DOM capture. Defaults to 100. */
  maxCandidatesPerScam?: number;
  /** Max recursive discovery depth (1 = primary redirects only, >1 = promoted siblings also harvest new siblings). Defaults to 5. */
  maxDepth?: number;
  /** Global safety ceiling on pending candidates in sibling_domain_candidates. Defaults to 500. */
  maxPendingQueue?: number;
  /** Whether to probe exposed non-CDN origin IPs directly over HTTP through the verification queue. Defaults to true. */
  probeOriginIp?: boolean;
  /** Skip Google Web Risk API for DOM-discovered sibling promotions. Defaults to false. */
  skipWebRisk?: boolean;
  /** Skip Discourse forum posting for DOM-discovered sibling promotions. Defaults to true. */
  skipDiscourse?: boolean;
}

export interface ResolvedSiblingDiscoveryConfig {
  enabled: boolean;
  drainIntervalMs: number;
  maxPromotionsPerDay: number;
  maxChecksPerDay: number;
  maxCandidatesPerScam: number;
  maxDepth: number;
  maxPendingQueue: number;
  probeOriginIp: boolean;
  skipWebRisk: boolean;
  skipDiscourse: boolean;
}

export const DEFAULT_SIBLING_DISCOVERY_CONFIG: ResolvedSiblingDiscoveryConfig = {
  enabled: true,
  drainIntervalMs: 300_000,
  maxPromotionsPerDay: 30,
  maxChecksPerDay: 90,
  maxCandidatesPerScam: 100,
  maxDepth: 5,
  maxPendingQueue: 500,
  probeOriginIp: true,
  skipWebRisk: false,
  skipDiscourse: true,
};

export function resolveSiblingDiscoveryConfig(
  cfg?: SiblingDiscoveryConfig
): ResolvedSiblingDiscoveryConfig {
  return {
    enabled: cfg?.enabled ?? DEFAULT_SIBLING_DISCOVERY_CONFIG.enabled,
    drainIntervalMs:
      typeof cfg?.drainIntervalMs === "number" && cfg.drainIntervalMs >= 10_000
        ? cfg.drainIntervalMs
        : DEFAULT_SIBLING_DISCOVERY_CONFIG.drainIntervalMs,
    maxPromotionsPerDay:
      typeof cfg?.maxPromotionsPerDay === "number" && cfg.maxPromotionsPerDay >= 1
        ? Math.floor(cfg.maxPromotionsPerDay)
        : DEFAULT_SIBLING_DISCOVERY_CONFIG.maxPromotionsPerDay,
    maxChecksPerDay:
      typeof cfg?.maxChecksPerDay === "number" && cfg.maxChecksPerDay >= 1
        ? Math.floor(cfg.maxChecksPerDay)
        : DEFAULT_SIBLING_DISCOVERY_CONFIG.maxChecksPerDay,
    maxCandidatesPerScam:
      typeof cfg?.maxCandidatesPerScam === "number" && cfg.maxCandidatesPerScam >= 1
        ? Math.floor(cfg.maxCandidatesPerScam)
        : DEFAULT_SIBLING_DISCOVERY_CONFIG.maxCandidatesPerScam,
    maxDepth:
      typeof cfg?.maxDepth === "number" &&
      Number.isFinite(cfg.maxDepth) &&
      cfg.maxDepth >= 1
        ? Math.floor(cfg.maxDepth)
        : DEFAULT_SIBLING_DISCOVERY_CONFIG.maxDepth,
    maxPendingQueue:
      typeof cfg?.maxPendingQueue === "number" &&
      Number.isFinite(cfg.maxPendingQueue) &&
      cfg.maxPendingQueue >= 1
        ? Math.floor(cfg.maxPendingQueue)
        : DEFAULT_SIBLING_DISCOVERY_CONFIG.maxPendingQueue,
    probeOriginIp:
      cfg?.probeOriginIp ?? DEFAULT_SIBLING_DISCOVERY_CONFIG.probeOriginIp,
    skipWebRisk: cfg?.skipWebRisk ?? DEFAULT_SIBLING_DISCOVERY_CONFIG.skipWebRisk,
    skipDiscourse:
      cfg?.skipDiscourse ?? DEFAULT_SIBLING_DISCOVERY_CONFIG.skipDiscourse,
  };
}

export type Config = {
  token: string;
  guildId: string;
  clientId: string;
  proxy: string;
  hunterProxy: string;
  /**
   * Dedicated proxy for the AI classifier. Must be independent of the hunter
   * proxy so classifier runs can take as long as they need without blocking
   * hunter proxy rotation. Required: startup fails fast if missing.
   */
  classifierProxy: string;
  channelId: string;
  netcraftReportEmail: string;
  urlscanApiKey: string;
  crdfLabsApiKey: string;
  virusTotalApiKey: string;
  microsoftUsername: string;
  microsoftPassword: string;
  /** Yahoo Mail account used by the Taboola hunter. */
  yahooUsername: string;
  yahooPassword: string;
  /**
   * Base32 TOTP secret for the Yahoo account's authenticator-app 2-step
   * verification. Optional; only used when Yahoo asks for a code.
   */
  yahooTotpSecret?: string;
  kasperskyApiKey: string;
  metaDefenderApiKey: string;
  checkPhishApiKey: string;
  hybridAnalysisApiKey: string;
  googleSafeBrowsingApiKey: string;
  cloudflareUrlScannerApiKey: string;
  cloudflareAccountId: string;
  /*
   *  The name of the project that is making the web risk api submission. This
   *  string is in the format "projects/{project_number}".
   *  Only needed if you are reporting to the web risk api (need special permission for this)
   */
  googleWebRiskApiProjectName: string;
  /** OpenRouter key used by the advisory decision model. */
  openRouterApiKey?: string;
  /** Optional advisory decision-model settings. */
  decisionModel?: DecisionModelConfig;
  /** Optional in-process second-pass decision-model auto-review for Netcraft issue appeals. */
  netcraftIssueReview?: NetcraftIssueReviewConfig;
  /** Optional scam phone number extraction / OpenRouter vision fallback settings. */
  phoneExtraction?: PhoneExtractionConfig;
  /** Optional DOM sibling-domain harvesting and throttled verification settings. */
  siblingDiscovery?: SiblingDiscoveryConfig;
  /**
   * Per-hunter enable flags for the ad hunter cycle. Absent hunters default
   * to enabled, so omitting this object preserves the original behavior.
   */
  hunters?: Partial<Record<HunterName, boolean>>;
  /**
   * Optional peak/off-peak pacing schedule for the ad hunter cycle.
   * Defaults to Mon-Fri 9am-5pm ET (2-4 min peak, 20-30 min off-peak).
   */
  hunterPacing?: HunterPacingConfig;
  /**
   * Optional peak/off-peak pacing schedule for the redirect checker cycle.
   * Defaults to Mon-Fri 8am-8pm ET (60-90s peak, 25-35 min off-peak).
   */
  redirectPacing?: HunterPacingConfig;
  /**
   * Optional publisher target URLs/configs for the AdSense hunter.
   * Accepts plain URL strings or partial target objects; defaults to 123greetings.
   */
  adsenseTargets?: AdsenseTargetConfig[];
  /**
   * Optional publisher target URLs/configs overriding adspyglass.json.
   */
  adspyglassTargets?: PopunderTargetConfig[];
  /**
   * Optional publisher target URLs/configs overriding exoclick.json.
   */
  exoclickTargets?: PopunderTargetConfig[];
  /**
   * Optional publisher target URLs/configs overriding trafficstars.json.
   */
  trafficstarsTargets?: PopunderTargetConfig[];
  /**
   * Optional publisher target URLs/configs overriding clickadilla.json.
   */
  clickadillaTargets?: PopunderTargetConfig[];
  /**
   * Optional publisher target URLs/configs overriding hilltopads.json.
   */
  hilltopadsTargets?: PopunderTargetConfig[];
  /**
   * Optional settings for the Web Push notification inbox & hunter.
   */
  webpush?: WebPushConfig;
  /**
   * Optional batching and stagger settings for the typosquat hunter.
   */
  typosquat?: TyposquatConfig;
  /**
   * Optional settings for reporting via Chrome's built-in "Report an unsafe site" menu.
   */
  chromeUnsafeSiteReport?: ChromeUnsafeSiteReportConfig;
  /** URL to GET to trigger hunter proxy IP rotation (optional) */
  hunterProxyRotationUrl?: string;
  // MSRC abuse reporting
  msrcReporterName: string;
  msrcReporterEmail: string;
  msrcReporterOrg?: string;
  // XARF email reporting
  xarfReporterOrg: string;
  xarfReporterContact: string;
  xarfReporterDomain: string;
  smtpHost: string;
  smtpPort: number;
  smtpUser: string;
  smtpPass: string;
  // Discourse reporting
  discourseBaseUrl?: string;
  discourseApiKey?: string;
  discourseApiUsername?: string;
  discourseTopicId?: number;
  discourseBypassHeader?: string;
};

const ENV_REF = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

/**
 * Replaces ${ENV_VAR} references in config.json with values from the
 * environment. dotenv loads .env at import time, so local runs and the
 * bind-mounted Docker container both resolve the same way.
 */
function resolveEnvRefs(value: unknown, path = "config"): unknown {
  if (typeof value === "string") {
    if (!value.includes("${")) {
      return value;
    }

    return value.replace(ENV_REF, (_match, name: string) => {
      const resolved = process.env[name];
      if (resolved === undefined) {
        throw new Error(
          `Missing environment variable "${name}" referenced at ${path}`
        );
      }
      return resolved;
    });
  }

  if (Array.isArray(value)) {
    return value.map((item, index) =>
      resolveEnvRefs(item, `${path}[${index}]`)
    );
  }

  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, item]) => [
        key,
        resolveEnvRefs(item, `${path}.${key}`),
      ])
    );
  }

  return value;
}

export async function readConfig(): Promise<Config> {
  const parsed = JSON.parse(
    await fs.readFile("./config.json", { encoding: "utf-8" })
  );
  const config = resolveEnvRefs(parsed) as Config;

  // Fail fast: the classifier must never share the hunter proxy.
  if (
    typeof config.classifierProxy !== "string" ||
    config.classifierProxy.trim() === ""
  ) {
    throw new Error(
      'config.json is missing required "classifierProxy". ' +
        "Set it to the dedicated classifier proxy."
    );
  }

  if (
    isHunterEnabled(config, "taboola") &&
    (typeof config.yahooUsername !== "string" ||
      config.yahooUsername.trim() === "" ||
      typeof config.yahooPassword !== "string" ||
      config.yahooPassword === "")
  ) {
    throw new Error(
      'config.json is missing required "yahooUsername"/"yahooPassword". ' +
        "Set them or disable the taboola hunter."
    );
  }

  const decisionModel = config.decisionModel;
  if (decisionModel?.enabled) {
    validateDecisionModelConfig(decisionModel, config.openRouterApiKey);
  }

  if (config.hunterPacing !== undefined) {
    validateHunterPacingConfig(config.hunterPacing);
  }

  if (config.redirectPacing !== undefined) {
    validateHunterPacingConfig(
      config.redirectPacing,
      "redirectPacing",
      DEFAULT_REDIRECT_PACING
    );
  }

  if (config.adsenseTargets !== undefined) {
    validateAdsenseTargets(config.adsenseTargets);
  }

  if (config.adspyglassTargets !== undefined) {
    validatePopunderTargets(config.adspyglassTargets, "adspyglassTargets");
  }

  if (config.exoclickTargets !== undefined) {
    validatePopunderTargets(config.exoclickTargets, "exoclickTargets");
  }

  if (config.trafficstarsTargets !== undefined) {
    validatePopunderTargets(config.trafficstarsTargets, "trafficstarsTargets");
  }

  if (config.clickadillaTargets !== undefined) {
    validatePopunderTargets(config.clickadillaTargets, "clickadillaTargets");
  }

  if (config.hilltopadsTargets !== undefined) {
    validatePopunderTargets(config.hilltopadsTargets, "hilltopadsTargets");
  }

  if (config.webpush !== undefined) {
    validateWebPushConfig(config.webpush);
  }

  if (config.typosquat !== undefined) {
    validateTyposquatConfig(config.typosquat);
  }

  if (config.chromeUnsafeSiteReport !== undefined) {
    validateChromeUnsafeSiteReportConfig(config.chromeUnsafeSiteReport);
  }

  if (config.netcraftIssueReview !== undefined) {
    validateNetcraftIssueReviewConfig(config.netcraftIssueReview);
  }

  return config;
}

export function validateNetcraftIssueReviewConfig(value: unknown): void {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("config.json netcraftIssueReview must be an object.");
  }

  const obj = value as Record<string, unknown>;
  if (obj.enabled !== undefined && typeof obj.enabled !== "boolean") {
    throw new Error(
      "config.json netcraftIssueReview.enabled must be a boolean."
    );
  }
  if (obj.models !== undefined) {
    if (
      !Array.isArray(obj.models) ||
      obj.models.length === 0 ||
      !obj.models.every((m) => typeof m === "string" && m.trim() !== "")
    ) {
      throw new Error(
        "config.json netcraftIssueReview.models must be a non-empty array of model strings."
      );
    }
  }

  const checkUnitProb = (field: string, fallback: number): number => {
    const raw = obj[field] ?? fallback;
    if (typeof raw !== "number" || !Number.isFinite(raw) || raw < 0 || raw > 1) {
      throw new Error(
        `config.json netcraftIssueReview.${field} must be a number between 0 and 1.`
      );
    }
    return raw;
  };

  const submitThreshold = checkUnitProb(
    "submitThreshold",
    DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.submitThreshold
  );
  const rejectThreshold = checkUnitProb(
    "rejectThreshold",
    DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.rejectThreshold
  );
  if (rejectThreshold >= submitThreshold) {
    throw new Error(
      "config.json netcraftIssueReview.rejectThreshold must be less than submitThreshold."
    );
  }

  const maxAffiliateForSubmit = checkUnitProb(
    "maxAffiliateForSubmit",
    DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.maxAffiliateForSubmit
  );
  const affiliateRejectThreshold = checkUnitProb(
    "affiliateRejectThreshold",
    DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG.affiliateRejectThreshold
  );
  if (maxAffiliateForSubmit > affiliateRejectThreshold) {
    throw new Error(
      "config.json netcraftIssueReview.maxAffiliateForSubmit must be <= affiliateRejectThreshold."
    );
  }

  if (
    obj.batchLimit !== undefined &&
    (!Number.isInteger(obj.batchLimit) ||
      (obj.batchLimit as number) < 1 ||
      (obj.batchLimit as number) > 50)
  ) {
    throw new Error(
      "config.json netcraftIssueReview.batchLimit must be an integer between 1 and 50."
    );
  }
  if (
    obj.submitDelayMs !== undefined &&
    (typeof obj.submitDelayMs !== "number" ||
      !Number.isFinite(obj.submitDelayMs) ||
      obj.submitDelayMs < 0 ||
      obj.submitDelayMs > 60_000)
  ) {
    throw new Error(
      "config.json netcraftIssueReview.submitDelayMs must be a number between 0 and 60000."
    );
  }
  if (
    obj.timeoutMs !== undefined &&
    (typeof obj.timeoutMs !== "number" ||
      !Number.isFinite(obj.timeoutMs) ||
      obj.timeoutMs < 1000 ||
      obj.timeoutMs > 120_000)
  ) {
    throw new Error(
      "config.json netcraftIssueReview.timeoutMs must be a number between 1000 and 120000."
    );
  }
}

export function validateChromeUnsafeSiteReportConfig(value: unknown): void {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("config.json chromeUnsafeSiteReport must be an object.");
  }

  const obj = value as Record<string, unknown>;
  if (obj.enabled !== undefined && typeof obj.enabled !== "boolean") {
    throw new Error(
      "config.json chromeUnsafeSiteReport.enabled must be a boolean."
    );
  }
  if (
    obj.profileDir !== undefined &&
    (typeof obj.profileDir !== "string" || obj.profileDir.trim() === "")
  ) {
    throw new Error(
      "config.json chromeUnsafeSiteReport.profileDir must be a non-empty string."
    );
  }
  if (
    obj.enhancedProtection !== undefined &&
    typeof obj.enhancedProtection !== "boolean"
  ) {
    throw new Error(
      "config.json chromeUnsafeSiteReport.enhancedProtection must be a boolean."
    );
  }
}

export function validateTyposquatConfig(typosquat: unknown): void {
  if (
    typosquat === null ||
    typeof typosquat !== "object" ||
    Array.isArray(typosquat)
  ) {
    throw new Error("config.json typosquat must be an object.");
  }

  const obj = typosquat as Record<string, unknown>;
  if (
    obj.peakBatchSize !== undefined &&
    (!Number.isInteger(obj.peakBatchSize) ||
      (obj.peakBatchSize as number) < 1 ||
      (obj.peakBatchSize as number) > 10)
  ) {
    throw new Error(
      "config.json typosquat.peakBatchSize must be an integer between 1 and 10."
    );
  }
  if (
    obj.offPeakBatchSize !== undefined &&
    (!Number.isInteger(obj.offPeakBatchSize) ||
      (obj.offPeakBatchSize as number) < 1 ||
      (obj.offPeakBatchSize as number) > 10)
  ) {
    throw new Error(
      "config.json typosquat.offPeakBatchSize must be an integer between 1 and 10."
    );
  }

  const minStagger =
    obj.minStaggerSec ?? DEFAULT_TYPOSQUAT_CONFIG.minStaggerSec;
  const maxStagger =
    obj.maxStaggerSec ?? DEFAULT_TYPOSQUAT_CONFIG.maxStaggerSec;

  if (
    typeof minStagger !== "number" ||
    !Number.isFinite(minStagger) ||
    minStagger < 0
  ) {
    throw new Error(
      "config.json typosquat.minStaggerSec must be a non-negative number."
    );
  }
  if (
    typeof maxStagger !== "number" ||
    !Number.isFinite(maxStagger) ||
    maxStagger < minStagger
  ) {
    throw new Error(
      "config.json typosquat.maxStaggerSec must be a number >= minStaggerSec."
    );
  }
}

export function validateDecisionModelConfig(
  decisionModel: DecisionModelConfig,
  openRouterApiKey: unknown
): void {
  if (typeof openRouterApiKey !== "string" || openRouterApiKey.trim() === "") {
    throw new Error(
      'config.json has decisionModel.enabled but "openRouterApiKey" is missing. ' +
        "Set it to ${OPENROUTER_API_KEY} and define the env var."
    );
  }
  if (typeof decisionModel.model !== "string" || decisionModel.model.trim() === "") {
    throw new Error(
      'config.json has decisionModel.enabled but "decisionModel.model" is missing.'
    );
  }
  if (decisionModel.fallbackModels !== undefined) {
    if (
      !Array.isArray(decisionModel.fallbackModels) ||
      decisionModel.fallbackModels.some(
        (model) => typeof model !== "string" || model.trim() === ""
      )
    ) {
      throw new Error(
        "config.json decisionModel.fallbackModels must be an array of non-empty strings."
      );
    }
  }
  if (
    typeof decisionModel.strongThreshold !== "number" ||
    typeof decisionModel.reviewThreshold !== "number" ||
    decisionModel.strongThreshold <= decisionModel.reviewThreshold
  ) {
    throw new Error(
      "config.json decisionModel thresholds must be numbers and strongThreshold " +
        "must be greater than reviewThreshold."
    );
  }
  if (
    decisionModel.negativeThreshold !== undefined &&
    (typeof decisionModel.negativeThreshold !== "number" ||
      decisionModel.negativeThreshold >= decisionModel.reviewThreshold)
  ) {
    throw new Error(
      "config.json decisionModel.negativeThreshold must be a number below reviewThreshold."
    );
  }
  if (decisionModel.mode !== "advisory" && decisionModel.mode !== "active") {
    throw new Error('config.json decisionModel.mode must be "advisory" or "active".');
  }
  if (decisionModel.actions !== undefined) {
    for (const key of ["rescue", "affiliateVeto", "blanketVeto"] as const) {
      const value = decisionModel.actions[key];
      if (value !== undefined && typeof value !== "boolean") {
        throw new Error(
          `config.json decisionModel.actions.${key} must be a boolean.`
        );
      }
    }
  }
  if (typeof decisionModel.timeoutMs !== "number" || decisionModel.timeoutMs <= 0) {
    throw new Error("config.json decisionModel.timeoutMs must be a positive number.");
  }
  if (
    decisionModel.maxRetries !== undefined &&
    (!Number.isInteger(decisionModel.maxRetries) || decisionModel.maxRetries < 0)
  ) {
    throw new Error("config.json decisionModel.maxRetries must be a non-negative integer.");
  }
}

export function validateWebPushConfig(webpush: unknown): void {
  if (webpush === null || typeof webpush !== "object" || Array.isArray(webpush)) {
    throw new Error("config.json webpush must be an object.");
  }

  const obj = webpush as Record<string, unknown>;
  if (
    obj.profileDir !== undefined &&
    (typeof obj.profileDir !== "string" || obj.profileDir.trim() === "")
  ) {
    throw new Error("config.json webpush.profileDir must be a non-empty string.");
  }
  if (
    obj.maxSubscriptions !== undefined &&
    (!Number.isInteger(obj.maxSubscriptions) ||
      (obj.maxSubscriptions as number) <= 0 ||
      (obj.maxSubscriptions as number) > 500)
  ) {
    throw new Error(
      "config.json webpush.maxSubscriptions must be an integer between 1 and 500."
    );
  }
  if (
    obj.maxClicksPerCycle !== undefined &&
    (!Number.isInteger(obj.maxClicksPerCycle) ||
      (obj.maxClicksPerCycle as number) <= 0 ||
      (obj.maxClicksPerCycle as number) > 25)
  ) {
    throw new Error(
      "config.json webpush.maxClicksPerCycle must be an integer between 1 and 25."
    );
  }
  if (
    obj.maxNotificationAgeMin !== undefined &&
    (!Number.isInteger(obj.maxNotificationAgeMin) ||
      (obj.maxNotificationAgeMin as number) <= 0 ||
      (obj.maxNotificationAgeMin as number) > 1440)
  ) {
    throw new Error(
      "config.json webpush.maxNotificationAgeMin must be an integer between 1 and 1440."
    );
  }
  if (
    obj.offPeakProcess !== undefined &&
    typeof obj.offPeakProcess !== "boolean"
  ) {
    throw new Error("config.json webpush.offPeakProcess must be a boolean.");
  }
}

export function validateAdsenseTargets(targets: unknown): void {
  if (!Array.isArray(targets)) {
    throw new Error("config.json adsenseTargets must be an array.");
  }

  for (let i = 0; i < targets.length; i++) {
    const entry = targets[i];
    const urlStr =
      typeof entry === "string"
        ? entry
        : entry !== null && typeof entry === "object"
          ? (entry as { url?: unknown }).url
          : undefined;

    if (typeof urlStr !== "string" || urlStr.trim() === "") {
      throw new Error(
        `config.json adsenseTargets[${i}] must be a URL string or an object with a non-empty "url".`
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(urlStr.trim());
    } catch {
      throw new Error(
        `config.json adsenseTargets[${i}] has invalid URL "${urlStr}".`
      );
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(
        `config.json adsenseTargets[${i}] URL must use http or https.`
      );
    }

    if (typeof entry === "object" && entry !== null) {
      const obj = entry as Record<string, unknown>;
      if (
        obj.waitUntil !== undefined &&
        obj.waitUntil !== "load" &&
        obj.waitUntil !== "domcontentloaded"
      ) {
        throw new Error(
          `config.json adsenseTargets[${i}].waitUntil must be "load" or "domcontentloaded".`
        );
      }
      if (
        obj.postFillSettleMs !== undefined &&
        (typeof obj.postFillSettleMs !== "number" ||
          !Number.isFinite(obj.postFillSettleMs) ||
          obj.postFillSettleMs < 0)
      ) {
        throw new Error(
          `config.json adsenseTargets[${i}].postFillSettleMs must be a non-negative number.`
        );
      }
    }
  }
}

export function validatePopunderTargets(
  targets: unknown,
  configKey: string = "adspyglassTargets",
): void {
  if (!Array.isArray(targets)) {
    throw new Error(`config.json ${configKey} must be an array.`);
  }

  for (let i = 0; i < targets.length; i++) {
    const entry = targets[i];
    const urlStr =
      typeof entry === "string"
        ? entry
        : entry !== null && typeof entry === "object"
          ? (entry as { url?: unknown }).url
          : undefined;

    if (typeof urlStr !== "string" || urlStr.trim() === "") {
      throw new Error(
        `config.json ${configKey}[${i}] must be a URL string or an object with a non-empty "url".`
      );
    }

    let parsed: URL;
    try {
      parsed = new URL(urlStr.trim());
    } catch {
      throw new Error(
        `config.json ${configKey}[${i}] has invalid URL "${urlStr}".`
      );
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new Error(
        `config.json ${configKey}[${i}] URL must use http or https.`
      );
    }

    if (typeof entry === "object" && entry !== null) {
      const obj = entry as Record<string, unknown>;
      if (
        obj.maxClicks !== undefined &&
        (!Number.isInteger(obj.maxClicks) || (obj.maxClicks as number) <= 0)
      ) {
        throw new Error(
          `config.json ${configKey}[${i}].maxClicks must be a positive integer.`
        );
      }
      if (
        obj.maxPopups !== undefined &&
        (!Number.isInteger(obj.maxPopups) || (obj.maxPopups as number) <= 0)
      ) {
        throw new Error(
          `config.json ${configKey}[${i}].maxPopups must be a positive integer.`
        );
      }
      if (
        obj.triggerOnHomepage !== undefined &&
        typeof obj.triggerOnHomepage !== "boolean"
      ) {
        throw new Error(
          `config.json ${configKey}[${i}].triggerOnHomepage must be a boolean.`
        );
      }
    }
  }
}

export function validateAdSpyGlassTargets(targets: unknown): void {
  validatePopunderTargets(targets, "adspyglassTargets");
}

/**
 * Hunters that need an explicit opt-in in config.json. Includes hunters that
 * require credentials (taboola), newer hunters (exoclick), and legacy hunters
 * whose upstream ad surfaces have largely dried up (search, pornhub).
 */
const DEFAULT_DISABLED_HUNTERS = new Set<HunterName>([
  "search",
  "pornhub",
  "taboola",
  "exoclick",
  "trafficstars",
  "clickadilla",
  "hilltopads",
  "webpush",
]);

/** A hunter is enabled unless explicitly disabled in config. */
export function isHunterEnabled(config: Config, hunter: HunterName): boolean {
  return config.hunters?.[hunter] ?? !DEFAULT_DISABLED_HUNTERS.has(hunter);
}
