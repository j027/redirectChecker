import { describe, expect, it } from "vitest";
import {
  DEFAULT_CHROME_UNSAFE_SITE_REPORT_CONFIG,
  DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG,
  DEFAULT_NETCRAFT_ISSUE_REVIEW_MODELS,
  DEFAULT_SIBLING_DISCOVERY_CONFIG,
  DEFAULT_TYPOSQUAT_CONFIG,
  DEFAULT_WEBPUSH_CONFIG,
  HUNTER_NAMES,
  isHunterEnabled,
  resolveChromeUnsafeSiteReportConfig,
  resolveNetcraftIssueReviewConfig,
  resolveSiblingDiscoveryConfig,
  resolveTyposquatConfig,
  resolveWebPushConfig,
  validateChromeUnsafeSiteReportConfig,
  validateDecisionModelConfig,
  validateNetcraftIssueReviewConfig,
  validateTyposquatConfig,
  validateWebPushConfig,
  type Config,
  type DecisionModelConfig,
} from "../src/config.js";

describe("webpush config", () => {
  it("registers webpush in HUNTER_NAMES as opt-in by default", () => {
    expect(HUNTER_NAMES).toContain("webpush");

    const minimalConfig = {} as Config;
    expect(isHunterEnabled(minimalConfig, "webpush")).toBe(false);
    expect(
      isHunterEnabled({ hunters: { webpush: true } } as Config, "webpush")
    ).toBe(true);
    expect(
      isHunterEnabled({ hunters: { webpush: false } } as Config, "webpush")
    ).toBe(false);
  });

  it("resolves default WebPush settings when omitted", () => {
    expect(resolveWebPushConfig(undefined)).toEqual(DEFAULT_WEBPUSH_CONFIG);
    expect(
      resolveWebPushConfig({
        profileDir: "  data/custom-profile  ",
        maxSubscriptions: 30,
        offPeakProcess: true,
      })
    ).toEqual({
      profileDir: "data/custom-profile",
      maxSubscriptions: 30,
      maxClicksPerCycle: 3,
      maxNotificationAgeMin: 60,
      offPeakProcess: true,
    });
  });

  it("validates webpush config bounds", () => {
    expect(() =>
      validateWebPushConfig({
        profileDir: "data/webpush-profile",
        maxSubscriptions: 50,
        maxClicksPerCycle: 3,
        maxNotificationAgeMin: 60,
        offPeakProcess: false,
      })
    ).not.toThrow();

    expect(() => validateWebPushConfig(null)).toThrow(/must be an object/);
    expect(() => validateWebPushConfig({ profileDir: "   " })).toThrow(
      /profileDir/
    );
    expect(() => validateWebPushConfig({ maxSubscriptions: 0 })).toThrow(
      /maxSubscriptions/
    );
    expect(() => validateWebPushConfig({ maxSubscriptions: 501 })).toThrow(
      /maxSubscriptions/
    );
    expect(() => validateWebPushConfig({ maxClicksPerCycle: 0 })).toThrow(
      /maxClicksPerCycle/
    );
    expect(() => validateWebPushConfig({ maxClicksPerCycle: 26 })).toThrow(
      /maxClicksPerCycle/
    );
    expect(() => validateWebPushConfig({ maxNotificationAgeMin: 0 })).toThrow(
      /maxNotificationAgeMin/
    );
    expect(() =>
      validateWebPushConfig({ maxNotificationAgeMin: 1441 })
    ).toThrow(/maxNotificationAgeMin/);
    expect(() =>
      validateWebPushConfig({ offPeakProcess: "yes" as unknown as boolean })
    ).toThrow(/offPeakProcess/);
  });
});

describe("typosquat config", () => {
  it("resolves default typosquat batching settings when omitted", () => {
    expect(resolveTyposquatConfig(undefined)).toEqual(DEFAULT_TYPOSQUAT_CONFIG);
    expect(
      resolveTyposquatConfig({
        peakBatchSize: 5,
        minStaggerSec: 1,
      })
    ).toEqual({
      peakBatchSize: 5,
      offPeakBatchSize: 3,
      minStaggerSec: 1,
      maxStaggerSec: 5,
    });
  });

  it("validates typosquat config bounds", () => {
    expect(() =>
      validateTyposquatConfig({
        peakBatchSize: 4,
        offPeakBatchSize: 3,
        minStaggerSec: 2,
        maxStaggerSec: 5,
      })
    ).not.toThrow();

    expect(() => validateTyposquatConfig(null)).toThrow(/must be an object/);
    expect(() => validateTyposquatConfig({ peakBatchSize: 0 })).toThrow(
      /peakBatchSize/
    );
    expect(() => validateTyposquatConfig({ peakBatchSize: 11 })).toThrow(
      /peakBatchSize/
    );
    expect(() => validateTyposquatConfig({ offPeakBatchSize: 0 })).toThrow(
      /offPeakBatchSize/
    );
    expect(() => validateTyposquatConfig({ minStaggerSec: -1 })).toThrow(
      /minStaggerSec/
    );
    expect(() =>
      validateTyposquatConfig({ minStaggerSec: 6, maxStaggerSec: 3 })
    ).toThrow(/maxStaggerSec/);
  });
});

describe("decisionModel fallbackModels config validation", () => {
  it("accepts non-empty string arrays and rejects invalid fallbackModels entries", () => {
    const base: DecisionModelConfig = {
      enabled: true,
      mode: "active",
      model: "nace-ai/drex-max-v2",
      fallbackModels: [
        "~google/gemini-decision-latest",
        "baseten/bison-1",
        "~liquid/d1-ultra-latest",
      ],
      strongThreshold: 0.9,
      reviewThreshold: 0.5,
      timeoutMs: 10000,
    };

    expect(() => validateDecisionModelConfig(base, "test-key")).not.toThrow();
    expect(() =>
      validateDecisionModelConfig(
        { ...base, fallbackModels: undefined },
        "test-key"
      )
    ).not.toThrow();
    expect(() =>
      validateDecisionModelConfig({ ...base, fallbackModels: [""] }, "test-key")
    ).toThrow(/fallbackModels/);
    expect(() =>
      validateDecisionModelConfig(
        {
          ...base,
          fallbackModels: "google/gemini-decision-2" as unknown as string[],
        },
        "test-key"
      )
    ).toThrow(/fallbackModels/);
  });
});

describe("chromeUnsafeSiteReport config", () => {
  it("resolves defaults when omitted", () => {
    expect(resolveChromeUnsafeSiteReportConfig(undefined)).toEqual(
      DEFAULT_CHROME_UNSAFE_SITE_REPORT_CONFIG
    );
    expect(DEFAULT_CHROME_UNSAFE_SITE_REPORT_CONFIG.enhancedProtection).toBe(
      true
    );
    expect(
      resolveChromeUnsafeSiteReportConfig({
        enabled: false,
        profileDir: "  data/custom-sb-profile  ",
        enhancedProtection: false,
      })
    ).toEqual({
      enabled: false,
      profileDir: "data/custom-sb-profile",
      enhancedProtection: false,
    });
  });

  it("validates chromeUnsafeSiteReport fields", () => {
    expect(() =>
      validateChromeUnsafeSiteReportConfig({
        enabled: true,
        profileDir: "data/chrome-unsafe-site-profile",
        enhancedProtection: false,
      })
    ).not.toThrow();

    expect(() => validateChromeUnsafeSiteReportConfig(null)).toThrow(
      /must be an object/
    );
    expect(() =>
      validateChromeUnsafeSiteReportConfig({
        enabled: "yes" as unknown as boolean,
      })
    ).toThrow(/enabled/);
    expect(() =>
      validateChromeUnsafeSiteReportConfig({ profileDir: "   " })
    ).toThrow(/profileDir/);
    expect(() =>
      validateChromeUnsafeSiteReportConfig({
        enhancedProtection: 1 as unknown as boolean,
      })
    ).toThrow(/enhancedProtection/);
  });
});

describe("siblingDiscovery config", () => {
  it("resolves defaults and applies overrides cleanly", () => {
    expect(resolveSiblingDiscoveryConfig(undefined)).toEqual(
      DEFAULT_SIBLING_DISCOVERY_CONFIG
    );
    expect(DEFAULT_SIBLING_DISCOVERY_CONFIG.maxPromotionsPerDay).toBe(30);
    expect(DEFAULT_SIBLING_DISCOVERY_CONFIG.maxDepth).toBe(5);
    expect(DEFAULT_SIBLING_DISCOVERY_CONFIG.maxPendingQueue).toBe(500);
    expect(DEFAULT_SIBLING_DISCOVERY_CONFIG.probeOriginIp).toBe(true);
    expect(DEFAULT_SIBLING_DISCOVERY_CONFIG.skipWebRisk).toBe(false);
    expect(DEFAULT_SIBLING_DISCOVERY_CONFIG.skipDiscourse).toBe(true);

    expect(
      resolveSiblingDiscoveryConfig({
        enabled: false,
        drainIntervalMs: 120_000,
        maxPromotionsPerDay: 15,
        maxDepth: 3,
        maxPendingQueue: 250,
        probeOriginIp: false,
        skipWebRisk: true,
        skipDiscourse: false,
      })
    ).toEqual({
      enabled: false,
      drainIntervalMs: 120_000,
      maxPromotionsPerDay: 15,
      maxChecksPerDay: 90,
      maxCandidatesPerScam: 100,
      maxDepth: 3,
      maxPendingQueue: 250,
      probeOriginIp: false,
      skipWebRisk: true,
      skipDiscourse: false,
    });

    // Invalid low values fall back to defaults
    expect(
      resolveSiblingDiscoveryConfig({
        drainIntervalMs: 500,
        maxPromotionsPerDay: 0,
        maxDepth: 0,
        maxPendingQueue: 0,
      })
    ).toEqual(DEFAULT_SIBLING_DISCOVERY_CONFIG);
  });
});

describe("netcraftIssueReview config", () => {
  it("resolves defaults and applies overrides cleanly", () => {
    expect(resolveNetcraftIssueReviewConfig(undefined)).toEqual(
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG
    );
    expect(DEFAULT_NETCRAFT_ISSUE_REVIEW_MODELS).toContain(
      "~google/gemini-decision-latest"
    );
    expect(DEFAULT_NETCRAFT_ISSUE_REVIEW_MODELS).toContain(
      "~typesafe/jev-latest"
    );

    expect(
      resolveNetcraftIssueReviewConfig({
        enabled: false,
        models: ["  baseten/mammoth-1  ", "~typesafe/jev-latest"],
        submitThreshold: 0.92,
        rejectThreshold: 0.15,
        batchLimit: 5,
      })
    ).toEqual({
      ...DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG,
      enabled: false,
      models: ["baseten/mammoth-1", "~typesafe/jev-latest"],
      submitThreshold: 0.92,
      rejectThreshold: 0.15,
      batchLimit: 5,
    });
  });

  it("validates netcraftIssueReview config bounds", () => {
    expect(() =>
      validateNetcraftIssueReviewConfig({
        enabled: true,
        models: ["~google/gemini-decision-latest", "baseten/mammoth-1"],
        submitThreshold: 0.9,
        rejectThreshold: 0.2,
        maxAffiliateForSubmit: 0.3,
        affiliateRejectThreshold: 0.7,
        batchLimit: 10,
        submitDelayMs: 1500,
        timeoutMs: 20_000,
      })
    ).not.toThrow();

    expect(() => validateNetcraftIssueReviewConfig(null)).toThrow(/must be an object/);
    expect(() => validateNetcraftIssueReviewConfig({ models: [] })).toThrow(/models/);
    expect(() =>
      validateNetcraftIssueReviewConfig({ submitThreshold: 0.5, rejectThreshold: 0.5 })
    ).toThrow(/rejectThreshold/);
    expect(() =>
      validateNetcraftIssueReviewConfig({
        maxAffiliateForSubmit: 0.8,
        affiliateRejectThreshold: 0.7,
      })
    ).toThrow(/maxAffiliateForSubmit/);
    expect(() => validateNetcraftIssueReviewConfig({ batchLimit: 0 })).toThrow(/batchLimit/);
    expect(() => validateNetcraftIssueReviewConfig({ timeoutMs: 500 })).toThrow(/timeoutMs/);
  });
});
