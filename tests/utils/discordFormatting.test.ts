import { describe, expect, it } from "vitest";
import {
  EMOJI,
  formatDecisionModelPercent,
  formatDecisionModelScore,
  type SignalData,
} from "../../src/utils/discordFormatting.js";
import {
  applyCampaignAttributionToEmbed,
  buildScamDetectedDiscordEmbed,
} from "../../src/services/reporting/reportService.js";
import {
  buildAddResultEmbed,
  evaluateAddClassification,
} from "../../src/commands/add.js";
import { formatStatusDestinationScores } from "../../src/commands/status.js";
import { createEmptySignals } from "../../src/services/classification/signalService.js";

const EMPTY_SIGNAL_DATA: SignalData = {
  fullscreen: false,
  keyboardLock: false,
  pointerLock: false,
  thirdPartyHosting: false,
  ipAddress: false,
  pageFrozen: false,
  workerBomb: false,
};

describe("Discord Drex decision-model formatting helpers", () => {
  it("formats valid probabilities as 1-decimal percentages and returns null on invalid values", () => {
    expect(formatDecisionModelPercent(0.9923)).toBe("99.2%");
    expect(formatDecisionModelPercent(0.996)).toBe("99.6%");
    expect(formatDecisionModelPercent(0.0012)).toBe("0.1%");
    expect(formatDecisionModelPercent(0)).toBe("0.0%");
    expect(formatDecisionModelPercent(1)).toBe("100.0%");

    expect(formatDecisionModelPercent(null)).toBeNull();
    expect(formatDecisionModelPercent(undefined)).toBeNull();
    expect(formatDecisionModelPercent(Number.NaN)).toBeNull();
    expect(formatDecisionModelPercent(-0.1)).toBeNull();
    expect(formatDecisionModelPercent(1.2)).toBeNull();
  });

  it("appends rescue/veto action tags only when applied (or unspecified)", () => {
    expect(formatDecisionModelScore(0.992, "rescue", true)).toBe(
      "99.2% (rescue)"
    );
    expect(formatDecisionModelScore(0.992, "rescue", null)).toBe(
      "99.2% (rescue)"
    );
    expect(
      formatDecisionModelScore(0.012, "affiliate_suppression", true)
    ).toBe("1.2% (affiliate veto)");
    expect(formatDecisionModelScore(0.012, "veto", true)).toBe("1.2% (veto)");
    expect(formatDecisionModelScore(0.996, "agree", false)).toBe("99.6%");
    expect(formatDecisionModelScore(0.012, "veto", false)).toBe("1.2%");
    expect(formatDecisionModelScore(0.992, "rescue", false)).toBe("99.2%");
    expect(formatDecisionModelScore(null, "rescue", true)).toBeNull();
  });
});

describe("Scam Detected Discord embed", () => {
  it("shows Drex rescue percentage and clarifies ONNX not-scam verdict", () => {
    const embed = buildScamDetectedDiscordEmbed({
      site: "https://node-01.example.com/page/index.html",
      redirect: "https://cloaker.example.org/go",
      signals: { ...createEmptySignals(), keyboardLockRequested: true },
      confidenceScore: 0.567,
      classification: {
        classifierIsScam: false,
        classifierConfidence: 0.567,
        decisionModel: {
          targetProbability: 0.9933,
          action: "rescue",
          applied: true,
          finalIsScam: true,
        },
      },
      discoveryNote: "DOM sibling of node-00.example.com",
    });

    const fields = embed.toJSON().fields ?? [];
    expect(fields).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          name: "Confidence",
          value: "57% (not scam)",
        }),
        expect.objectContaining({
          name: "Drex",
          value: "99.3% (rescue)",
        }),
        expect.objectContaining({
          name: "Discovery",
          value: "DOM sibling of node-00.example.com",
        }),
      ])
    );
  });

  it("omits Drex field cleanly when decision model did not run", () => {
    const embed = buildScamDetectedDiscordEmbed({
      site: "https://node-02.example.com/",
      redirect: "https://cloaker.example.org/go",
      confidenceScore: 0.96,
      classification: {
        classifierIsScam: true,
        classifierConfidence: 0.96,
        decisionModel: null,
      },
    });

    const fields = embed.toJSON().fields ?? [];
    expect(fields.find((f) => f.name === "Confidence")?.value).toBe("96%");
    expect(fields.find((f) => f.name === "Drex")).toBeUndefined();
  });

  it("applies and idempotently updates Campaign and Phone fields on an existing Scam Detected embed", () => {
    const base = buildScamDetectedDiscordEmbed({
      site: "https://node-01.example.com/page/index.html",
      redirect: "https://cloaker.example.org/go",
      confidenceScore: 0.96,
    });

    const attributed = applyCampaignAttributionToEmbed(base.toJSON(), {
      redirectDestinationId: 42,
      campaignId: 2,
      campaignLabel: null,
      matchReason: "new_campaign",
      phones: ["+18995550201"],
    });
    const fields1 = attributed.toJSON().fields ?? [];
    expect(fields1.find((f) => f.name === "Campaign")?.value).toBe(
      "Campaign #2 (new)"
    );
    expect(fields1.find((f) => f.name === "Phone")?.value).toBe(
      "`+1-899-555-0201`"
    );

    // Subsequent merge replaces Campaign without duplicating and preserves Phone
    const merged = applyCampaignAttributionToEmbed(attributed.toJSON(), {
      redirectDestinationId: 42,
      campaignId: 1,
      campaignLabel: "cluster-alpha",
      matchReason: "cloudflare_ns",
    });
    const fields2 = merged.toJSON().fields ?? [];
    expect(fields2.filter((f) => f.name === "Campaign")).toHaveLength(1);
    expect(fields2.find((f) => f.name === "Campaign")?.value).toBe(
      "cluster-alpha (#1) · cloudflare ns"
    );
    expect(fields2.find((f) => f.name === "Phone")?.value).toBe(
      "`+1-899-555-0201`"
    );
  });
});

describe("/add verdict evaluation and embed", () => {
  it("adds and labels Drex-rescued scams even when ONNX predicted not scam", () => {
    const classificationResult = {
      isScam: false,
      confidenceScore: 0.531,
      signals: createEmptySignals(),
      decisionModel: {
        targetProbability: 0.992,
        affiliateProbability: 0.002,
        isTarget: true,
        isAffiliateScareware: false,
        threshold: 0.85,
        model: "test-model",
        promptVersion: "v1",
        latencyMs: 120,
        cost: 0.0001,
        mode: "active" as const,
        action: "rescue" as const,
        applied: true,
        finalIsScam: true,
      },
    };

    const evaluation = evaluateAddClassification(classificationResult);
    expect(evaluation.effectiveScam).toBe(true);
    expect(evaluation.shouldAdd).toBe(true);
    expect(evaluation.drexLabel).toBe("99.2% (rescue)");
    expect(evaluation.effectiveVerdictLabel).toBe("Scam (Drex rescue)");

    const embed = buildAddResultEmbed({
      classificationResult,
      evaluation,
      action: "Added to monitoring",
      redirectDestination: "https://node-01.example.com/page/index.html",
    }).toJSON();

    expect(embed.title).toBe("⚠️ Scam detected");
    expect(embed.fields).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          name: "ONNX verdict",
          value: "Not scam (53%)",
        }),
        expect.objectContaining({ name: "Drex", value: "99.2% (rescue)" }),
        expect.objectContaining({
          name: "Effective verdict",
          value: "Scam (Drex rescue)",
        }),
      ])
    );
  });

  it("skips adding when Drex applies an affiliate veto", () => {
    const classificationResult = {
      isScam: true,
      confidenceScore: 0.91,
      signals: { ...createEmptySignals(), isThirdPartyHosting: true },
      decisionModel: {
        targetProbability: 0.012,
        affiliateProbability: 0.96,
        isTarget: false,
        isAffiliateScareware: true,
        threshold: 0.85,
        model: "test-model",
        promptVersion: "v1",
        latencyMs: 120,
        cost: 0.0001,
        mode: "active" as const,
        action: "affiliate_suppression" as const,
        applied: true,
        finalIsScam: false,
      },
    };

    const evaluation = evaluateAddClassification(classificationResult);
    expect(evaluation.effectiveScam).toBe(false);
    expect(evaluation.shouldAdd).toBe(false);
    expect(evaluation.drexLabel).toBe("1.2% (affiliate veto)");
    expect(evaluation.effectiveVerdictLabel).toBe(
      "Not flagged (affiliate veto)"
    );
  });

  it("preserves manual-add fallback when ONNX flags scam without signals and Drex is unavailable", () => {
    const evaluation = evaluateAddClassification({
      isScam: true,
      confidenceScore: 0.92,
      signals: createEmptySignals(),
      decisionModel: null,
    });

    expect(evaluation.effectiveScam).toBe(false);
    expect(evaluation.shouldAdd).toBe(true);
    expect(evaluation.drexLabel).toBe("N/A");
    expect(evaluation.effectiveVerdictLabel).toBe("Not flagged");
  });
});

describe("/status destination score formatting", () => {
  it("formats scams with Drex rescue, Drex agreement, and legacy pre-Drex rows", () => {
    expect(
      formatStatusDestinationScores({
        isScam: true,
        classifierIsScam: false,
        confidenceScore: 0.531,
        signals: EMPTY_SIGNAL_DATA,
        decisionModelTargetProbability: 0.992,
        decisionModelAction: "rescue",
        decisionModelApplied: true,
      })
    ).toBe("\n(ONNX not scam 53% · Drex 99.2% rescue)");

    expect(
      formatStatusDestinationScores({
        isScam: true,
        classifierIsScam: true,
        confidenceScore: 0.96,
        signals: { ...EMPTY_SIGNAL_DATA, fullscreen: true, keyboardLock: true },
        decisionModelTargetProbability: 0.996,
        decisionModelAction: "agree",
        decisionModelApplied: false,
      })
    ).toBe(
      `\n${EMOJI.FULLSCREEN}${EMOJI.KEYBOARD_LOCK} (ONNX 96% · Drex 99.6%)`
    );

    expect(
      formatStatusDestinationScores({
        isScam: true,
        classifierIsScam: true,
        confidenceScore: 0.94,
        signals: { ...EMPTY_SIGNAL_DATA, fullscreen: true },
        decisionModelTargetProbability: null,
        decisionModelAction: null,
        decisionModelApplied: null,
      })
    ).toBe(`\n${EMOJI.FULLSCREEN} (94%)`);
  });

  it("shows compact Drex veto note on suppressed non-scams and stays silent on normal clean rows", () => {
    expect(
      formatStatusDestinationScores({
        isScam: false,
        classifierIsScam: true,
        confidenceScore: 0.9,
        signals: EMPTY_SIGNAL_DATA,
        decisionModelTargetProbability: 0.012,
        decisionModelAction: "affiliate_suppression",
        decisionModelApplied: true,
      })
    ).toBe("\n(Drex 1.2% affiliate veto)");

    expect(
      formatStatusDestinationScores({
        isScam: false,
        classifierIsScam: false,
        confidenceScore: 0.98,
        signals: EMPTY_SIGNAL_DATA,
        decisionModelTargetProbability: 0.004,
        decisionModelAction: "none",
        decisionModelApplied: false,
      })
    ).toBe("");
  });
});
