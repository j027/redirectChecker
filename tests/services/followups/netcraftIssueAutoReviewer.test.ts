import { describe, it, expect, vi, beforeEach } from "vitest";
import type { fetch as undiciFetch } from "undici";
import {
  buildAppealReviewStateText,
  evaluateAppealReviewDecision,
  extractOriginalDecisionModels,
  normalizeDecisionModelFamily,
  reviewCandidateWithDecisionModel,
  selectDistinctAppealReviewModels,
  type AppealDecisionModelAnswer,
} from "../../../src/services/followups/netcraftIssueAutoReviewer.js";
import type { EnrichedNetcraftIssueCandidate } from "../../../src/services/followups/netcraftIssueService.js";
import { DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG } from "../../../src/config.js";

function makeCandidate(
  overrides: Partial<EnrichedNetcraftIssueCandidate> = {},
): EnrichedNetcraftIssueCandidate {
  return {
    id: 42,
    channel: "netcraft",
    followup_id: 100,
    report_submission_id: 200,
    submission_uuid: "uuid-42",
    url: "https://support-alert.example/win/index.html",
    status: "candidate",
    reason: "netcraft_no_threats_drex_rescue",
    reviewer_type: null,
    reviewer_notes: null,
    evidence: {
      decision_model: {
        model: "nace-ai/drex-max-v2",
        target_probability: 0.99,
        action: "rescue",
      },
      signals: {
        keyboard_lock: true,
        fullscreen: false,
      },
    },
    payload: { additional_info: "Standard appeal" },
    response: null,
    submitted_at: null,
    resolved_at: null,
    netcraft_issue_checked_at: null,
    netcraft_issue_resolved_at: null,
    netcraft_issue_url_state: null,
    netcraft_issue: null,
    created_at: new Date("2027-01-01T00:00:00Z"),
    screenshot_path: "data/evidence/screenshots/example.png",
    screenshot_sha256: "abc123",
    origin: "redirect_checker",
    reported_at: new Date("2027-01-01T00:00:00Z"),
    netcraft_url_state: "no threats",
    discovery_source: "popunder",
    destination_decision_model: "nace-ai/drex-max-v2",
    campaign_id: 1,
    phones: ["+18005550199"],
    infra: null,
    ...overrides,
  };
}

function makeAnswer(
  overrides: Partial<AppealDecisionModelAnswer> = {},
): AppealDecisionModelAnswer {
  return {
    choice: "tech_support_scam",
    probabilities: { tech_support_scam: 0.98, benign_or_decoy: 0.02 },
    scamProb: 0.97,
    affiliateProb: 0.02,
    requestedModel: "~google/gemini-decision-latest",
    resolvedModel: "google/gemini-decision-2",
    latencyMs: 650,
    inputTokens: 1200,
    costUsd: 0.00012,
    ...overrides,
  };
}

describe("normalizeDecisionModelFamily & distinct model selection", () => {
  it("normalizes router aliases, versioned slugs, and tags to matching canonical families", () => {
    expect(normalizeDecisionModelFamily("~google/gemini-decision-latest")).toEqual({
      slug: "google/gemini-decision-latest",
      family: "google/gemini-decision",
    });
    expect(normalizeDecisionModelFamily("google/gemini-decision-2")).toEqual({
      slug: "google/gemini-decision-2",
      family: "google/gemini-decision",
    });
    expect(normalizeDecisionModelFamily("nace-ai/drex-max-v2")).toEqual({
      slug: "nace-ai/drex-max-v2",
      family: "nace-ai/drex",
    });
    expect(normalizeDecisionModelFamily("nace-ai/drex-max-v2.5")).toEqual({
      slug: "nace-ai/drex-max-v2.5",
      family: "nace-ai/drex",
    });
    expect(normalizeDecisionModelFamily("~typesafe/jev-latest")).toEqual({
      slug: "typesafe/jev-latest",
      family: "typesafe/jev",
    });
    expect(normalizeDecisionModelFamily("typesafe/jev-1.16")).toEqual({
      slug: "typesafe/jev-1.16",
      family: "typesafe/jev",
    });
    expect(normalizeDecisionModelFamily("~perplexity/guardian-decider-latest")).toEqual({
      slug: "perplexity/guardian-decider-latest",
      family: "perplexity/guardian",
    });
    expect(normalizeDecisionModelFamily("perplexity/guardian-1-decider")).toEqual({
      slug: "perplexity/guardian-1-decider",
      family: "perplexity/guardian",
    });
    expect(normalizeDecisionModelFamily("liquid/d1.3-ultra").family).toBe("liquid/d1");
    expect(normalizeDecisionModelFamily("~liquid/d1-ultra-latest").family).toBe("liquid/d1");
  });

  it("keeps distinct model families from the same provider separate", () => {
    expect(normalizeDecisionModelFamily("baseten/mammoth-1").family).toBe("baseten/mammoth");
    expect(normalizeDecisionModelFamily("baseten/bison-1").family).toBe("baseten/bison");
    expect(normalizeDecisionModelFamily("perplexity/pplx-decider-v1.3:free").family).toBe(
      "perplexity/pplx",
    );
    expect(normalizeDecisionModelFamily("perplexity/guardian-1-decider").family).toBe(
      "perplexity/guardian",
    );
  });

  it("excludes any second-pass model matching the original classifying model family", () => {
    const chain = [
      "~google/gemini-decision-latest",
      "baseten/mammoth-1",
      "~typesafe/jev-latest",
      "~perplexity/guardian-decider-latest",
    ];

    // Classified by Drex -> keeps all 4 independent models
    expect(selectDistinctAppealReviewModels(chain, ["nace-ai/drex-max-v2"])).toEqual(chain);

    // Classified by google/gemini-decision-2 (via failover) -> skips ~google/gemini-decision-latest
    expect(selectDistinctAppealReviewModels(chain, ["google/gemini-decision-2"])).toEqual([
      "baseten/mammoth-1",
      "~typesafe/jev-latest",
      "~perplexity/guardian-decider-latest",
    ]);

    // Classified by typesafe/jev-1.16 -> skips ~typesafe/jev-latest
    expect(selectDistinctAppealReviewModels(chain, ["typesafe/jev-1.16"])).toEqual([
      "~google/gemini-decision-latest",
      "baseten/mammoth-1",
      "~perplexity/guardian-decider-latest",
    ]);

    // Only one model configured and it matches original -> returns empty list
    expect(
      selectDistinctAppealReviewModels(["~google/gemini-decision-latest"], [
        "google/gemini-decision-2",
      ]),
    ).toEqual([]);
  });

  it("extracts original decision model from evidence, destination fallback, or primary config", () => {
    expect(
      extractOriginalDecisionModels(makeCandidate(), "nace-ai/drex-max-v2"),
    ).toEqual(["nace-ai/drex-max-v2"]);

    expect(
      extractOriginalDecisionModels(
        makeCandidate({
          evidence: { decision_model: {} },
          destination_decision_model: "google/gemini-decision-2",
        }),
        "nace-ai/drex-max-v2",
      ),
    ).toEqual(["google/gemini-decision-2"]);

    // Legacy row with neither field persisted falls back to primary config model
    expect(
      extractOriginalDecisionModels(
        makeCandidate({
          evidence: { decision_model: {} },
          destination_decision_model: null,
        }),
        "nace-ai/drex-max-v2",
      ),
    ).toEqual(["nace-ai/drex-max-v2"]);
  });
});

describe("evaluateAppealReviewDecision (3-way safety band)", () => {
  it("auto-submits high-confidence tech_support_scam with low affiliate score", () => {
    const res = evaluateAppealReviewDecision(
      makeAnswer({
        choice: "tech_support_scam",
        scamProb: 0.96,
        affiliateProb: 0.03,
      }),
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG,
    );
    expect(res.outcome).toBe("submit");
    expect(res.rejectTag).toBeNull();
    expect(res.notes).toContain("[decision-model: google/gemini-decision-2]");
    expect(res.notes).toContain("scam=96.0%");
  });

  it("auto-rejects high affiliate probability as [affiliate_scareware]", () => {
    const res = evaluateAppealReviewDecision(
      makeAnswer({
        choice: "affiliate_scareware",
        scamProb: 0.25,
        affiliateProb: 0.85,
      }),
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG,
    );
    expect(res.outcome).toBe("reject");
    expect(res.rejectTag).toBe("affiliate_scareware");
    expect(res.notes.startsWith("[affiliate_scareware]")).toBe(true);
  });

  it("auto-rejects low scam probability using normalized reject category", () => {
    const res = evaluateAppealReviewDecision(
      makeAnswer({
        choice: "benign_or_decoy",
        scamProb: 0.04,
        affiliateProb: 0.01,
      }),
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG,
    );
    expect(res.outcome).toBe("reject");
    expect(res.rejectTag).toBe("benign_or_decoy");
    expect(res.notes.startsWith("[benign_or_decoy]")).toBe(true);
  });

  it("defers uncertain middle-band candidates to manual review", () => {
    const res = evaluateAppealReviewDecision(
      makeAnswer({
        choice: "tech_support_scam",
        scamProb: 0.68,
        affiliateProb: 0.05,
      }),
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG,
    );
    expect(res.outcome).toBe("manual_review");
    expect(res.rejectTag).toBeNull();
    expect(res.notes.startsWith("[needs_manual_review]")).toBe(true);
  });

  it("defers to manual review when scamProb is high but choice disagrees or affiliate is elevated", () => {
    const resChoiceMismatch = evaluateAppealReviewDecision(
      makeAnswer({
        choice: "ambiguous",
        scamProb: 0.92,
        affiliateProb: 0.02,
      }),
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG,
    );
    expect(resChoiceMismatch.outcome).toBe("manual_review");

    const resElevatedAffiliate = evaluateAppealReviewDecision(
      makeAnswer({
        choice: "tech_support_scam",
        scamProb: 0.94,
        affiliateProb: 0.45,
      }),
      DEFAULT_NETCRAFT_ISSUE_REVIEW_CONFIG,
    );
    expect(resElevatedAffiliate.outcome).toBe("manual_review");
  });
});

describe("reviewCandidateWithDecisionModel", () => {
  const noopSleep = async () => {};

  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it("skips the original classifying model family and fails over on HTTP error", async () => {
    const calledModels: string[] = [];
    const mockFetch = vi.fn(async (_url: unknown, init?: { body?: string }) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { model: string };
      calledModels.push(parsed.model);

      if (parsed.model === "baseten/mammoth-1") {
        return {
          ok: false,
          status: 500,
          headers: { get: () => null },
          text: async () => "upstream error",
        };
      }

      return {
        ok: true,
        status: 200,
        json: async () => ({
          model: "typesafe/jev-1.16",
          answers: {
            appeal_category: {
              choice: "tech_support_scam",
              probabilities: { tech_support_scam: 0.99 },
            },
            is_analyst_verifiable_tech_support_scam: { noul: 0.98 },
            is_affiliate_scareware: { noul: 0.01 },
          },
          usage: { input_tokens: 1000, cost: 0.0001 },
        }),
      };
    }) as unknown as typeof undiciFetch;

    // Candidate was originally classified by google/gemini-decision-2 via fallback
    const candidate = makeCandidate({
      evidence: {
        decision_model: { model: "google/gemini-decision-2" },
        signals: { keyboard_lock: true },
      },
      destination_decision_model: "google/gemini-decision-2",
    });

    const result = await reviewCandidateWithDecisionModel({
      candidate,
      screenshotBuffer: Buffer.from("fake-png"),
      config: {
        openRouterApiKey: "test-key",
        decisionModel: {
          enabled: true,
          mode: "active",
          model: "nace-ai/drex-max-v2",
          strongThreshold: 0.9,
          reviewThreshold: 0.5,
          timeoutMs: 10000,
        },
        netcraftIssueReview: {
          models: [
            "~google/gemini-decision-latest",
            "baseten/mammoth-1",
            "~typesafe/jev-latest",
          ],
        },
      },
      fetchImpl: mockFetch,
      sleepImpl: noopSleep,
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.answer.resolvedModel).toBe("typesafe/jev-1.16");
      expect(result.evaluation.outcome).toBe("submit");
    }
    // ~google/gemini-decision-latest must NEVER have been called
    expect(calledModels).not.toContain("~google/gemini-decision-latest");
    expect(calledModels[0]).toBe("baseten/mammoth-1");
    expect(calledModels[calledModels.length - 1]).toBe("~typesafe/jev-latest");
  });

  it("refuses to self-review when no distinct model remains", async () => {
    const mockFetch = vi.fn() as unknown as typeof undiciFetch;
    const result = await reviewCandidateWithDecisionModel({
      candidate: makeCandidate({
        evidence: { decision_model: { model: "nace-ai/drex-max-v2" } },
        destination_decision_model: "nace-ai/drex-max-v2",
      }),
      screenshotBuffer: Buffer.from("fake-png"),
      config: {
        openRouterApiKey: "test-key",
        netcraftIssueReview: {
          models: ["nace-ai/drex-max-v2.5"],
        },
      },
      fetchImpl: mockFetch,
      sleepImpl: noopSleep,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.noDistinctModel).toBe(true);
    }
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("rejects a router response that unexpectedly resolves to the original model family", async () => {
    const mockFetch = vi.fn(async (_url: unknown, init?: { body?: string }) => {
      const parsed = JSON.parse(String(init?.body ?? "{}")) as { model: string };
      return {
        ok: true,
        status: 200,
        json: async () => ({
          model:
            parsed.model === "custom/alias"
              ? "nace-ai/drex-max-v2"
              : "baseten/mammoth-1",
          answers: {
            appeal_category: { choice: "benign_or_decoy", probabilities: {} },
            is_analyst_verifiable_tech_support_scam: { noul: 0.05 },
            is_affiliate_scareware: { noul: 0.01 },
          },
        }),
      };
    }) as unknown as typeof undiciFetch;

    const result = await reviewCandidateWithDecisionModel({
      candidate: makeCandidate(),
      screenshotBuffer: Buffer.from("fake-png"),
      config: {
        openRouterApiKey: "test-key",
        netcraftIssueReview: {
          models: ["custom/alias", "baseten/mammoth-1"],
        },
      },
      fetchImpl: mockFetch,
      sleepImpl: noopSleep,
    });

    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.answer.resolvedModel).toBe("baseten/mammoth-1");
      expect(result.evaluation.outcome).toBe("reject");
      expect(result.evaluation.rejectTag).toBe("benign_or_decoy");
    }
  });

  it("builds concise structured state text without leaking internal scores", () => {
    const text = buildAppealReviewStateText(makeCandidate());
    expect(text).toContain("URL: https://support-alert.example/win/index.html");
    expect(text).toContain("Observed browser signals: keyboard_lock");
    expect(text).toContain("Extracted phone numbers: +18005550199");
    expect(text).toContain("Matched campaign ID: #1");
    expect(text).not.toContain("target_probability");
  });
});
