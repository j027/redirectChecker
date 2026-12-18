import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
  },
}));

vi.mock("../../../src/config.js", async () => {
  const actual = await vi.importActual<typeof import("../../../src/config.js")>(
    "../../../src/config.js"
  );
  return {
    ...actual,
    readConfig: vi.fn(),
  };
});

import pool from "../../../src/dbPool.js";
import { readConfig, type Config } from "../../../src/config.js";
import {
  DecisionModelService,
  type DecisionModelResult,
} from "../../../src/services/classification/decisionModelService.js";

const mockPoolQuery = vi.mocked(pool.query);
const mockReadConfig = vi.mocked(readConfig);

function makeResult(
  overrides: Partial<DecisionModelResult> = {}
): DecisionModelResult {
  return {
    targetProbability: 0.96,
    affiliateProbability: 0.01,
    threshold: 0.9,
    isTarget: true,
    isAffiliateScareware: false,
    model: "nace-ai/drex-max",
    promptVersion: "target-v2-affiliate-v1",
    latencyMs: 320,
    cost: 0.0012,
    action: "agree",
    applied: false,
    finalIsScam: true,
    mode: "active",
    ...overrides,
  };
}

describe("DecisionModelService.recordCheck", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockPoolQuery.mockResolvedValue({ rowCount: 1, rows: [] } as never);
    mockReadConfig.mockResolvedValue({
      decisionModel: {
        enabled: true,
        mode: "active",
        actions: { rescue: true, affiliateVeto: true, blanketVeto: true },
        model: "nace-ai/drex-max",
        strongThreshold: 0.9,
        reviewThreshold: 0.5,
        negativeThreshold: 0.1,
        timeoutMs: 10000,
      },
    } as Config);
  });

  it("records lightweight telemetry to decision_model_checks without review columns or image storage", async () => {
    const service = new DecisionModelService();
    await service.recordCheck({
      screenshotHash: "abc123",
      url: "https://scam.example/win",
      sourceType: "typosquat",
      sourceId: "http://gogle.com",
      onnxIsScam: false,
      onnxEffectiveIsScam: false,
      onnxConfidence: 0.42,
      result: makeResult({
        targetProbability: 0.95,
        action: "rescue",
        applied: true,
        finalIsScam: true,
      }),
    });

    expect(mockPoolQuery).toHaveBeenCalledTimes(1);
    const [sql, params] = mockPoolQuery.mock.calls[0];
    expect(String(sql)).toContain("INSERT INTO decision_model_checks");
    expect(String(sql)).not.toContain("image_id");
    expect(String(sql)).not.toContain("review_reason");
    expect(String(sql)).not.toContain("decision_model_images");
    // action, applied, mode, verdict_diff
    expect(params?.slice(20)).toEqual(["rescue", true, "active", true]);
  });

  it("marks agreement with verdict_diff = false and updates ad summary when adId is provided", async () => {
    const service = new DecisionModelService();
    await service.recordCheck({
      screenshotHash: "def456",
      url: "https://scam.example/win",
      sourceType: "webpush",
      adId: "00000000-0000-0000-0000-000000000001",
      onnxIsScam: true,
      onnxEffectiveIsScam: true,
      onnxConfidence: 0.99,
      result: makeResult({
        targetProbability: 0.98,
        action: "agree",
        applied: false,
      }),
    });

    expect(mockPoolQuery).toHaveBeenCalledTimes(2);
    const [, insertParams] = mockPoolQuery.mock.calls[0];
    expect(insertParams?.slice(20)).toEqual(["agree", false, "active", false]);
    expect(String(mockPoolQuery.mock.calls[1][0])).toContain("UPDATE ads SET");
  });

  it("does nothing when decisionModel is disabled in config", async () => {
    mockReadConfig.mockResolvedValue({
      decisionModel: { enabled: false },
    } as Config);

    const service = new DecisionModelService();
    await service.recordCheck({
      screenshotHash: "xyz",
      url: "https://example.com",
      onnxIsScam: false,
      onnxEffectiveIsScam: false,
      onnxConfidence: 0.1,
      result: makeResult(),
    });

    expect(mockPoolQuery).not.toHaveBeenCalled();
  });
});
