import { beforeEach, afterEach, describe, expect, it, vi } from "vitest";
import sharp from "sharp";

const mockSendSystemAlert = vi.fn();

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
  },
}));

vi.mock("../../../src/services/core/alertService.js", () => ({
  sendSystemAlert: (...args: unknown[]) => mockSendSystemAlert(...args),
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

describe("DecisionModelService failover, alerts, and startup check", () => {
  let tinyPng: Buffer;

  beforeEach(async () => {
    vi.clearAllMocks();
    mockSendSystemAlert.mockResolvedValue(undefined);
    tinyPng = await sharp({
      create: {
        width: 8,
        height: 8,
        channels: 3,
        background: { r: 20, g: 80, b: 200 },
      },
    })
      .png()
      .toBuffer();

    mockReadConfig.mockResolvedValue({
      openRouterApiKey: "test-key",
      decisionModel: {
        enabled: true,
        mode: "active",
        actions: { rescue: true, affiliateVeto: true, blanketVeto: true },
        model: "nace-ai/drex-max-v2",
        fallbackModels: [
          "~google/gemini-decision-latest",
          "baseten/bison-1",
          "~liquid/d1-ultra-latest",
        ],
        strongThreshold: 0.9,
        reviewThreshold: 0.5,
        negativeThreshold: 0.1,
        timeoutMs: 10000,
        maxRetries: 0,
      },
    } as Config);
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it("fails over immediately on 404/422, skips caching fallback verdicts, alerts Discord, and sends recovery on primary success", async () => {
    const fetchMock = vi
      .fn()
      // Call 1: primary 404 -> fallback succeeds
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: { message: "No endpoints found" } }), {
          status: 404,
        })
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            model: "google/gemini-decision-2-20261215",
            provider: "Google",
            answers: {
              is_target: { noul: 0.99 },
              is_affiliate_scareware: { noul: 0.01 },
            },
            usage: { input_tokens: 1500, output_tokens: 0, cost: 0.00015 },
          }),
          { status: 200 }
        )
      )
      // Call 2 (same image): must re-try primary since fallback was not cached under primary key
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            model: "nace-ai/drex-max-v2-20261214",
            provider: "DeepInfra",
            answers: {
              is_target: { noul: 0.98 },
              is_affiliate_scareware: { noul: 0.005 },
            },
            usage: { input_tokens: 1300, output_tokens: 76, cost: 0.00008 },
          }),
          { status: 200 }
        )
      );

    vi.stubGlobal("fetch", fetchMock);

    const service = new DecisionModelService();
    const first = await service.classifyTarget(tinyPng);

    expect(first?.model).toBe("google/gemini-decision-2-20261215");
    expect(first?.provider).toBe("Google");
    expect(first?.targetProbability).toBe(0.99);
    expect(service.isHealthy()).toBe(true);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(mockSendSystemAlert).toHaveBeenCalledTimes(1);
    expect(mockSendSystemAlert.mock.calls[0][0].title).toContain(
      "Fallback Active"
    );

    const second = await service.classifyTarget(tinyPng);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    expect(second?.model).toBe("nace-ai/drex-max-v2-20261214");
    expect(second?.cached).toBe(false);
    expect(mockSendSystemAlert).toHaveBeenCalledTimes(2);
    expect(mockSendSystemAlert.mock.calls[1][0].title).toContain("Recovered");
  });

  it("alerts on transient fallbacks only after 3 consecutive checks", async () => {
    const fetchMock = vi.fn().mockImplementation(async (_url: string, init?: RequestInit) => {
      const payload = JSON.parse(String(init?.body)) as { model: string };
      if (payload.model === "nace-ai/drex-max-v2") {
        return new Response("upstream error", { status: 503 });
      }
      return new Response(
        JSON.stringify({
          model: "google/gemini-decision-2-20261215",
          provider: "Google",
          answers: {
            is_target: { noul: 0.01 },
            is_affiliate_scareware: { noul: 0.01 },
          },
        }),
        { status: 200 }
      );
    });

    vi.stubGlobal("fetch", fetchMock);
    const service = new DecisionModelService();

    await service.classifyTarget(tinyPng);
    await service.classifyTarget(tinyPng);
    expect(mockSendSystemAlert).not.toHaveBeenCalled();

    await service.classifyTarget(tinyPng);
    expect(mockSendSystemAlert).toHaveBeenCalledTimes(1);
    expect(mockSendSystemAlert.mock.calls[0][0].title).toContain(
      "Fallback Active"
    );
  });

  it("marks service unhealthy and alerts when all models fail with non-retryable errors", async () => {
    const fetchMock = vi
      .fn()
      .mockImplementation(async () => new Response("not found", { status: 404 }));
    vi.stubGlobal("fetch", fetchMock);

    const service = new DecisionModelService();
    const res = await service.classifyTarget(tinyPng);

    expect(res?.error).toContain("nace-ai/drex-max-v2");
    expect(res?.error).toContain("~liquid/d1-ultra-latest");
    expect(fetchMock).toHaveBeenCalledTimes(4);
    expect(service.isHealthy()).toBe(false);
    expect(mockSendSystemAlert).toHaveBeenCalledTimes(1);
    expect(mockSendSystemAlert.mock.calls[0][0].title).toContain(
      "All Decision Models Failed"
    );
  });

  it("accepts ~ router aliases with empty endpoints and alerts on 404 primary during startup check", async () => {
    const fetchMock = vi.fn().mockImplementation(async (url: string) => {
      if (url.includes("nace-ai/drex-max-v2")) {
        return new Response("not found", { status: 404 });
      }
      if (url.includes("~")) {
        return new Response(
          JSON.stringify({
            data: {
              architecture: { tokenizer: "Router" },
              endpoints: [],
            },
          }),
          { status: 200 }
        );
      }
      return new Response(
        JSON.stringify({
          data: {
            architecture: { tokenizer: "Other" },
            endpoints: [{ name: "BaseTen" }],
          },
        }),
        { status: 200 }
      );
    });

    vi.stubGlobal("fetch", fetchMock);
    const service = new DecisionModelService();
    const check = await service.verifyConfiguredModels();

    expect(check.ok).toBe(false);
    expect(check.issues).toEqual(["nace-ai/drex-max-v2: HTTP 404"]);
    expect(mockSendSystemAlert).toHaveBeenCalledTimes(1);
    expect(mockSendSystemAlert.mock.calls[0][0].title).toContain(
      "Startup Check Issue"
    );
  });
});
