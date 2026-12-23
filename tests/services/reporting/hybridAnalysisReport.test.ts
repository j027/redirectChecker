import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("undici", () => ({
  fetch: vi.fn(),
}));

vi.mock("../../../src/config.js", () => ({
  readConfig: vi.fn(),
}));

vi.mock("../../../src/services/browser/userAgentService.js", () => ({
  userAgentService: {
    getUserAgent: vi.fn().mockResolvedValue("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0"),
  },
}));

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn().mockResolvedValue({
      rows: [{ id: "1" }],
      rowCount: 1,
    }),
    connect: vi.fn().mockResolvedValue({
      query: vi.fn().mockResolvedValue({
        rows: [{ id: "1" }],
        rowCount: 1,
      }),
      release: vi.fn(),
    }),
  },
}));

import { fetch } from "undici";
import { readConfig } from "../../../src/config.js";
import {
  HYBRID_ANALYSIS_SUBMIT_URL,
  reportToHybridAnalysis,
} from "../../../src/services/reporting/reportService.js";

const mockFetch = vi.mocked(fetch);
const mockReadConfig = vi.mocked(readConfig);

describe("Hybrid Analysis reporting", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockReadConfig.mockResolvedValue({
      hybridAnalysisApiKey: "test-ha-key",
    } as any);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("POSTs to canonical apex hybrid-analysis.com URL with expected headers and form fields", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      text: async () =>
        JSON.stringify({
          job_id: "67c51a5326c6ff801a071b47",
          submission_id: "sub-123",
          environment_id: 140,
          sha256: "deadbeef",
        }),
    } as any);

    const outcome = await reportToHybridAnalysis("https://scam.example/win");

    expect(outcome.status).toBe("submitted");
    expect(outcome.httpStatus).toBe(201);
    expect(outcome.externalId).toBe("67c51a5326c6ff801a071b47");
    expect(outcome.metadata).toEqual({
      submission_id: "sub-123",
      sha256: "deadbeef",
      environment_id: 140,
    });

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [url, init] = mockFetch.mock.calls[0];
    expect(url).toBe(HYBRID_ANALYSIS_SUBMIT_URL);
    expect(url).toBe("https://hybrid-analysis.com/api/v2/submit/url");
    expect(init?.method).toBe("POST");
    expect(init?.headers).toEqual({
      "api-key": "test-ha-key",
      "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/159.0.0.0",
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    });
    const bodyParams = init?.body as URLSearchParams;
    expect(bodyParams.get("url")).toBe("https://scam.example/win");
    expect(bodyParams.get("environment_id")).toBe("140");
  });

  it("skips cleanly when hybridAnalysisApiKey is missing", async () => {
    mockReadConfig.mockResolvedValueOnce({
      hybridAnalysisApiKey: "",
    } as any);

    const outcome = await reportToHybridAnalysis("https://scam.example/win");

    expect(outcome.status).toBe("skipped");
    expect(outcome.metadata).toEqual({ reason: "not_configured" });
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("records API error message on non-2xx responses", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 400,
      text: async () =>
        JSON.stringify({ message: "Input data validation has failed." }),
    } as any);

    const outcome = await reportToHybridAnalysis("https://scam.example/win");

    expect(outcome.status).toBe("error");
    expect(outcome.httpStatus).toBe(400);
    expect(outcome.errorMessage).toBe("Input data validation has failed.");
  });

  it("fails loudly when 2xx response omits job_id", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 201,
      text: async () => JSON.stringify({ submission_id: "sub-123" }),
    } as any);

    const outcome = await reportToHybridAnalysis("https://scam.example/win");

    expect(outcome.status).toBe("error");
    expect(outcome.errorMessage).toBe("Hybrid Analysis response missing job_id");
  });
});
