import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
    connect: vi.fn(),
  },
}));

vi.mock("undici", () => ({
  fetch: vi.fn(),
  ProxyAgent: class {
    proxyUri: string;
    constructor(proxyUri: string) {
      this.proxyUri = proxyUri;
    }
  },
}));

vi.mock("../../../src/config.js", () => ({
  readConfig: vi.fn(),
}));

vi.mock("../../../src/services/browser/userAgentService.js", () => ({
  userAgentService: {
    getUserAgent: vi.fn().mockResolvedValue("Mozilla/5.0 TestChrome/159.0.0.0"),
  },
}));

import pool from "../../../src/dbPool.js";
import { fetch } from "undici";
import { readConfig } from "../../../src/config.js";
import {
  CRDF_V2_SUBMISSIONS_URL,
  findCrdfUrlEntry,
  isUrlAddedByCrdf,
  nextCrdfCheckDelayMs,
  normalizeCrdfSubmissionState,
  noteCrdfCooldown,
  noteCrdfRequest,
  pollCrdfFollowup,
  resetCrdfRateLimitState,
} from "../../../src/services/followups/crdfFollowupService.js";
import { reportToCrdfLabs } from "../../../src/services/reporting/reportService.js";

const mockQuery = vi.mocked(pool.query);
const mockConnect = vi.mocked(pool.connect);
const mockFetch = vi.mocked(fetch);
const mockReadConfig = vi.mocked(readConfig);

function makeFollowup(overrides: Record<string, unknown> = {}) {
  const reportedAt = new Date("2026-12-09T00:00:00Z");
  return {
    id: 42,
    report_submission_id: 100,
    channel: "crdf",
    origin: "redirect_checker",
    url: "https://scam.example/alert?id=1",
    status: "active",
    reported_at: reportedAt,
    expires_at: new Date("2026-12-16T00:00:00Z"),
    next_check_at: reportedAt,
    check_count: 0,
    consecutive_errors: 0,
    ...overrides,
  };
}

function makeDetail(overrides: Record<string, unknown> = {}) {
  return {
    followup_id: 42,
    submission_ref: "20261209abcdef123456",
    api_version: "v2",
    report_url: null,
    submission_state: null,
    url_state: null,
    verdict: null,
    added_to_database: false,
    urls_accepted: null,
    urls_rejected: null,
    urls_error: null,
    urls_total: null,
    provider_submitted_at: null,
    first_flagged_at: null,
    completed_at: null,
    last_payload: null,
    ...overrides,
  };
}

describe("CRDF helper functions", () => {
  it("normalizes boolean and string submission states", () => {
    expect(normalizeCrdfSubmissionState(true)).toBe("end");
    expect(normalizeCrdfSubmissionState(false)).toBe("processing");
    expect(normalizeCrdfSubmissionState("New")).toBe("new");
    expect(normalizeCrdfSubmissionState("processing")).toBe("processing");
    expect(normalizeCrdfSubmissionState(null)).toBeNull();
  });

  it("matches reported URLs in urls_arr and urls_added", () => {
    const entries = [
      {
        url: "https://Scam.Example/alert/",
        domain_name: "scam.example",
        state: "accepted",
        verdict: "malicious",
      },
    ];
    expect(
      findCrdfUrlEntry(entries, "https://scam.example/alert?id=1")
    ).toBe(entries[0]);
    expect(
      isUrlAddedByCrdf(["https://scam.example/alert/"], "https://scam.example/alert")
    ).toBe(true);
    expect(isUrlAddedByCrdf(["other.example"], "https://scam.example/alert")).toBe(
      false
    );
  });

  it("uses a quota-friendly sparse polling schedule", () => {
    const reportedAt = new Date("2026-12-09T00:00:00Z");
    expect(
      nextCrdfCheckDelayMs(reportedAt, new Date("2026-12-09T01:00:00Z"), 0)
    ).toBe(2 * 60 * 60 * 1000);
    expect(
      nextCrdfCheckDelayMs(reportedAt, new Date("2026-12-09T12:00:00Z"), 0)
    ).toBe(6 * 60 * 60 * 1000);
    expect(
      nextCrdfCheckDelayMs(reportedAt, new Date("2026-12-11T00:00:00Z"), 0)
    ).toBe(24 * 60 * 60 * 1000);
  });
});

describe("reportToCrdfLabs (API v2)", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetCrdfRateLimitState();
    mockReadConfig.mockResolvedValue({
      crdfLabsApiKey: "test-crdf-key",
      classifierProxy: "http://classifier:8888",
      hunterProxy: "http://hunter:3128",
    } as any);
    mockQuery.mockResolvedValue({ rows: [{ id: "100" }], rowCount: 1 } as any);
    mockConnect.mockResolvedValue({
      query: vi.fn().mockResolvedValue({ rows: [{ id: "42" }], rowCount: 1 }),
      release: vi.fn(),
    } as any);
  });

  afterEach(() => {
    resetCrdfRateLimitState();
  });

  it("submits to POST /api/v2/submissions without deprecated method field and handles HTTP 202", async () => {
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 202,
      headers: new Headers({
        Location: "/api/v2/submissions/20261209abcdef123456",
      }),
      text: async () =>
        JSON.stringify({
          error: false,
          error_code: null,
          message: null,
          data: {
            msg: "Malicious URLs received and accepted into the analysis queue.",
            ref: "20261209abcdef123456",
            report_url:
              "https://threatcenter.crdf.fr/submit_url.php?ref=20261209abcdef123456&sig=abc",
            idempotent_replay: false,
          },
        }),
    } as any);

    const outcome = await reportToCrdfLabs("https://scam.example/alert");

    expect(outcome.status).toBe("submitted");
    expect(outcome.httpStatus).toBe(202);
    expect(outcome.externalId).toBe("20261209abcdef123456");
    expect(outcome.externalUrl).toContain("ref=20261209abcdef123456");
    expect(outcome.metadata?.api_version).toBe("v2");

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [url, init] = mockFetch.mock.calls[0]!;
    expect(url).toBe(CRDF_V2_SUBMISSIONS_URL);
    expect(init?.method).toBe("POST");
    const headers = init?.headers as Record<string, string>;
    expect(headers.Authorization).toBe("Bearer test-crdf-key");
    expect(headers["User-Agent"]).toBe("Mozilla/5.0 TestChrome/159.0.0.0");
    expect(headers["Idempotency-Key"]).toMatch(/^rc-[a-f0-9-]+$/i);
    expect((init as any)?.dispatcher?.proxyUri).toBe("http://classifier:8888");
    const body = JSON.parse(init?.body as string);
    expect(body).toEqual({ urls: ["https://scam.example/alert"] });
    expect(body.method).toBeUndefined();
  });

  it("skips immediately when CRDF is in a long rate-limit cooldown", async () => {
    noteCrdfCooldown(5 * 60 * 1000);

    const outcome = await reportToCrdfLabs("https://scam.example/alert");

    expect(outcome.status).toBe("skipped");
    expect(outcome.metadata?.reason).toBe("rate_limit_cooldown");
    expect(mockFetch).not.toHaveBeenCalled();
  });
});

describe("pollCrdfFollowup", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetCrdfRateLimitState();
    mockReadConfig.mockResolvedValue({
      crdfLabsApiKey: "test-crdf-key",
      classifierProxy: "http://classifier:8888",
      hunterProxy: "http://hunter:3128",
    } as any);
  });

  afterEach(() => {
    resetCrdfRateLimitState();
  });

  it("records accepted/malicious verdict and marks followup completed", async () => {
    mockQuery.mockResolvedValueOnce({ rows: [makeDetail()] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () =>
        JSON.stringify({
          error: false,
          error_code: null,
          message: null,
          data: {
            msg: "Data found",
            ref: "20261209abcdef123456",
            report_url:
              "https://threatcenter.crdf.fr/submit_url.php?ref=20261209abcdef123456&sig=abc",
            timestamp: 1796774400,
            state: true,
            urls: ["https://scam.example/alert?id=1"],
            urls_added: ["https://scam.example/alert?id=1"],
            urls_arr: [
              {
                url: "https://scam.example/alert?id=1",
                domain_name: "scam.example",
                state: "accepted",
                verdict: "malicious",
              },
            ],
            urls_accepted: 1,
            urls_rejected: 0,
            urls_error: 0,
            urls_total: 1,
          },
        }),
    } as any);

    const result = await pollCrdfFollowup(makeFollowup());

    expect(result).toEqual({ ok: true, completed: true });
    expect(mockFetch).toHaveBeenCalledWith(
      `${CRDF_V2_SUBMISSIONS_URL}/20261209abcdef123456`,
      expect.objectContaining({
        method: "GET",
        headers: expect.objectContaining({
          Authorization: "Bearer test-crdf-key",
          "User-Agent": "Mozilla/5.0 TestChrome/159.0.0.0",
        }),
        dispatcher: expect.objectContaining({
          proxyUri: "http://classifier:8888",
        }),
      })
    );

    const detailUpdate = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE crdf_report_followups")
    );
    expect(detailUpdate).toBeDefined();
    const params = detailUpdate?.[1] as unknown[];
    expect(params[2]).toBe("end");
    expect(params[3]).toBe("accepted");
    expect(params[4]).toBe("malicious");
    expect(params[5]).toBe(true);
    expect(params[11]).toBeInstanceOf(Date); // first_flagged_at
    expect(params[12]).toBeInstanceOf(Date); // completed_at
  });

  it("defers non-blockingly when CRDF rate-limit slot is busy", async () => {
    noteCrdfRequest(Date.now());
    mockQuery.mockResolvedValueOnce({ rows: [makeDetail()] } as any);

    const result = await pollCrdfFollowup(makeFollowup());

    expect(result.ok).toBe(true);
    expect(result.deferred).toBe(true);
    expect(result.retryAfterMs).toBeGreaterThan(0);
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("sets cooldown and retryAfterMs on 429 RequestExceed", async () => {
    mockQuery.mockResolvedValueOnce({ rows: [makeDetail()] } as any);
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 429,
      headers: new Headers({ "Retry-After": "90" }),
      text: async () =>
        JSON.stringify({
          error: true,
          error_code: "RequestExceed",
          message: "Rate limit exceeded",
          data: null,
        }),
    } as any);

    const result = await pollCrdfFollowup(makeFollowup());

    expect(result.ok).toBe(false);
    expect(result.retryAfterMs).toBe(90_000);
    expect(result.error).toBe("RequestExceed");
  });
});
