import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
    connect: vi.fn(),
  },
}));

vi.mock("undici", () => ({
  fetch: vi.fn(),
}));

vi.mock("../../../src/config.js", () => ({
  readConfig: vi.fn(),
}));

import pool from "../../../src/dbPool.js";
import { fetch } from "undici";
import { readConfig } from "../../../src/config.js";
import {
  nextScannerCheckDelayMs,
  parseCloudflareScanResult,
  parseUrlscanResult,
  pollCloudflareScannerFollowup,
  pollUrlscanFollowup,
  resetScannerRateLimitState,
} from "../../../src/services/followups/scannerFollowupService.js";

const mockQuery = vi.mocked(pool.query);
const mockFetch = vi.mocked(fetch);
const mockReadConfig = vi.mocked(readConfig);

function makeFollowup(channel: "urlscan" | "cloudflare_urlscan") {
  const reportedAt = new Date(Date.now() - 60_000);
  return {
    id: 77,
    report_submission_id: 200,
    channel,
    origin: "redirect_checker",
    url: "https://scam.example/",
    status: "active",
    reported_at: reportedAt,
    expires_at: new Date(reportedAt.getTime() + 48 * 60 * 60 * 1000),
    next_check_at: new Date(),
    check_count: 0,
    consecutive_errors: 0,
  };
}

function makeScannerDetail(overrides: Record<string, unknown> = {}) {
  return {
    followup_id: 77,
    scan_id: "3edfed37-6c42-4ef9-a243-fa16a6dad900",
    result_url: null,
    api_url: null,
    scan_status: "pending",
    malicious: null,
    score: null,
    verdict_label: null,
    categories: [],
    brands: [],
    tags: [],
    http_status: null,
    scan_finished_at: null,
    last_payload: null,
    ...overrides,
  };
}

describe("scanner follow-up helpers", () => {
  it("parses urlscan.io result payloads", () => {
    const observedAt = new Date("2026-12-09T00:05:00Z");
    const parsed = parseUrlscanResult(
      {
        task: {
          uuid: "abc",
          url: "https://scam.example/",
          time: "2026-12-09T00:01:30.000Z",
          reportURL: "https://urlscan.io/result/abc/",
        },
        page: { status: 200, domain: "scam.example" },
        verdicts: {
          overall: {
            score: 100,
            malicious: true,
            categories: ["phishing"],
            brands: ["microsoft"],
            tags: ["tech-support"],
          },
        },
      },
      observedAt
    );

    expect(parsed.scanStatus).toBe("completed");
    expect(parsed.malicious).toBe(true);
    expect(parsed.score).toBe(100);
    expect(parsed.verdictLabel).toBe("malicious");
    expect(parsed.categories).toEqual(["phishing"]);
    expect(parsed.brands).toEqual(["microsoft"]);
    expect(parsed.httpStatus).toBe(200);
  });

  it("parses Cloudflare URL Scanner pending and finished payloads", () => {
    const observedAt = new Date("2026-12-09T00:05:00Z");
    expect(
      parseCloudflareScanResult({ task: { status: "Queued" } }, observedAt)
        .scanStatus
    ).toBe("pending");

    const finished = parseCloudflareScanResult(
      {
        task: {
          uuid: "3edfed37-6c42-4ef9-a243-fa16a6dad900",
          status: "Finished",
          success: true,
          time: "2026-12-09T00:02:00.000Z",
        },
        page: { status: 200 },
        verdicts: {
          overall: {
            malicious: true,
            categories: ["Phishing"],
          },
        },
      },
      observedAt
    );
    expect(finished.scanStatus).toBe("completed");
    expect(finished.malicious).toBe(true);
    expect(finished.verdictLabel).toBe("malicious");
    expect(finished.categories).toEqual(["Phishing"]);
  });

  it("uses short early polling intervals while pending", () => {
    const reportedAt = new Date("2026-12-09T00:00:00Z");
    expect(
      nextScannerCheckDelayMs(reportedAt, new Date("2026-12-09T00:01:00Z"), 0)
    ).toBe(30_000);
    expect(
      nextScannerCheckDelayMs(reportedAt, new Date("2026-12-09T00:10:00Z"), 0)
    ).toBe(2 * 60_000);
    expect(
      nextScannerCheckDelayMs(reportedAt, new Date("2026-12-09T01:00:00Z"), 0)
    ).toBe(10 * 60_000);
  });
});

describe("pollUrlscanFollowup", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetScannerRateLimitState();
    mockReadConfig.mockResolvedValue({
      urlscanApiKey: "urlscan-key",
    } as any);
  });

  afterEach(() => {
    resetScannerRateLimitState();
  });

  it("treats early 404 as pending without error", async () => {
    mockQuery.mockResolvedValueOnce({ rows: [makeScannerDetail()] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 404,
      headers: new Headers(),
      text: async () => "Not Found",
    } as any);

    const result = await pollUrlscanFollowup(makeFollowup("urlscan"));

    expect(result).toEqual({ ok: true });
  });

  it("completes immediately on 200 OK with verdict details", async () => {
    mockQuery.mockResolvedValueOnce({ rows: [makeScannerDetail()] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () =>
        JSON.stringify({
          task: {
            uuid: "3edfed37-6c42-4ef9-a243-fa16a6dad900",
            time: "2026-12-09T00:01:00.000Z",
            reportURL:
              "https://urlscan.io/result/3edfed37-6c42-4ef9-a243-fa16a6dad900/",
          },
          page: { status: 200 },
          verdicts: {
            overall: {
              score: 100,
              malicious: true,
              categories: ["phishing"],
              brands: [],
            },
          },
        }),
    } as any);

    const result = await pollUrlscanFollowup(makeFollowup("urlscan"));

    expect(result).toEqual({ ok: true, completed: true });
    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE scanner_report_followups")
    );
    expect(update).toBeDefined();
    expect((update?.[1] as unknown[])[1]).toBe("completed");
    expect((update?.[1] as unknown[])[2]).toBe(true);
    expect((update?.[1] as unknown[])[4]).toBe("malicious");
  });

  it("marks deleted scans (410) as archived", async () => {
    mockQuery.mockResolvedValueOnce({ rows: [makeScannerDetail()] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockFetch.mockResolvedValueOnce({
      ok: false,
      status: 410,
      headers: new Headers(),
      text: async () => "Gone",
    } as any);

    const result = await pollUrlscanFollowup(makeFollowup("urlscan"));

    expect(result).toEqual({
      ok: false,
      archived: true,
      error: "scan_deleted",
    });
  });
});

describe("pollCloudflareScannerFollowup", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    resetScannerRateLimitState();
    mockReadConfig.mockResolvedValue({
      cloudflareAccountId: "acct",
      cloudflareUrlScannerApiKey: "cf-key",
    } as any);
  });

  afterEach(() => {
    resetScannerRateLimitState();
  });

  it("keeps polling while task status is InProgress", async () => {
    mockQuery.mockResolvedValueOnce({ rows: [makeScannerDetail()] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () => JSON.stringify({ task: { status: "InProgress" } }),
    } as any);

    const result = await pollCloudflareScannerFollowup(
      makeFollowup("cloudflare_urlscan")
    );

    expect(result).toEqual({ ok: true });
  });

  it("completes immediately when Cloudflare scan status is Finished", async () => {
    mockQuery.mockResolvedValueOnce({
      rows: [
        makeScannerDetail({
          api_url:
            "https://api.cloudflare.com/client/v4/accounts/acct/urlscanner/v2/result/3edfed37-6c42-4ef9-a243-fa16a6dad900",
        }),
      ],
    } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () =>
        JSON.stringify({
          task: {
            uuid: "3edfed37-6c42-4ef9-a243-fa16a6dad900",
            status: "Finished",
            success: true,
            time: "2026-12-09T00:02:00.000Z",
          },
          page: { status: 200 },
          verdicts: {
            overall: { malicious: false, categories: [] },
          },
        }),
    } as any);

    const result = await pollCloudflareScannerFollowup(
      makeFollowup("cloudflare_urlscan")
    );

    expect(result).toEqual({ ok: true, completed: true });
    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE scanner_report_followups")
    );
    expect(update).toBeDefined();
    expect((update?.[1] as unknown[])[1]).toBe("completed");
    expect((update?.[1] as unknown[])[2]).toBe(false);
    expect((update?.[1] as unknown[])[4]).toBe("clean");
  });
});
