import { describe, it, expect, vi, beforeEach } from "vitest";
import type { fetch as undiciFetch } from "undici";

const mockQuery = vi.fn();

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: (...args: unknown[]) => mockQuery(...args),
  },
}));

import {
  buildCompactNetcraftIssue,
  fetchNetcraftSubmissionIssues,
  selectMatchingSubmissionIssue,
  syncNetcraftCandidateIssue,
  syncOpenSubmittedNetcraftIssues,
  type NetcraftSubmissionIssue,
} from "../../../src/services/followups/netcraftIssueService.js";
import { parseIssueQueueStatus } from "../../../src/scripts/netcraftIssueQueue.js";

describe("selectMatchingSubmissionIssue & buildCompactNetcraftIssue", () => {
  it("picks the newest issue referencing the candidate URL", () => {
    const issues: NetcraftSubmissionIssue[] = [
      {
        date: "2026-12-20T10:00:00Z",
        locked: 0,
        urls: [{ url: "https://scam.example/a", url_state: "no threats" }],
      },
      {
        date: "2026-12-25T10:00:00Z",
        locked: 1,
        resolution: { date: "2026-12-26T12:00:00Z" },
        urls: [{ url: "https://scam.example/a", url_state: "malicious", has_screenshot: 1 }],
      },
      {
        date: "2026-12-26T10:00:00Z",
        locked: 0,
        urls: [{ url: "https://other.example/b", url_state: "no threats" }],
      },
    ];

    const matched = selectMatchingSubmissionIssue(issues, "https://scam.example/a");
    expect(matched).not.toBeNull();
    expect(matched?.issue.date).toBe("2026-12-25T10:00:00Z");
    expect(matched?.urlEntry?.url_state).toBe("malicious");

    const compact = buildCompactNetcraftIssue(matched!.issue);
    expect(compact).toEqual({
      date: "2026-12-25T10:00:00Z",
      locked: 1,
      resolution: { date: "2026-12-26T12:00:00Z" },
      messages: [],
      urls: [
        {
          url: "https://scam.example/a",
          url_state: "malicious",
          type: null,
          reason: null,
          has_screenshot: 1,
        },
      ],
    });
  });

  it("returns null for empty issue list", () => {
    expect(selectMatchingSubmissionIssue([], "https://scam.example/")).toBeNull();
  });
});

describe("fetchNetcraftSubmissionIssues", () => {
  it("parses valid issues payload and flags HTTP 429 cleanly", async () => {
    const okFetch = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        issues: [{ date: "2026-12-25T00:00:00Z", urls: [] }],
      }),
    })) as unknown as typeof undiciFetch;

    const ok = await fetchNetcraftSubmissionIssues("uuid-1", {
      fetchImpl: okFetch,
      userAgent: "test-agent",
    });
    expect(ok.ok).toBe(true);
    expect(ok.issues).toHaveLength(1);

    const rlFetch = vi.fn(async () => ({
      ok: false,
      status: 429,
    })) as unknown as typeof undiciFetch;

    const rl = await fetchNetcraftSubmissionIssues("uuid-1", {
      fetchImpl: rlFetch,
      userAgent: "test-agent",
    });
    expect(rl.ok).toBe(false);
    expect(rl.rateLimited).toBe(true);
    expect(rl.status).toBe(429);
  });
});

describe("syncNetcraftCandidateIssue & syncOpenSubmittedNetcraftIssues", () => {
  beforeEach(() => {
    mockQuery.mockReset();
  });

  it("keeps issue open when resolution.date is absent", async () => {
    mockQuery
      .mockResolvedValueOnce({
        rows: [
          {
            id: 10,
            followup_id: 50,
            submission_uuid: "uuid-open",
            url: "https://scam.example/open",
            status: "submitted",
            submitted_at: "2026-12-25T00:00:00Z",
            followup_url_state: "no threats",
            followup_credited: false,
          },
        ],
      })
      .mockResolvedValueOnce({ rows: [], rowCount: 1 });

    const mockFetch = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        issues: [
          {
            date: "2026-12-25T01:00:00Z",
            resolution: null,
            urls: [{ url: "https://scam.example/open", url_state: "no threats" }],
          },
        ],
      }),
    })) as unknown as typeof undiciFetch;

    const res = await syncNetcraftCandidateIssue(10, {
      fetchImpl: mockFetch,
      userAgent: "test-agent",
    });
    expect(res.outcome).toBe("open");
    expect(res.resolvedAt).toBeNull();
    expect(res.urlState).toBe("no threats");
  });

  it("marks candidate resolved when issue resolution shows malicious", async () => {
    mockQuery
      .mockResolvedValueOnce({
        rows: [
          {
            id: 11,
            followup_id: 51,
            submission_uuid: "uuid-win",
            url: "https://scam.example/win",
            status: "submitted",
            submitted_at: "2026-12-25T00:00:00Z",
            followup_url_state: "no threats",
            followup_credited: false,
          },
        ],
      })
      .mockResolvedValueOnce({ rows: [], rowCount: 1 }) // UPDATE candidate
      .mockResolvedValueOnce({ rows: [], rowCount: 1 }); // INSERT event

    const mockFetch = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        issues: [
          {
            date: "2026-12-25T01:00:00Z",
            resolution: { date: "2026-12-26T04:00:00Z" },
            urls: [{ url: "https://scam.example/win", url_state: "malicious" }],
          },
        ],
      }),
    })) as unknown as typeof undiciFetch;

    const res = await syncNetcraftCandidateIssue(11, {
      fetchImpl: mockFetch,
      userAgent: "test-agent",
    });
    expect(res.outcome).toBe("resolved");
    expect(res.urlState).toBe("malicious");
    expect(mockQuery.mock.calls[1][0]).toContain("status = 'resolved'");
  });

  it("marks candidate netcraft_declined when resolution closes with no threats", async () => {
    mockQuery
      .mockResolvedValueOnce({
        rows: [
          {
            id: 12,
            followup_id: 52,
            submission_uuid: "uuid-declined",
            url: "https://scam.example/declined",
            status: "submitted",
            submitted_at: "2026-12-25T00:00:00Z",
            followup_url_state: "no threats",
            followup_credited: false,
          },
        ],
      })
      .mockResolvedValueOnce({ rows: [], rowCount: 1 }) // UPDATE candidate
      .mockResolvedValueOnce({ rows: [], rowCount: 1 }); // INSERT event

    const mockFetch = vi.fn(async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        issues: [
          {
            date: "2026-12-25T01:00:00Z",
            resolution: { date: "2026-12-26T05:00:00Z" },
            urls: [{ url: "https://scam.example/declined", url_state: "no threats" }],
          },
        ],
      }),
    })) as unknown as typeof undiciFetch;

    const res = await syncNetcraftCandidateIssue(12, {
      fetchImpl: mockFetch,
      userAgent: "test-agent",
    });
    expect(res.outcome).toBe("netcraft_declined");
    expect(mockQuery.mock.calls[1][0]).toContain("status = 'netcraft_declined'");
  });

  it("stops batch immediately on HTTP 429 rate limit", async () => {
    mockQuery
      .mockResolvedValueOnce({ rows: [{ id: 21 }, { id: 22 }] })
      .mockResolvedValueOnce({
        rows: [
          {
            id: 21,
            followup_id: 61,
            submission_uuid: "uuid-21",
            url: "https://scam.example/21",
            status: "submitted",
            submitted_at: "2026-12-25T00:00:00Z",
            followup_url_state: "no threats",
            followup_credited: false,
          },
        ],
      });

    const mockFetch = vi.fn(async () => ({
      ok: false,
      status: 429,
    })) as unknown as typeof undiciFetch;

    const summary = await syncOpenSubmittedNetcraftIssues({
      limit: 10,
      delayMs: 0,
      fetchImpl: mockFetch,
      sleepImpl: async () => {},
    });

    expect(summary.stoppedOnRateLimit).toBe(true);
    expect(summary.checked).toBe(0);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("accepts netcraft_declined as a valid CLI status filter", () => {
    expect(parseIssueQueueStatus("netcraft_declined")).toBe("netcraft_declined");
  });
});
