import { beforeEach, describe, expect, it, vi } from "vitest";

const mockPoolQuery = vi.fn();
const mockPoolConnect = vi.fn();
const mockFetch = vi.fn();
const mockGetUserAgent = vi.fn();

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: (...args: unknown[]) => mockPoolQuery(...args),
    connect: (...args: unknown[]) => mockPoolConnect(...args),
    end: vi.fn(),
  },
}));

vi.mock("undici", () => ({
  fetch: (...args: unknown[]) => mockFetch(...args),
}));

vi.mock("../../../src/services/browser/userAgentService.js", () => ({
  userAgentService: {
    getUserAgent: (...args: unknown[]) => mockGetUserAgent(...args),
  },
}));

import {
  claimNetcraftIssueCandidate,
  getNetcraftIssueQueueStats,
  reclaimStaleNetcraftIssueClaims,
  rejectNetcraftIssueCandidate,
  resolveNetcraftIssueCandidates,
  submitNetcraftIssue,
  summarizeHtmlDom,
} from "../../../src/services/followups/netcraftIssueService.js";
import {
  extractUrlscanUuidFromLinks,
  parseCandidateId,
  parseIssueQueueStatus,
  parseReviewerType,
} from "../../../src/scripts/netcraftIssueQueue.js";

describe("netcraftIssueService agent review workflow", () => {
  beforeEach(() => {
    mockPoolQuery.mockReset();
    mockPoolConnect.mockReset();
    mockFetch.mockReset();
    mockGetUserAgent.mockReset();
  });

  it("claims candidate/failed rows atomically into in_review and reclaims stale claims", async () => {
    mockPoolQuery.mockResolvedValueOnce({ rows: [{ id: 12 }], rowCount: 1 });
    expect(await claimNetcraftIssueCandidate(12, "agent")).toBe(true);
    expect(mockPoolQuery.mock.calls[0][0]).toContain("SET status = 'in_review'");
    expect(mockPoolQuery.mock.calls[0][1]).toEqual([12, "agent"]);

    mockPoolQuery.mockResolvedValueOnce({ rows: [], rowCount: 0 });
    expect(await claimNetcraftIssueCandidate(12, "agent")).toBe(false);

    mockPoolQuery.mockResolvedValueOnce({
      rows: [{ id: 12 }, { id: 13 }],
      rowCount: 2,
    });
    expect(await reclaimStaleNetcraftIssueClaims(30)).toBe(2);
    expect(mockPoolQuery.mock.calls[2][0]).toContain("status = 'in_review'");
    expect(mockPoolQuery.mock.calls[2][1]).toEqual([30]);
  });

  it("rejects in_review candidates with reviewer attribution, audit notes, and followup event", async () => {
    mockPoolQuery
      .mockResolvedValueOnce({
        rows: [{ id: 44, followup_id: 200 }],
        rowCount: 1,
      })
      .mockResolvedValueOnce({ rows: [], rowCount: 1 });

    const ok = await rejectNetcraftIssueCandidate(44, {
      reviewerType: "agent",
      reviewerNotes: "[affiliate_scareware] Generic antivirus renewal page",
    });
    expect(ok).toBe(true);

    expect(mockPoolQuery.mock.calls[0][0]).toContain("SET status = 'rejected'");
    expect(mockPoolQuery.mock.calls[0][0]).toContain(
      "status IN ('candidate', 'in_review', 'failed')",
    );
    expect(mockPoolQuery.mock.calls[0][1]).toEqual([
      44,
      "agent",
      "[affiliate_scareware] Generic antivirus renewal page",
    ]);

    expect(mockPoolQuery.mock.calls[1][0]).toContain(
      "INSERT INTO report_followup_events",
    );
    expect(mockPoolQuery.mock.calls[1][1]?.[1]).toBe("issue_rejected");
    expect(mockPoolQuery.mock.calls[1][1]?.[7]).toContain(
      "[affiliate_scareware]",
    );
  });

  it("submits in_review candidate keeping the standard additional_info template while saving audit notes", async () => {
    const defaultInfo =
      "Misclassification report from a tech support scam hunter investigation.\nURL: https://node-01.example.com/";
    mockPoolQuery
      .mockResolvedValueOnce({
        rows: [
          {
            id: 55,
            channel: "netcraft",
            followup_id: 300,
            report_submission_id: 400,
            submission_uuid: "sub-uuid-55",
            url: "https://node-01.example.com/",
            status: "in_review",
            reason: "netcraft_no_threats_drex_rescue",
            reviewer_type: "agent",
            reviewer_notes: null,
            evidence: {},
            payload: {
              additional_info: defaultInfo,
              url_misclassifications: [{ url: "https://node-01.example.com/" }],
            },
            response: null,
            submitted_at: null,
            resolved_at: null,
            created_at: new Date("2026-12-27T00:00:00Z"),
            screenshot_path: null,
            screenshot_sha256: null,
          },
        ],
        rowCount: 1,
      })
      .mockResolvedValueOnce({ rows: [], rowCount: 1 });

    mockGetUserAgent.mockResolvedValueOnce("TestAgent/1.0");
    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ message: "ok" }),
    });

    const txClient = {
      query: vi.fn(async (sql: string) => {
        if (sql.includes("UPDATE report_issue_candidates")) {
          return { rows: [{ followup_id: 300 }], rowCount: 1 };
        }
        if (sql.includes("SELECT status")) {
          return { rows: [{ status: "active" }], rowCount: 1 };
        }
        if (sql.includes("UPDATE report_followups")) {
          return {
            rows: [
              {
                status: "active",
                expires_at: new Date("2027-01-03T00:00:00Z"),
                next_check_at: new Date("2026-12-27T00:01:00Z"),
              },
            ],
            rowCount: 1,
          };
        }
        return { rows: [], rowCount: 1 };
      }),
      release: vi.fn(),
    };
    mockPoolConnect.mockResolvedValueOnce(txClient);

    const res = await submitNetcraftIssue(55, {
      reviewerType: "agent",
      reviewerNotes:
        "Confirmed fake security alert popup and helpline text in screenshot",
    });

    expect(res).toEqual({
      ok: true,
      status: 200,
      message: "Issue submitted",
    });

    // Verify Netcraft received the untouched standard additional_info template
    const sentBody = JSON.parse(
      (mockFetch.mock.calls[0][1] as { body: string }).body,
    );
    expect(sentBody.additional_info).toBe(defaultInfo);

    // Verify DB persisted reviewer_type + reviewer_notes
    const updateCall = txClient.query.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE report_issue_candidates"),
    );
    expect(updateCall?.[1]?.[4]).toBe("agent");
    expect(updateCall?.[1]?.[5]).toBe(
      "Confirmed fake security alert popup and helpline text in screenshot",
    );
  });

  it("includes in_review and netcraft_declined candidates when Netcraft resolves an issue", async () => {
    mockPoolQuery.mockResolvedValueOnce({ rows: [], rowCount: 0 });
    await resolveNetcraftIssueCandidates(300, "malicious");
    expect(mockPoolQuery.mock.calls[0][0]).toContain(
      "status IN ('candidate', 'in_review', 'submitted', 'netcraft_declined')",
    );
  });

  it("aggregates queue stats and reviewer breakdown", async () => {
    mockPoolQuery
      .mockResolvedValueOnce({
        rows: [
          { status: "candidate", count: "2" },
          { status: "in_review", count: "1" },
          { status: "submitted", count: "4" },
          { status: "resolved", count: "7" },
          { status: "rejected", count: "3" },
        ],
      })
      .mockResolvedValueOnce({
        rows: [
          { reviewer_type: "agent", count: "9" },
          { reviewer_type: "human", count: "3" },
          { reviewer_type: null, count: "2" },
        ],
      });

    expect(await getNetcraftIssueQueueStats()).toEqual({
      candidate: 2,
      inReview: 1,
      submitted: 4,
      resolved: 7,
      netcraftDeclined: 0,
      noEffect: 0,
      rejected: 3,
      failed: 0,
      total: 17,
      byReviewer: { agent: 9, human: 3, unattributed: 2 },
    });
  });

  it("parses CLI flags and summarizes HTML DOM safely", () => {
    expect(parseIssueQueueStatus(undefined)).toBe("candidate");
    expect(parseIssueQueueStatus("pending")).toBe("candidate");
    expect(parseIssueQueueStatus("in_review")).toBe("in_review");
    expect(parseIssueQueueStatus("all")).toBe("all");
    expect(() => parseIssueQueueStatus("bogus")).toThrow(/Invalid status/);

    expect(parseCandidateId("42")).toBe(42);
    expect(() => parseCandidateId("0")).toThrow(/Invalid candidate ID/);
    expect(() => parseCandidateId("abc")).toThrow(/Invalid candidate ID/);

    expect(parseReviewerType("human")).toBe("human");
    expect(parseReviewerType("agent")).toBe("agent");
    expect(parseReviewerType(undefined)).toBe("agent");

    expect(
      extractUrlscanUuidFromLinks({
        links: { urlscan: "https://urlscan.io/result/scan-uuid-123/" },
      }),
    ).toBe("scan-uuid-123");
    expect(extractUrlscanUuidFromLinks({})).toBeNull();

    const snippet = summarizeHtmlDom(
      "<html><script>evil()</script><body><h1>Security Alert</h1><form action='/go'><input name='x'></form></body></html>",
    );
    expect(snippet).toContain("Forms (1):");
    expect(snippet).toContain("Inputs (1):");
    expect(snippet).toContain("Security Alert");
    expect(snippet).not.toContain("evil()");
  });
});
