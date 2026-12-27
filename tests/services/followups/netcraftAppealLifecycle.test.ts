import { beforeEach, describe, expect, it, vi } from "vitest";

const mockQuery = vi.fn();
const mockConnect = vi.fn();
const mockFetch = vi.fn();
const mockGetUserAgent = vi.fn();

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: (...args: unknown[]) => mockQuery(...args),
    connect: (...args: unknown[]) => mockConnect(...args),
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
  finalizeExpiredNetcraftIssues,
  getUnresolvedNetcraftAppealSubmittedAt,
  resolveNetcraftIssueCandidates,
  submitNetcraftIssue,
} from "../../../src/services/followups/netcraftIssueService.js";

function candidateRow(overrides: Record<string, unknown> = {}) {
  return {
    id: 7,
    channel: "netcraft",
    followup_id: 11,
    report_submission_id: 10,
    submission_uuid: "submission-1",
    url: "https://scam.example/",
    status: "candidate",
    reason: "netcraft_no_threats_strong_scam",
    evidence: {},
    payload: {
      additional_info: "Please review.",
      url_misclassifications: [{ url: "https://scam.example/" }],
    },
    response: null,
    created_at: new Date("2026-12-01T00:00:00Z"),
    submitted_at: null,
    resolved_at: null,
    screenshot_path: null,
    screenshot_sha256: null,
    ...overrides,
  };
}

function httpResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => JSON.stringify(body),
    headers: new Headers(),
  };
}

describe("Netcraft appeal submission lifecycle", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockGetUserAgent.mockResolvedValue("test-user-agent");
  });

  it("reactivates and extends an expired follow-up in the submission transaction", async () => {
    const clientQuery = vi.fn(async (sql: string) => {
      if (sql.includes("UPDATE report_issue_candidates")) {
        return { rows: [{ followup_id: 11 }], rowCount: 1 };
      }
      if (sql.includes("SELECT status")) {
        return { rows: [{ status: "expired" }], rowCount: 1 };
      }
      if (sql.includes("UPDATE report_followups")) {
        return {
          rows: [
            {
              status: "active",
              expires_at: new Date("2026-12-08T12:00:00Z"),
              next_check_at: new Date("2026-12-01T12:01:00Z"),
            },
          ],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    });
    const release = vi.fn();
    mockConnect.mockResolvedValue({ query: clientQuery, release });
    mockQuery
      .mockResolvedValueOnce({ rows: [candidateRow()], rowCount: 1 })
      .mockResolvedValue({ rows: [], rowCount: 1 });
    mockFetch.mockResolvedValueOnce(httpResponse(200, { status: "ok" }));

    const result = await submitNetcraftIssue(7);

    expect(result).toEqual({
      ok: true,
      status: 200,
      message: "Issue submitted",
    });
    expect(mockFetch).toHaveBeenCalledTimes(1);
    const fetchBody = JSON.parse(mockFetch.mock.calls[0][1].body);
    expect(fetchBody.url_misclassifications[0]).toEqual({
      url: "https://scam.example/",
    });

    const followupUpdate = clientQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE report_followups"),
    );
    expect(followupUpdate).toBeDefined();
    expect(String(followupUpdate?.[0])).toContain("WHEN status = 'expired'");
    expect(String(followupUpdate?.[0])).toContain("GREATEST(");
    expect(followupUpdate?.[1]).toEqual([11, 7, 1]);
    expect(release).toHaveBeenCalled();

    const eventCall = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("INSERT INTO report_followup_events"),
    );
    const eventParams = eventCall?.[1] as unknown[];
    expect(eventParams[1]).toBe("issue_submitted");
    const details = JSON.parse(String(eventParams[7]));
    expect(details.appeal_followup).toMatchObject({
      status_before: "expired",
      status_after: "active",
    });
  });

  it("does not move the follow-up window when Netcraft rejects the appeal", async () => {
    const clientQuery = vi.fn(async (sql: string) => {
      if (sql.includes("UPDATE report_issue_candidates")) {
        return { rows: [{ followup_id: 11 }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });
    mockConnect.mockResolvedValue({ query: clientQuery, release: vi.fn() });
    mockQuery
      .mockResolvedValueOnce({ rows: [candidateRow()], rowCount: 1 })
      .mockResolvedValue({ rows: [], rowCount: 1 });
    mockFetch.mockResolvedValueOnce(
      httpResponse(400, { error: "invalid issue" }),
    );

    const result = await submitNetcraftIssue(7);

    expect(result.ok).toBe(false);
    expect(result.status).toBe(400);
    expect(
      clientQuery.mock.calls.some(([sql]) =>
        String(sql).includes("UPDATE report_followups"),
      ),
    ).toBe(false);
    const candidateUpdate = clientQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE report_issue_candidates"),
    );
    expect((candidateUpdate?.[1] as unknown[])[1]).toBe("failed");
    expect((candidateUpdate?.[1] as unknown[])[3]).toBe(false);

    const eventCall = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("INSERT INTO report_followup_events"),
    );
    expect((eventCall?.[1] as unknown[])[1]).toBe("issue_failed");
  });
});

describe("Netcraft appeal outcome tracking", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("records the provider transition timestamp and whether it followed the appeal", async () => {
    const submittedAt = new Date("2026-12-01T10:00:00Z");
    const transitionAt = new Date("2026-12-01T12:00:00Z");
    mockQuery
      .mockResolvedValueOnce({
        rows: [{ id: 7, submitted_at: submittedAt }],
        rowCount: 1,
      })
      .mockResolvedValueOnce({ rows: [], rowCount: 1 });

    await resolveNetcraftIssueCandidates(11, "malicious", transitionAt);

    expect(mockQuery.mock.calls[0][1]).toEqual([11, "malicious", transitionAt]);
    const event = mockQuery.mock.calls[1];
    expect(String(event[0])).toContain("INSERT INTO report_followup_events");
    const params = event[1] as unknown[];
    expect(params.slice(1, 5)).toEqual([
      "issue_resolved",
      "submitted",
      "7",
      transitionAt,
    ]);
    const details = JSON.parse(String(params[7]));
    expect(details).toMatchObject({
      url_state: "malicious",
      transition_at: transitionAt.toISOString(),
      appeal_submitted_at: submittedAt.toISOString(),
      after_appeal: true,
    });
  });

  it("does not describe a transition before appeal submission as caused by it", async () => {
    const submittedAt = new Date("2026-12-01T12:00:00Z");
    const transitionAt = new Date("2026-12-01T10:00:00Z");
    mockQuery
      .mockResolvedValueOnce({
        rows: [{ id: 7, submitted_at: submittedAt }],
        rowCount: 1,
      })
      .mockResolvedValueOnce({ rows: [], rowCount: 1 });

    await resolveNetcraftIssueCandidates(11, "suspicious", transitionAt);

    const details = JSON.parse(
      String((mockQuery.mock.calls[1][1] as unknown[])[7]),
    );
    expect(details.after_appeal).toBe(false);
  });

  it("closes submitted appeals as no_effect while leaving pending candidates alone", async () => {
    const submittedAt = new Date("2026-12-01T10:00:00Z");
    const closedAt = new Date("2026-12-08T10:00:00Z");
    mockQuery
      .mockResolvedValueOnce({
        rows: [{ id: 7, submitted_at: submittedAt }],
        rowCount: 1,
      })
      .mockResolvedValueOnce({ rows: [], rowCount: 1 });

    const count = await finalizeExpiredNetcraftIssues(11, closedAt);

    expect(count).toBe(1);
    const update = mockQuery.mock.calls[0];
    expect(String(update[0])).toContain("SET status = 'no_effect'");
    expect(String(update[0])).toContain("AND status = 'submitted'");
    expect(update[1]).toEqual([11, closedAt]);

    const event = mockQuery.mock.calls[1];
    const params = event[1] as unknown[];
    expect(params[1]).toBe("issue_no_effect");
    expect(params[2]).toBe("submitted");
    expect(JSON.parse(String(params[7]))).toMatchObject({
      appeal_submitted_at: submittedAt.toISOString(),
      window_closed_at: closedAt.toISOString(),
    });
  });

  it("returns the earliest unresolved submitted appeal for cadence selection", async () => {
    const submittedAt = new Date("2026-12-01T10:00:00Z");
    mockQuery.mockResolvedValueOnce({
      rows: [{ submitted_at: submittedAt }],
      rowCount: 1,
    });

    await expect(getUnresolvedNetcraftAppealSubmittedAt(11)).resolves.toEqual(
      submittedAt,
    );
    expect(mockQuery.mock.calls[0][1]).toEqual([11]);
  });
});
