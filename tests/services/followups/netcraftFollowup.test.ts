import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
    connect: vi.fn(),
  },
}));

vi.mock("undici", () => ({
  fetch: vi.fn(),
}));

vi.mock("../../../src/services/browser/userAgentService.js", () => ({
  userAgentService: {
    getUserAgent: vi.fn().mockResolvedValue("test-user-agent"),
  },
}));

vi.mock("../../../src/services/followups/netcraftIssueService.js", () => ({
  finalizeExpiredNetcraftIssues: vi.fn(),
  getUnresolvedNetcraftAppealSubmittedAt: vi.fn(),
  maybeCreateNetcraftIssueCandidate: vi.fn(),
  resolveNetcraftIssueCandidates: vi.fn(),
}));

import pool from "../../../src/dbPool.js";
import { fetch } from "undici";
import {
  finalizeExpiredNetcraftIssues,
  getUnresolvedNetcraftAppealSubmittedAt,
  resolveNetcraftIssueCandidates,
} from "../../../src/services/followups/netcraftIssueService.js";
import {
  deriveNetcraftTiming,
  extractTagNames,
  finalizeExpiredNetcraftFollowup,
  findNetcraftUrlRecord,
  nextNetcraftAppealCheckDelayMs,
  nextNetcraftCheckDelayMs,
  pollNetcraftFollowup,
} from "../../../src/services/followups/netcraftFollowupService.js";

const mockQuery = vi.mocked(pool.query);
const mockFetch = vi.mocked(fetch);
const mockGetUnresolvedAppeal = vi.mocked(
  getUnresolvedNetcraftAppealSubmittedAt,
);
const mockResolveIssueCandidates = vi.mocked(resolveNetcraftIssueCandidates);
const mockFinalizeExpiredIssues = vi.mocked(finalizeExpiredNetcraftIssues);

describe("netcraft follow-up helpers", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("normalizes and deduplicates tag names", () => {
    expect(
      extractTagNames([
        { name: "Credited" },
        { name: "phishing" },
        { name: "credited" },
        { description: "no name" },
      ]),
    ).toEqual(["credited", "phishing"]);
  });

  it("matches the reported URL exactly and after normalization", () => {
    const records = [
      { url: "https://other.example/path" },
      { url: "https://Scam.Example/path/" },
    ];

    expect(findNetcraftUrlRecord(records, "https://Scam.Example/path/")).toBe(
      records[1],
    );
    expect(findNetcraftUrlRecord(records, "https://scam.example/path")).toBe(
      records[1],
    );
  });

  it("derives time-to-flag from the provider classification log", () => {
    const reportedAt = new Date("2026-11-01T00:00:00Z");
    const maliciousAt = new Date("2026-11-01T00:42:00Z");
    const timing = deriveNetcraftTiming(
      [
        {
          date: Math.floor(maliciousAt.getTime() / 1000),
          from_state: "processing",
          to_state: "malicious",
        },
      ],
      reportedAt,
      "malicious",
      new Date("2026-11-01T01:00:00Z"),
    );

    expect(timing.firstMaliciousAt?.toISOString()).toBe(
      maliciousAt.toISOString(),
    );
    expect(timing.alreadyFlaggedAt).toBeNull();
    expect(timing.flagTimeSource).toBe("provider_log");
  });

  it("marks URLs that were already malicious before our report", () => {
    const reportedAt = new Date("2026-11-01T12:00:00Z");
    const maliciousAt = new Date("2026-11-01T11:00:00Z");
    const timing = deriveNetcraftTiming(
      [
        {
          date: Math.floor(maliciousAt.getTime() / 1000),
          from_state: "processing",
          to_state: "malicious",
        },
      ],
      reportedAt,
      "malicious",
      new Date("2026-11-01T13:00:00Z"),
    );

    expect(timing.alreadyFlaggedAt?.toISOString()).toBe(
      maliciousAt.toISOString(),
    );
  });

  it("falls back to observation time when the log has no transition", () => {
    const observedAt = new Date("2026-11-01T13:00:00Z");
    const timing = deriveNetcraftTiming(
      undefined,
      new Date("2026-11-01T12:00:00Z"),
      "malicious",
      observedAt,
    );

    expect(timing.firstMaliciousAt?.toISOString()).toBe(
      observedAt.toISOString(),
    );
    expect(timing.flagTimeSource).toBe("observed");
  });

  it("uses a faster cadence anchored to appeal submission time", () => {
    const submittedAt = new Date("2026-11-01T00:00:00Z");

    expect(
      nextNetcraftAppealCheckDelayMs(
        submittedAt,
        new Date("2026-11-01T00:10:00Z"),
        0,
      ),
    ).toBe(5 * 60_000);
    expect(
      nextNetcraftAppealCheckDelayMs(
        submittedAt,
        new Date("2026-11-01T02:00:00Z"),
        0,
      ),
    ).toBe(15 * 60_000);
    expect(
      nextNetcraftAppealCheckDelayMs(
        submittedAt,
        new Date("2026-11-03T00:00:00Z"),
        0,
      ),
    ).toBe(60 * 60_000);
    expect(
      nextNetcraftAppealCheckDelayMs(
        submittedAt,
        new Date("2026-11-03T00:00:00Z"),
        2,
      ),
    ).toBe(60 * 60_000);
  });

  it("uses the adaptive polling schedule", () => {
    const reportedAt = new Date("2026-11-01T00:00:00Z");
    const now = new Date("2026-11-01T00:10:00Z");

    expect(nextNetcraftCheckDelayMs(reportedAt, now, 0)).toBe(60_000);
    expect(
      nextNetcraftCheckDelayMs(reportedAt, new Date("2026-11-01T01:00:00Z"), 0),
    ).toBe(5 * 60_000);
    expect(
      nextNetcraftCheckDelayMs(reportedAt, new Date("2026-11-01T13:00:00Z"), 0),
    ).toBe(15 * 60_000);
    expect(
      nextNetcraftCheckDelayMs(reportedAt, new Date("2026-11-04T00:00:00Z"), 0),
    ).toBe(60 * 60_000);
  });
});

describe("pollNetcraftFollowup", () => {
  const reportedAt = new Date("2026-11-01T00:00:00Z");

  function makeDetail(overrides: Record<string, unknown> = {}) {
    return {
      followup_id: 1,
      submission_uuid: "submission-1",
      submitter_email: null,
      provider_submitted_at: null,
      submission_state: null,
      submission_state_at: null,
      url_state: "processing",
      url_state_at: null,
      first_suspicious_at: null,
      first_malicious_at: null,
      flag_time_source: null,
      already_flagged_at: null,
      credited: false,
      credited_at: null,
      credit_source: null,
      provider_tags: [],
      tag_names: [],
      url_classification_reason: null,
      takedown_state: null,
      takedown_state_at: null,
      takedown_url_id: null,
      takedown_link: null,
      incident_report_url: null,
      first_takedown_seen_at: null,
      takedown_resolved_at: null,
      takedown_time_source: null,
      last_submission_payload: null,
      last_url_payload: null,
      ...overrides,
    };
  }

  function makeFollowup(overrides: Record<string, unknown> = {}) {
    return {
      id: 1,
      report_submission_id: 10,
      channel: "netcraft",
      origin: "redirect_checker",
      url: "https://scam.example/",
      status: "active",
      reported_at: reportedAt,
      expires_at: new Date("2026-11-08T00:00:00Z"),
      next_check_at: reportedAt,
      check_count: 1,
      consecutive_errors: 0,
      ...overrides,
    };
  }

  function mockJsonResponse(body: unknown, status = 200) {
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: new Headers(),
      text: async () => JSON.stringify(body),
    } as any;
  }

  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("records credit and takedown state from the URL payload", async () => {
    const maliciousAt = new Date("2026-11-01T00:42:00Z");
    const detail = makeDetail();

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);

    mockFetch
      .mockResolvedValueOnce(
        mockJsonResponse({
          urls: [
            {
              url: "https://scam.example/",
              url_state: "malicious",
              tags: [{ name: "credited" }, { name: "phishing" }],
              classification_log: [
                {
                  date: Math.floor(maliciousAt.getTime() / 1000),
                  from_state: "processing",
                  to_state: "malicious",
                },
              ],
              url_takedown_state: "in progress",
              takedown_url_id: 123,
              takedown_link: "https://takedown.example/123",
              incident_report_url: "https://incident.example/123",
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          state: "malicious",
          tags: [],
        }),
      );

    const result = await pollNetcraftFollowup(makeFollowup(), undefined);

    expect(result.ok).toBe(true);

    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE netcraft_report_followups"),
    );
    expect(update).toBeDefined();
    const params = update?.[1] as unknown[];
    expect(params[11]).toBe(true);
    expect(params[14]).toEqual(["credited", "phishing"]);
    expect(params[16]).toBe("in progress");
    expect(params[18]).toBe("123");
  });

  it("re-polls submission metadata and records public has_takedowns tag", async () => {
    const maliciousAt = new Date("2026-11-01T02:00:00Z");
    const detail = makeDetail({
      submission_state: "processing",
      url_state: "processing",
      last_submission_payload: { state: "processing", tags: [] },
    });

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);

    mockFetch
      .mockResolvedValueOnce(
        mockJsonResponse({
          urls: [
            {
              url: "https://scam.example/",
              url_state: "malicious",
              tags: [{ name: "credited", description: "Awarded credit." }],
              classification_log: [
                {
                  date: Math.floor(maliciousAt.getTime() / 1000),
                  from_state: "processing",
                  to_state: "malicious",
                },
              ],
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          state: "malicious",
          tags: [
            {
              name: "has_takedowns",
              display_name: "has takedowns",
              description: "This submission has takedowns",
            },
          ],
        }),
      );

    const result = await pollNetcraftFollowup(
      makeFollowup({ check_count: 15 }),
      undefined,
    );

    expect(result.ok).toBe(true);
    expect(mockFetch).toHaveBeenCalledTimes(2);
    expect(String(mockFetch.mock.calls[0][0])).toContain(
      "/submission/submission-1/urls",
    );
    expect(String(mockFetch.mock.calls[1][0])).toMatch(
      /\/submission\/submission-1$/,
    );

    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE netcraft_report_followups"),
    );
    const params = update?.[1] as unknown[];
    expect(params[3]).toBe("malicious");
    expect(params[11]).toBe(true);
    expect(params[14]).toEqual(["credited", "has_takedowns"]);
    expect(params[16]).toBe("has takedowns");
    expect(params[21]).toBeInstanceOf(Date);

    const takedownEvent = mockQuery.mock.calls.find(
      ([sql, p]) =>
        String(sql).includes("INSERT INTO report_followup_events") &&
        (p as unknown[])?.[2] === "takedown_state",
    );
    expect(takedownEvent).toBeDefined();
    expect((takedownEvent?.[1] as unknown[])[4]).toBe("has takedowns");
  });

  it("skips secondary submission fetch once terminal and takedown recorded while preserving has_takedowns", async () => {
    const seenAt = new Date("2026-11-01T02:15:00Z");
    const detail = makeDetail({
      submission_state: "malicious",
      url_state: "malicious",
      credited: true,
      tag_names: ["credited", "has_takedowns"],
      takedown_state: "has takedowns",
      first_takedown_seen_at: seenAt,
      last_submission_payload: {
        state: "malicious",
        tags: [{ name: "has_takedowns", display_name: "has takedowns" }],
      },
    });

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);

    mockFetch.mockResolvedValueOnce(
      mockJsonResponse({
        urls: [
          {
            url: "https://scam.example/",
            url_state: "malicious",
            tags: [{ name: "credited" }],
          },
        ],
      }),
    );

    const result = await pollNetcraftFollowup(
      makeFollowup({ check_count: 20 }),
      undefined,
    );

    expect(result.ok).toBe(true);
    expect(mockFetch).toHaveBeenCalledTimes(1);

    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE netcraft_report_followups"),
    );
    const params = update?.[1] as unknown[];
    expect(params[14]).toEqual(["credited", "has_takedowns"]);
    expect(params[16]).toBe("has takedowns");
    expect(params[21]).toEqual(seenAt);
  });

  it("preserves URL classification update if secondary submission fetch returns 429", async () => {
    const maliciousAt = new Date("2026-11-01T01:00:00Z");
    const detail = makeDetail({
      submission_state: "processing",
      url_state: "processing",
      last_submission_payload: { state: "processing", tags: [] },
    });

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);

    mockFetch
      .mockResolvedValueOnce(
        mockJsonResponse({
          urls: [
            {
              url: "https://scam.example/",
              url_state: "malicious",
              tags: [{ name: "credited" }],
              classification_log: [
                {
                  date: Math.floor(maliciousAt.getTime() / 1000),
                  from_state: "processing",
                  to_state: "malicious",
                },
              ],
            },
          ],
        }),
      )
      .mockResolvedValueOnce(mockJsonResponse({ error: "rate limited" }, 429));

    const result = await pollNetcraftFollowup(
      makeFollowup({ check_count: 5 }),
      undefined,
    );

    expect(result.ok).toBe(true);
    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE netcraft_report_followups"),
    );
    const params = update?.[1] as unknown[];
    expect(params[3]).toBe("processing");
    expect(params[5]).toBe("malicious");
    expect(params[11]).toBe(true);
  });

  it("updates submission_state to no threats without setting takedown state", async () => {
    const detail = makeDetail({
      submission_state: "processing",
      url_state: "processing",
      last_submission_payload: { state: "processing", tags: [] },
    });

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);

    mockFetch
      .mockResolvedValueOnce(
        mockJsonResponse({
          urls: [
            {
              url: "https://scam.example/",
              url_state: "no threats",
              tags: [],
            },
          ],
        }),
      )
      .mockResolvedValueOnce(
        mockJsonResponse({
          state: "no threats",
          tags: [],
        }),
      );

    const result = await pollNetcraftFollowup(
      makeFollowup({ check_count: 4 }),
      undefined,
    );

    expect(result.ok).toBe(true);
    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE netcraft_report_followups"),
    );
    const params = update?.[1] as unknown[];
    expect(params[3]).toBe("no threats");
    expect(params[16]).toBeNull();
    expect(params[21]).toBeNull();
  });

  it("passes the provider transition time when resolving a submitted appeal", async () => {
    const maliciousAt = new Date("2026-11-02T03:00:00Z");
    const detail = makeDetail({
      url_state: "no threats",
      submission_state: "no threats",
    });

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockFetch
      .mockResolvedValueOnce(
        mockJsonResponse({
          urls: [
            {
              url: "https://scam.example/",
              url_state: "malicious",
              classification_log: [
                {
                  date: Math.floor(maliciousAt.getTime() / 1000),
                  from_state: "no threats",
                  to_state: "malicious",
                },
              ],
            },
          ],
        }),
      )
      .mockResolvedValueOnce(mockJsonResponse({ state: "malicious" }));

    await pollNetcraftFollowup(makeFollowup(), undefined);

    expect(mockResolveIssueCandidates).toHaveBeenCalledWith(
      1,
      "malicious",
      maliciousAt,
    );
  });

  it("returns an appeal-aware next delay while an appeal is unresolved", async () => {
    const detail = makeDetail({
      url_state: "no threats",
      submission_state: "no threats",
    });
    const submittedAt = new Date(Date.now() - 10 * 60 * 1000);

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockGetUnresolvedAppeal.mockResolvedValueOnce(submittedAt);
    mockFetch.mockResolvedValueOnce(
      mockJsonResponse({
        urls: [{ url: "https://scam.example/", url_state: "no threats" }],
      }),
    );

    const result = await pollNetcraftFollowup(makeFollowup(), undefined);

    expect(result).toMatchObject({ ok: true, nextDelayMs: 5 * 60_000 });
  });

  it("does a final poll and closes submitted appeals with no effect at expiry", async () => {
    const detail = makeDetail({
      url_state: "no threats",
      submission_state: "no threats",
    });
    mockGetUnresolvedAppeal.mockResolvedValueOnce(
      new Date("2026-11-01T01:00:00Z"),
    );
    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockFetch.mockResolvedValueOnce(
      mockJsonResponse({
        urls: [{ url: "https://scam.example/", url_state: "no threats" }],
      }),
    );

    await finalizeExpiredNetcraftFollowup(
      makeFollowup({
        expires_at: new Date("2026-11-08T00:00:00Z"),
      }),
    );

    expect(mockFetch).toHaveBeenCalled();
    expect(mockFinalizeExpiredIssues).toHaveBeenCalledWith(1, expect.any(Date));
  });
});
