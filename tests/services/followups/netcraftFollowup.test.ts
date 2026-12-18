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
  maybeCreateNetcraftIssueCandidate: vi.fn(),
  resolveNetcraftIssueCandidates: vi.fn(),
}));

import pool from "../../../src/dbPool.js";
import { fetch } from "undici";
import {
  deriveNetcraftTiming,
  extractTagNames,
  findNetcraftUrlRecord,
  nextNetcraftCheckDelayMs,
  pollNetcraftFollowup,
} from "../../../src/services/followups/netcraftFollowupService.js";

const mockQuery = vi.mocked(pool.query);
const mockFetch = vi.mocked(fetch);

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
      ])
    ).toEqual(["credited", "phishing"]);
  });

  it("matches the reported URL exactly and after normalization", () => {
    const records = [
      { url: "https://other.example/path" },
      { url: "https://Scam.Example/path/" },
    ];

    expect(findNetcraftUrlRecord(records, "https://Scam.Example/path/")).toBe(
      records[1]
    );
    expect(findNetcraftUrlRecord(records, "https://scam.example/path")).toBe(
      records[1]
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
      new Date("2026-11-01T01:00:00Z")
    );

    expect(timing.firstMaliciousAt?.toISOString()).toBe(maliciousAt.toISOString());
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
      new Date("2026-11-01T13:00:00Z")
    );

    expect(timing.alreadyFlaggedAt?.toISOString()).toBe(
      maliciousAt.toISOString()
    );
  });

  it("falls back to observation time when the log has no transition", () => {
    const observedAt = new Date("2026-11-01T13:00:00Z");
    const timing = deriveNetcraftTiming(
      undefined,
      new Date("2026-11-01T12:00:00Z"),
      "malicious",
      observedAt
    );

    expect(timing.firstMaliciousAt?.toISOString()).toBe(observedAt.toISOString());
    expect(timing.flagTimeSource).toBe("observed");
  });

  it("uses the adaptive polling schedule", () => {
    const reportedAt = new Date("2026-11-01T00:00:00Z");
    const now = new Date("2026-11-01T00:10:00Z");

    expect(nextNetcraftCheckDelayMs(reportedAt, now, 0)).toBe(60_000);
    expect(
      nextNetcraftCheckDelayMs(
        reportedAt,
        new Date("2026-11-01T01:00:00Z"),
        0
      )
    ).toBe(5 * 60_000);
    expect(
      nextNetcraftCheckDelayMs(
        reportedAt,
        new Date("2026-11-01T13:00:00Z"),
        0
      )
    ).toBe(15 * 60_000);
    expect(
      nextNetcraftCheckDelayMs(
        reportedAt,
        new Date("2026-11-04T00:00:00Z"),
        0
      )
    ).toBe(60 * 60_000);
  });
});

describe("pollNetcraftFollowup", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("records credit and takedown state from the URL payload", async () => {
    const reportedAt = new Date("2026-11-01T00:00:00Z");
    const maliciousAt = new Date("2026-11-01T00:42:00Z");
    const detail = {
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
    };

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);

    mockFetch.mockResolvedValueOnce({
      ok: true,
      status: 200,
      headers: new Headers(),
      text: async () =>
        JSON.stringify({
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
    } as any);

    const result = await pollNetcraftFollowup(
      {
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
      },
      undefined
    );

    expect(result.ok).toBe(true);

    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE netcraft_report_followups")
    );
    expect(update).toBeDefined();
    const params = update?.[1] as unknown[];
    expect(params[11]).toBe(true);
    expect(params[14]).toEqual(["credited", "phishing"]);
    expect(params[16]).toBe("in progress");
    expect(params[18]).toBe("123");
  });
});
