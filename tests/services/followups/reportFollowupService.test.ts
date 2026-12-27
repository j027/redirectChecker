import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
    connect: vi.fn(),
  },
}));

vi.mock("../../../src/services/followups/crdfFollowupService.js", () => ({
  backfillCrdfFollowups: vi.fn().mockResolvedValue(0),
  nextCrdfCheckDelayMs: vi.fn().mockReturnValue(2 * 60 * 60 * 1000),
  pollCrdfFollowup: vi.fn(),
}));

import pool from "../../../src/dbPool.js";
import { pollCrdfFollowup } from "../../../src/services/followups/crdfFollowupService.js";
import {
  computeFollowupNextCheckAt,
  computeFollowupStatus,
  getFollowupAdapter,
  pollDueReportFollowups,
} from "../../../src/services/followups/reportFollowupService.js";
import { parseMsrcTicketId } from "../../../src/services/reporting/msrcReportService.js";

const mockQuery = vi.mocked(pool.query);
const mockPollCrdf = vi.mocked(pollCrdfFollowup);

describe("reportFollowupService registry and status transitions", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("registers all provider-tracked follow-up channels", () => {
    expect(getFollowupAdapter("netcraft")).not.toBeNull();
    expect(getFollowupAdapter("web_risk")).not.toBeNull();
    expect(getFollowupAdapter("crdf")).not.toBeNull();
    expect(getFollowupAdapter("urlscan")).not.toBeNull();
    expect(getFollowupAdapter("cloudflare_urlscan")).not.toBeNull();
    expect(getFollowupAdapter("msrc")).toBeNull();
    expect(getFollowupAdapter("discord")).toBeNull();
  });

  it("transitions to completed, archived, failed, expired, or active appropriately", () => {
    const reportedAt = new Date("2026-12-09T00:00:00Z");
    const expiresAt = new Date("2026-12-16T00:00:00Z");
    const now = new Date("2026-12-09T01:00:00Z");

    expect(
      computeFollowupStatus(
        { reported_at: reportedAt, expires_at: expiresAt },
        now,
        { ok: true, completed: true }
      )
    ).toBe("completed");

    expect(
      computeFollowupStatus(
        { reported_at: reportedAt, expires_at: expiresAt },
        now,
        { ok: false, archived: true }
      )
    ).toBe("archived");

    expect(
      computeFollowupStatus(
        { reported_at: reportedAt, expires_at: expiresAt },
        now,
        { ok: false, fatal: true }
      )
    ).toBe("failed");

    expect(
      computeFollowupStatus(
        { reported_at: reportedAt, expires_at: expiresAt },
        new Date("2026-12-17T00:00:00Z"),
        { ok: true }
      )
    ).toBe("expired");
  });

  it("reschedules deferred polls without incrementing check_count or errors", async () => {
    const now = new Date();
    const row = {
      id: 9,
      report_submission_id: 50,
      channel: "crdf",
      origin: "redirect_checker",
      url: "https://scam.example/",
      status: "active",
      reported_at: new Date(now.getTime() - 60 * 60 * 1000),
      expires_at: new Date(now.getTime() + 24 * 60 * 60 * 1000),
      next_check_at: now,
      check_count: 1,
      consecutive_errors: 0,
    };

    mockQuery.mockResolvedValueOnce({ rows: [row], rowCount: 1 } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockPollCrdf.mockResolvedValueOnce({
      ok: true,
      deferred: true,
      retryAfterMs: 32_000,
    });

    const count = await pollDueReportFollowups();
    expect(count).toBe(1);

    const updateCall = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE report_followups")
    );
    expect(updateCall).toBeDefined();
    expect(String(updateCall?.[0])).not.toContain("check_count");
    expect(String(updateCall?.[0])).not.toContain("consecutive_errors");
    expect((updateCall?.[1] as unknown[])[2]).toBe("active");
  });

  it("uses an appeal-aware next delay and applies error backoff", () => {
    const now = new Date("2026-12-09T12:00:00Z");
    const row = {
      channel: "netcraft",
      reported_at: new Date("2026-12-01T00:00:00Z"),
      expires_at: new Date("2026-12-10T00:00:00Z"),
      consecutive_errors: 1,
    };
    const next = computeFollowupNextCheckAt(row, now, {
      ok: false,
      nextDelayMs: 5 * 60_000,
    });
    expect(next.getTime() - now.getTime()).toBe(20 * 60_000);
  });

  it("clamps deferred retryAfterMs to expires_at", () => {
    const now = new Date("2026-12-09T23:59:30Z");
    const expiresAt = new Date("2026-12-10T00:00:00Z");
    const next = computeFollowupNextCheckAt(
      {
        channel: "crdf",
        reported_at: new Date("2026-12-03T00:00:00Z"),
        expires_at: expiresAt,
        consecutive_errors: 0,
      },
      now,
      { ok: true, deferred: true, retryAfterMs: 120_000 }
    );
    expect(next.toISOString()).toBe(expiresAt.toISOString());
  });
});

describe("parseMsrcTicketId", () => {
  it("extracts a valid GUID from MSRC Abuse API JSON responses", () => {
    expect(
      parseMsrcTicketId(
        JSON.stringify({
          code: "OK",
          message: "12345678-1234-4abc-9def-1234567890ab",
        })
      )
    ).toBe("12345678-1234-4abc-9def-1234567890ab");

    expect(
      parseMsrcTicketId(
        JSON.stringify({ code: "OK", message: "Test Successful" })
      )
    ).toBeNull();
    expect(parseMsrcTicketId("not json")).toBeNull();
  });
});
