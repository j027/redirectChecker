import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
    connect: vi.fn(),
  },
}));

vi.mock("../../../src/services/reporting/webRiskClientService.js", () => ({
  getWebRiskClient: vi.fn(),
}));

import pool from "../../../src/dbPool.js";
import { getWebRiskClient } from "../../../src/services/reporting/webRiskClientService.js";
import {
  nextWebRiskCheckDelayMs,
  pollWebRiskFollowup,
  timestampToDate,
} from "../../../src/services/followups/webRiskFollowupService.js";

const mockQuery = vi.mocked(pool.query);
const mockGetWebRiskClient = vi.mocked(getWebRiskClient);

describe("web risk follow-up helpers", () => {
  it("converts protobuf timestamps and ISO strings", () => {
    expect(
      timestampToDate({ seconds: "1795761286", nanos: 950401000 })?.toISOString()
    ).toBe("2026-11-27T06:34:46.950Z");
    expect(timestampToDate("2026-11-27T06:34:46.950Z")?.toISOString()).toBe(
      "2026-11-27T06:34:46.950Z"
    );
    expect(timestampToDate(null)).toBeNull();
  });

  it("uses the Web Risk polling schedule", () => {
    const reportedAt = new Date("2026-11-27T00:00:00Z");
    expect(
      nextWebRiskCheckDelayMs(reportedAt, new Date("2026-11-27T00:05:00Z"), 0)
    ).toBe(60_000);
    expect(
      nextWebRiskCheckDelayMs(reportedAt, new Date("2026-11-27T00:30:00Z"), 0)
    ).toBe(5 * 60_000);
    expect(
      nextWebRiskCheckDelayMs(reportedAt, new Date("2026-11-27T06:00:00Z"), 0)
    ).toBe(15 * 60_000);
    expect(
      nextWebRiskCheckDelayMs(reportedAt, new Date("2026-11-27T20:00:00Z"), 0)
    ).toBe(60 * 60_000);
  });
});

describe("pollWebRiskFollowup", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("records a SUCCEEDED operation and its threat types", async () => {
    const reportedAt = new Date("2026-11-27T06:34:00Z");
    const updateTime = { seconds: "1795761286", nanos: 950401000 };
    const detail = {
      followup_id: 1,
      operation_name: "projects/1/operations/2",
      operation_state: "RUNNING",
      operation_done: false,
      operation_create_time: null,
      operation_update_time: null,
      operation_completed_at: null,
      operation_result: null,
      operation_metadata: null,
      operation_threat_types: [],
      listed_at: null,
      closed_at: null,
      closed_reason: null,
      safe_browsing_flagged_at: null,
      safe_browsing_checked_at: null,
    };

    mockQuery.mockResolvedValueOnce({ rows: [detail] } as any);
    mockQuery.mockResolvedValue({ rows: [], rowCount: 1 } as any);
    mockGetWebRiskClient.mockReturnValue({
      checkSubmitUriProgress: vi.fn().mockResolvedValue({
        name: "projects/1/operations/2",
        done: true,
        metadata: {
          state: 2,
          createTime: updateTime,
          updateTime,
        },
        result: {
          uri: "https://scam.example/",
          threatTypes: [2],
        },
      }),
    } as any);

    const result = await pollWebRiskFollowup({
      id: 1,
      report_submission_id: 10,
      channel: "web_risk",
      origin: "redirect_checker",
      url: "https://scam.example/",
      status: "active",
      reported_at: reportedAt,
      expires_at: new Date("2026-11-29T06:34:00Z"),
      next_check_at: reportedAt,
      check_count: 1,
      consecutive_errors: 0,
    });

    expect(result.ok).toBe(true);

    const update = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE webrisk_report_followups")
    );
    expect(update).toBeDefined();
    const params = update?.[1] as unknown[];
    expect(params[1]).toBe("SUCCEEDED");
    expect(params[2]).toBe(true);
    expect(params[8]).toEqual(["SOCIAL_ENGINEERING"]);
    expect(params[9]).toEqual(new Date("2026-11-27T06:34:46.950Z"));
  });
});
