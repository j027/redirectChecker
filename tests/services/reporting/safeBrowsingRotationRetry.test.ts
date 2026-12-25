import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
  },
}));

import pool from "../../../src/dbPool.js";
import {
  BrowserReportService,
  type SafeBrowsingReportStatus,
} from "../../../src/services/reporting/browserReportService.js";

const mockQuery = vi.mocked(pool.query);

function flush(ms: number = 25): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

describe("BrowserReportService rotation-aware Safe Browsing retries", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    let nextId = 500;
    mockQuery.mockImplementation((async (sql: unknown) => {
      const text = String(sql);
      if (text.includes("INSERT INTO report_submissions")) {
        return { rows: [{ id: String(nextId++) }] };
      }
      return { rowCount: 1, rows: [] };
    }) as any);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("waits for resume({ rotated: true }), ignores rotated:false, resets context, and does not deadlock pauseForRotation", async () => {
    let attempts = 0;
    const runFn = vi.fn(async (): Promise<SafeBrowsingReportStatus> => {
      attempts++;
      return attempts === 1 ? "rejected" : "success";
    });

    const service = new BrowserReportService({
      rotationWaitTimeoutMs: 60_000,
      retryBaseDelayMs: 10,
      runSafeBrowsingReportFn: runFn,
    });

    const closeCtx = vi.fn(async () => {});
    (service as any).safeBrowsingContext = { close: closeCtx };

    await service.enqueueSafeBrowsingReport("https://scam.example/a", "details");
    await flush();
    expect(runFn).toHaveBeenCalledTimes(1);

    // pauseForRotation must resolve immediately while a retry is parked (no deadlock)
    const pauseStart = Date.now();
    await service.pauseForRotation(5_000);
    expect(Date.now() - pauseStart).toBeLessThan(100);

    // Failed/skipped rotation must NOT wake the rejected retry or close context
    service.resume({ rotated: false });
    await flush();
    expect(runFn).toHaveBeenCalledTimes(1);
    expect(closeCtx).not.toHaveBeenCalled();

    // Real rotation closes stale context and wakes retry immediately
    await service.pauseForRotation(5_000);
    service.resume({ rotated: true });
    await flush();

    expect(closeCtx).toHaveBeenCalledTimes(1);
    expect((service as any).safeBrowsingContext).toBeNull();
    expect(runFn).toHaveBeenCalledTimes(2);

    const successUpdate = mockQuery.mock.calls.find(
      ([sql, params]) =>
        String(sql).includes("UPDATE report_submissions") &&
        Array.isArray(params) &&
        params[1] === "success"
    );
    expect(successUpdate).toBeDefined();
    expect(JSON.parse(String(successUpdate![1][8]))).toMatchObject({ attempts: 2 });

    await service.close();
  });

  it("retries promptly if a proxy rotation already completed during an in-flight rejected attempt", async () => {
    let releaseAttempt1!: () => void;
    const attempt1Gate = new Promise<void>((resolve) => {
      releaseAttempt1 = resolve;
    });

    let attempts = 0;
    const runFn = vi.fn(async (): Promise<SafeBrowsingReportStatus> => {
      attempts++;
      if (attempts === 1) {
        await attempt1Gate;
        return "rejected";
      }
      return "success";
    });

    const service = new BrowserReportService({
      rotationWaitTimeoutMs: 60_000,
      postRotationSettleMs: 15,
      runSafeBrowsingReportFn: runFn,
    });

    await service.enqueueSafeBrowsingReport("https://scam.example/mid", "details");
    await flush();
    expect(runFn).toHaveBeenCalledTimes(1);

    // Simulate a rotation completing before attempt 1 returns "rejected"
    service.resume({ rotated: true });
    releaseAttempt1();
    await flush(60);

    expect(runFn).toHaveBeenCalledTimes(2);
    await service.close();
  });

  it("falls back after rotationWaitTimeoutMs when no rotation arrives", async () => {
    let attempts = 0;
    const runFn = vi.fn(async (): Promise<SafeBrowsingReportStatus> => {
      attempts++;
      return attempts === 1 ? "rejected" : "success";
    });

    const service = new BrowserReportService({
      rotationWaitTimeoutMs: 40,
      runSafeBrowsingReportFn: runFn,
    });

    await service.enqueueSafeBrowsingReport("https://scam.example/fallback", "details");
    await flush(15);
    expect(runFn).toHaveBeenCalledTimes(1);

    await flush(60);
    expect(runFn).toHaveBeenCalledTimes(2);

    await service.close();
  });

  it("uses timed backoff for ordinary errors without waiting for rotation", async () => {
    let attempts = 0;
    const runFn = vi.fn(async (): Promise<SafeBrowsingReportStatus> => {
      attempts++;
      return attempts === 1 ? "error" : "success";
    });

    const service = new BrowserReportService({
      rotationWaitTimeoutMs: 60_000,
      retryBaseDelayMs: 25,
      runSafeBrowsingReportFn: runFn,
    });

    await service.enqueueSafeBrowsingReport("https://scam.example/err", "details");
    await flush(10);
    expect(runFn).toHaveBeenCalledTimes(1);

    await flush(50);
    expect(runFn).toHaveBeenCalledTimes(2);

    await service.close();
  });

  it("cancels parked rotation-waiting retries on close() and marks them abandoned", async () => {
    const runFn = vi.fn(async (): Promise<SafeBrowsingReportStatus> => "rejected");

    const service = new BrowserReportService({
      rotationWaitTimeoutMs: 60_000,
      runSafeBrowsingReportFn: runFn,
    });

    await service.enqueueSafeBrowsingReport("https://scam.example/shutdown", "details");
    await flush();
    expect(runFn).toHaveBeenCalledTimes(1);

    const closeStart = Date.now();
    await service.close();
    expect(Date.now() - closeStart).toBeLessThan(200);

    const abandonedUpdate = mockQuery.mock.calls.find(
      ([sql, params]) =>
        String(sql).includes("UPDATE report_submissions") &&
        Array.isArray(params) &&
        params[1] === "abandoned"
    );
    expect(abandonedUpdate).toBeDefined();
    expect(JSON.parse(String(abandonedUpdate![1][8]))).toMatchObject({
      attempts: 1,
      reason: "shutdown",
    });

    // Subsequent rotation must not fire a retry after close()
    service.resume({ rotated: true });
    await flush();
    expect(runFn).toHaveBeenCalledTimes(1);
  });
});
