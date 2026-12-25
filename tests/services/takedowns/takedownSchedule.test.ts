import { describe, expect, it } from "vitest";
import {
  TAKEDOWN_TIER2_INTERVAL_MS,
  TAKEDOWN_TIER3_INTERVAL_MS,
  getTakedownCheckIntervalMs,
  isDestinationDueForTakedownCheck,
} from "../../../src/services/takedowns/takedownMonitorService.js";

const MINUTE_MS = 60 * 1000;
const HOUR_MS = 60 * MINUTE_MS;
const DAY_MS = 24 * HOUR_MS;

describe("takedown monitor tiered backoff schedule", () => {
  const now = new Date("2026-12-25T00:00:00.000Z");

  it("returns expected intervals across age tiers and null at/after 7 days", () => {
    expect(getTakedownCheckIntervalMs(new Date(now.getTime() - 10 * MINUTE_MS), now)).toBe(0);
    expect(getTakedownCheckIntervalMs(new Date(now.getTime() - (24 * HOUR_MS - 1)), now)).toBe(0);
    expect(getTakedownCheckIntervalMs(new Date(now.getTime() - 24 * HOUR_MS), now)).toBe(
      TAKEDOWN_TIER2_INTERVAL_MS
    );
    expect(getTakedownCheckIntervalMs(new Date(now.getTime() - (3 * DAY_MS - 1)), now)).toBe(
      TAKEDOWN_TIER2_INTERVAL_MS
    );
    expect(getTakedownCheckIntervalMs(new Date(now.getTime() - 3 * DAY_MS), now)).toBe(
      TAKEDOWN_TIER3_INTERVAL_MS
    );
    expect(getTakedownCheckIntervalMs(new Date(now.getTime() - (7 * DAY_MS - 1)), now)).toBe(
      TAKEDOWN_TIER3_INTERVAL_MS
    );
    expect(getTakedownCheckIntervalMs(new Date(now.getTime() - 7 * DAY_MS), now)).toBeNull();
    expect(getTakedownCheckIntervalMs(new Date(now.getTime() - 10 * DAY_MS), now)).toBeNull();
  });

  it("marks destinations under 24h due regardless of lastChecked", () => {
    const lastSeen = new Date(now.getTime() - 2 * HOUR_MS);
    expect(isDestinationDueForTakedownCheck(lastSeen, new Date(now.getTime() - 30_000), now)).toBe(true);
    expect(isDestinationDueForTakedownCheck(lastSeen, null, now)).toBe(true);
  });

  it("enforces 15-minute backoff in days 1-3", () => {
    const lastSeen = new Date(now.getTime() - 36 * HOUR_MS);
    expect(isDestinationDueForTakedownCheck(lastSeen, null, now)).toBe(true);
    expect(
      isDestinationDueForTakedownCheck(lastSeen, new Date(now.getTime() - (15 * MINUTE_MS - 1000)), now)
    ).toBe(false);
    expect(
      isDestinationDueForTakedownCheck(lastSeen, new Date(now.getTime() - 15 * MINUTE_MS), now)
    ).toBe(true);
  });

  it("enforces 60-minute backoff in days 3-7", () => {
    const lastSeen = new Date(now.getTime() - 5 * DAY_MS);
    expect(isDestinationDueForTakedownCheck(lastSeen, null, now)).toBe(true);
    expect(
      isDestinationDueForTakedownCheck(lastSeen, new Date(now.getTime() - (60 * MINUTE_MS - 1000)), now)
    ).toBe(false);
    expect(
      isDestinationDueForTakedownCheck(lastSeen, new Date(now.getTime() - 60 * MINUTE_MS), now)
    ).toBe(true);
  });

  it("never marks destinations at or past 7 days as due", () => {
    const expired = new Date(now.getTime() - 7 * DAY_MS);
    expect(isDestinationDueForTakedownCheck(expired, null, now)).toBe(false);
    expect(isDestinationDueForTakedownCheck(expired, new Date(now.getTime() - 2 * DAY_MS), now)).toBe(
      false
    );
  });
});
