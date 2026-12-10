import { describe, expect, it } from "vitest";
import {
  formatPacingStatus,
  formatPoolSummary,
  formatTopSubnets,
  formatTyposquatYield,
} from "../../src/commands/proxy.js";

describe("proxy command formatting", () => {
  it("formats pool health summary with reuse and /24 saturation", () => {
    const out = formatPoolSummary({
      days: 7,
      checks: 3500,
      uniqueIps: 1280,
      uniqueSlash24s: 10,
      rotations: 3510,
      errors: 12,
    });

    expect(out).toContain("Checks: **3,500** (500.0/day)");
    expect(out).toContain("Unique IPs: **1,280** across **10** `/24`s");
    expect(out).toContain("Reuse: **2.73** checks/IP · `/24` fill: **50.0%**");
    expect(out).toContain("Rotations: **3,510** · Errors: **12**");
  });

  it("handles zero-check pools cleanly without dividing by zero", () => {
    const out = formatPoolSummary({
      days: 1,
      checks: 0,
      uniqueIps: 0,
      uniqueSlash24s: 0,
      rotations: 0,
      errors: 0,
    });

    expect(out).toContain("Checks: **0** (0.0/day)");
    expect(out).not.toContain("NaN");
    expect(out).not.toContain("Reuse:");
  });

  it("formats top /24 subnets and empty state", () => {
    expect(formatTopSubnets([])).toContain("No IPv4 `/24` observations");

    const out = formatTopSubnets([
      { subnet: "172.58.241.0/24", checks: 4560, uniqueIps: 256 },
      { subnet: "107.77.200.0/24", checks: 42, uniqueIps: 38 },
    ]);
    expect(out).toContain("`172.58.241.0/24` — 4,560 checks (256/256 IPs)");
    expect(out).toContain("`107.77.200.0/24` — 42 checks (38/256 IPs)");
  });

  it("formats typosquat scam yield", () => {
    expect(formatTyposquatYield({ total: 0, scams: 0 })).toContain(
      "No typosquat checks"
    );
    expect(formatTyposquatYield({ total: 200, scams: 7 })).toBe(
      "**7** scams / 200 checks (**3.50%**)"
    );
  });

  it("formats peak, off-peak, active, and stopped pacing states", () => {
    const peakScheduled = formatPacingStatus({
      running: true,
      mode: "peak",
      timeZone: "America/New_York",
      minDelaySec: 120,
      maxDelaySec: 240,
      lastDelaySec: 180,
      nextRunAt: new Date("2026-12-08T15:00:00Z"),
    });
    expect(peakScheduled).toContain("**Peak** (2–4m delay)");
    expect(peakScheduled).toContain("<t:1796742000:R>");

    const offPeakStopped = formatPacingStatus({
      running: false,
      mode: "off_peak",
      timeZone: "America/New_York",
      minDelaySec: 1200,
      maxDelaySec: 1800,
      lastDelaySec: null,
      nextRunAt: null,
    });
    expect(offPeakStopped).toBe("**Off-peak** (20–30m delay) · Hunter stopped");

    const redirectStopped = formatPacingStatus(
      {
        running: false,
        mode: "peak",
        timeZone: "America/New_York",
        minDelaySec: 60,
        maxDelaySec: 90,
        lastDelaySec: null,
        nextRunAt: null,
      },
      "Redirect checker"
    );
    expect(redirectStopped).toBe("**Peak** (1–1.5m delay) · Redirect checker stopped");
  });
});
