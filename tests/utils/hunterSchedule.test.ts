import { describe, expect, it } from "vitest";
import {
  computeNextHunterDelay,
  DEFAULT_HUNTER_PACING,
  DEFAULT_REDIRECT_PACING,
  getHunterPacingWindow,
  isPopunderHunter,
  POPUNDER_HUNTERS,
  selectCycleHunters,
  validateHunterPacingConfig,
} from "../../src/utils/hunterSchedule.js";

describe("hunterSchedule", () => {
  describe("getHunterPacingWindow", () => {
    it("identifies weekday peak hours in ET (EST)", () => {
      // Tue 2026-12-08 09:00:00 EST = 14:00:00Z -> peak
      const peakStart = getHunterPacingWindow(
        undefined,
        new Date("2026-12-08T14:00:00Z")
      );
      expect(peakStart.isPeak).toBe(true);
      expect(peakStart.mode).toBe("peak");
      expect(peakStart.hour).toBe(9);
      expect(peakStart.isodow).toBe(2);
      expect(peakStart.minDelaySec).toBe(DEFAULT_HUNTER_PACING.peakMinDelaySec);
      expect(peakStart.maxDelaySec).toBe(DEFAULT_HUNTER_PACING.peakMaxDelaySec);

      // Tue 2026-12-08 16:59:59 EST = 21:59:59Z -> still peak
      const peakEndMinusOne = getHunterPacingWindow(
        undefined,
        new Date("2026-12-08T21:59:59Z")
      );
      expect(peakEndMinusOne.isPeak).toBe(true);
      expect(peakEndMinusOne.hour).toBe(16);

      // Tue 2026-12-08 17:00:00 EST = 22:00:00Z -> off-peak
      const afterPeak = getHunterPacingWindow(
        undefined,
        new Date("2026-12-08T22:00:00Z")
      );
      expect(afterPeak.isPeak).toBe(false);
      expect(afterPeak.mode).toBe("off_peak");
      expect(afterPeak.hour).toBe(17);

      // Tue 2026-12-08 08:59:59 EST = 13:59:59Z -> off-peak
      const beforePeak = getHunterPacingWindow(
        undefined,
        new Date("2026-12-08T13:59:59Z")
      );
      expect(beforePeak.isPeak).toBe(false);
      expect(beforePeak.hour).toBe(8);
    });

    it("handles EDT (DST) correctly", () => {
      // Wed 2026-07-15 09:00:00 EDT = 13:00:00Z -> peak
      const edtPeak = getHunterPacingWindow(
        undefined,
        new Date("2026-07-15T13:00:00Z")
      );
      expect(edtPeak.isPeak).toBe(true);
      expect(edtPeak.hour).toBe(9);

      // Wed 2026-07-15 08:59:00 EDT = 12:59:00Z -> off-peak
      const edtOffPeak = getHunterPacingWindow(
        undefined,
        new Date("2026-07-15T12:59:00Z")
      );
      expect(edtOffPeak.isPeak).toBe(false);
      expect(edtOffPeak.hour).toBe(8);
    });

    it("treats weekends as off-peak even during 9am-5pm ET", () => {
      // Sat 2026-12-12 12:00:00 EST = 17:00:00Z
      const saturdayNoon = getHunterPacingWindow(
        undefined,
        new Date("2026-12-12T17:00:00Z")
      );
      expect(saturdayNoon.isPeak).toBe(false);
      expect(saturdayNoon.isodow).toBe(6);

      // Sun 2026-12-13 12:00:00 EST = 17:00:00Z
      const sundayNoon = getHunterPacingWindow(
        undefined,
        new Date("2026-12-13T17:00:00Z")
      );
      expect(sundayNoon.isPeak).toBe(false);
      expect(sundayNoon.isodow).toBe(7);
    });
  });

  describe("computeNextHunterDelay", () => {
    it("samples peak delays within [peakMinDelaySec, peakMaxDelaySec]", () => {
      const peakNow = new Date("2026-12-08T15:00:00Z"); // 10:00 EST Tue
      const low = computeNextHunterDelay(undefined, peakNow, () => 0);
      const high = computeNextHunterDelay(undefined, peakNow, () => 0.9999);

      expect(low.window.mode).toBe("peak");
      expect(low.delaySec).toBe(120);
      expect(low.delayMs).toBe(120_000);
      expect(low.clampedToPeakOpen).toBe(false);

      expect(high.delaySec).toBe(240);
      expect(high.delayMs).toBe(240_000);
    });

    it("samples off-peak delays within [offPeakMinDelaySec, offPeakMaxDelaySec]", () => {
      const offPeakNow = new Date("2026-12-08T05:00:00Z"); // 00:00 EST Tue
      const low = computeNextHunterDelay(undefined, offPeakNow, () => 0);
      const high = computeNextHunterDelay(undefined, offPeakNow, () => 0.9999);

      expect(low.window.mode).toBe("off_peak");
      expect(low.delaySec).toBe(1200);
      expect(low.clampedToPeakOpen).toBe(false);

      expect(high.delaySec).toBe(1800);
      expect(high.clampedToPeakOpen).toBe(false);
    });

    it("clamps an off-peak sleep that would overshoot the peak opening", () => {
      // Tue 2026-12-08 08:50:00 EST = 13:50:00Z (600s before 09:00 EST peak open)
      const beforeOpen = new Date("2026-12-08T13:50:00Z");

      // First random() -> base delay 1800s (09:20 EST); second random() -> 0s open jitter
      let calls = 0;
      const result = computeNextHunterDelay(undefined, beforeOpen, () => {
        calls += 1;
        return calls === 1 ? 0.9999 : 0;
      });

      expect(result.window.mode).toBe("off_peak");
      expect(result.clampedToPeakOpen).toBe(true);
      expect(result.delaySec).toBe(600);
      expect(result.delayMs).toBe(600_000);
    });
  });

  describe("validateHunterPacingConfig", () => {
    it("accepts valid custom configuration", () => {
      expect(() =>
        validateHunterPacingConfig({
          timeZone: "America/Chicago",
          peakDays: [1, 2, 3, 4, 5],
          peakStartHour: 8,
          peakEndHour: 18,
          peakMinDelaySec: 90,
          peakMaxDelaySec: 180,
          offPeakMinDelaySec: 900,
          offPeakMaxDelaySec: 1800,
        })
      ).not.toThrow();
    });

    it("rejects invalid timezone, hours, days, and inverted delay bounds", () => {
      expect(() =>
        validateHunterPacingConfig({ timeZone: "Mars/Olympus" })
      ).toThrow(/IANA timezone/);
      expect(() =>
        validateHunterPacingConfig({ peakDays: [0, 8] })
      ).toThrow(/peakDays/);
      expect(() =>
        validateHunterPacingConfig({ peakStartHour: 17, peakEndHour: 9 })
      ).toThrow(/peakStartHour/);
      expect(() =>
        validateHunterPacingConfig({ peakMinDelaySec: 300, peakMaxDelaySec: 120 })
      ).toThrow(/peakMaxDelaySec/);
      expect(() =>
        validateHunterPacingConfig({ offPeakMinDelaySec: 0 })
      ).toThrow(/offPeakMinDelaySec/);
      expect(() =>
        validateHunterPacingConfig(
          { peakStartHour: 21 },
          "redirectPacing",
          DEFAULT_REDIRECT_PACING
        )
      ).toThrow(/redirectPacing\.peakStartHour/);
    });
  });

  describe("DEFAULT_REDIRECT_PACING", () => {
    it("covers 8am-8pm ET on weekdays and treats nights/weekends as off-peak", () => {
      // Tue 2026-12-08 07:59:59 EST = 12:59:59Z -> off-peak
      expect(
        getHunterPacingWindow(
          undefined,
          new Date("2026-12-08T12:59:59Z"),
          DEFAULT_REDIRECT_PACING
        ).isPeak
      ).toBe(false);

      // Tue 2026-12-08 08:00:00 EST = 13:00:00Z -> peak
      const open = getHunterPacingWindow(
        undefined,
        new Date("2026-12-08T13:00:00Z"),
        DEFAULT_REDIRECT_PACING
      );
      expect(open.isPeak).toBe(true);
      expect(open.minDelaySec).toBe(60);
      expect(open.maxDelaySec).toBe(90);

      // Tue 2026-12-08 19:59:59 EST = 2026-12-09T00:59:59Z -> peak
      expect(
        getHunterPacingWindow(
          undefined,
          new Date("2026-12-09T00:59:59Z"),
          DEFAULT_REDIRECT_PACING
        ).isPeak
      ).toBe(true);

      // Tue 2026-12-08 20:00:00 EST = 2026-12-09T01:00:00Z -> off-peak
      expect(
        getHunterPacingWindow(
          undefined,
          new Date("2026-12-09T01:00:00Z"),
          DEFAULT_REDIRECT_PACING
        ).isPeak
      ).toBe(false);

      // Sat 2026-12-12 12:00:00 EST -> off-peak
      expect(
        getHunterPacingWindow(
          undefined,
          new Date("2026-12-12T17:00:00Z"),
          DEFAULT_REDIRECT_PACING
        ).isPeak
      ).toBe(false);
    });

    it("samples 60-90s peak, 25-35m off-peak, and clamps before 8am ET peak open", () => {
      const peak = computeNextHunterDelay(
        undefined,
        new Date("2026-12-08T13:30:00Z"), // 08:30 EST Tue
        () => 0.9999,
        DEFAULT_REDIRECT_PACING
      );
      expect(peak.window.mode).toBe("peak");
      expect(peak.delaySec).toBe(90);

      const offPeak = computeNextHunterDelay(
        undefined,
        new Date("2026-12-08T05:00:00Z"), // 00:00 EST Tue
        () => 0,
        DEFAULT_REDIRECT_PACING
      );
      expect(offPeak.window.mode).toBe("off_peak");
      expect(offPeak.delaySec).toBe(1500);

      // Tue 07:45 EST = 12:45Z (900s before 08:00 EST open); base 2100s clamps to 900s + 0 jitter
      let calls = 0;
      const clamped = computeNextHunterDelay(
        undefined,
        new Date("2026-12-08T12:45:00Z"),
        () => {
          calls += 1;
          return calls === 1 ? 0.9999 : 0;
        },
        DEFAULT_REDIRECT_PACING
      );
      expect(clamped.clampedToPeakOpen).toBe(true);
      expect(clamped.delaySec).toBe(900);
    });
  });

  describe("selectCycleHunters (rotating shared popunder slot)", () => {
    const ordered = [
      { hunterName: "search" },
      { hunterName: "typosquat" },
      { hunterName: "pornhub" },
      { hunterName: "adspyglass" },
      { hunterName: "exoclick" },
      { hunterName: "trafficstars" },
      { hunterName: "clickadilla" },
      { hunterName: "hilltopads" },
      { hunterName: "adsense" },
      { hunterName: "taboola" },
    ];

    it("identifies popunder hunters consistently", () => {
      expect(POPUNDER_HUNTERS).toEqual([
        "adspyglass",
        "exoclick",
        "trafficstars",
        "clickadilla",
        "hilltopads",
      ]);
      expect(isPopunderHunter("adspyglass")).toBe(true);
      expect(isPopunderHunter("exoclick")).toBe(true);
      expect(isPopunderHunter("trafficstars")).toBe(true);
      expect(isPopunderHunter("clickadilla")).toBe(true);
      expect(isPopunderHunter("hilltopads")).toBe(true);
      expect(isPopunderHunter("typosquat")).toBe(false);
      expect(isPopunderHunter("taboola")).toBe(false);
    });

    it("returns only non-popunder hunters when no popunder hunter is enabled", () => {
      const result = selectCycleHunters(ordered, ["typosquat", "taboola"], 0);
      expect(result.hunters.map((h) => h.hunterName)).toEqual([
        "typosquat",
        "taboola",
      ]);
      expect(result.selectedPopunder).toBeNull();
      expect(result.enabledPopunderHunters).toEqual([]);
      expect(result.nextPopunderRotationIndex).toBe(0);
    });

    it("runs the single enabled popunder hunter every cycle in its slot", () => {
      const enabled = ["typosquat", "exoclick", "taboola"];
      const c1 = selectCycleHunters(ordered, enabled, 0);
      const c2 = selectCycleHunters(ordered, enabled, c1.nextPopunderRotationIndex);

      expect(c1.hunters.map((h) => h.hunterName)).toEqual([
        "typosquat",
        "exoclick",
        "taboola",
      ]);
      expect(c1.selectedPopunder).toBe("exoclick");
      expect(c1.nextPopunderRotationIndex).toBe(0);
      expect(c2.hunters.map((h) => h.hunterName)).toEqual([
        "typosquat",
        "exoclick",
        "taboola",
      ]);
    });

    it("rotates round-robin across 3 enabled popunder hunters in a single shared slot", () => {
      const enabled = [
        "typosquat",
        "adspyglass",
        "exoclick",
        "trafficstars",
        "taboola",
      ];

      let cursor = 0;
      const picked: Array<string | null> = [];
      const schedules: string[][] = [];

      for (let i = 0; i < 4; i++) {
        const res = selectCycleHunters(ordered, enabled, cursor);
        picked.push(res.selectedPopunder);
        schedules.push(res.hunters.map((h) => h.hunterName));
        cursor = res.nextPopunderRotationIndex;
      }

      expect(picked).toEqual([
        "adspyglass",
        "exoclick",
        "trafficstars",
        "adspyglass",
      ]);
      expect(schedules).toEqual([
        ["typosquat", "adspyglass", "taboola"],
        ["typosquat", "exoclick", "taboola"],
        ["typosquat", "trafficstars", "taboola"],
        ["typosquat", "adspyglass", "taboola"],
      ]);
    });

    it("alternates cleanly when 2 popunder hunters are enabled", () => {
      const enabled = ["typosquat", "adspyglass", "trafficstars", "adsense"];
      const c1 = selectCycleHunters(ordered, enabled, 0);
      const c2 = selectCycleHunters(ordered, enabled, c1.nextPopunderRotationIndex);
      const c3 = selectCycleHunters(ordered, enabled, c2.nextPopunderRotationIndex);

      expect(c1.hunters.map((h) => h.hunterName)).toEqual([
        "typosquat",
        "adspyglass",
        "adsense",
      ]);
      expect(c2.hunters.map((h) => h.hunterName)).toEqual([
        "typosquat",
        "trafficstars",
        "adsense",
      ]);
      expect(c3.hunters.map((h) => h.hunterName)).toEqual([
        "typosquat",
        "adspyglass",
        "adsense",
      ]);
    });
  });
});
