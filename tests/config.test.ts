import { describe, expect, it } from "vitest";
import {
  DEFAULT_WEBPUSH_CONFIG,
  HUNTER_NAMES,
  isHunterEnabled,
  resolveWebPushConfig,
  validateWebPushConfig,
  type Config,
} from "../src/config.js";

describe("webpush config", () => {
  it("registers webpush in HUNTER_NAMES as opt-in by default", () => {
    expect(HUNTER_NAMES).toContain("webpush");

    const minimalConfig = {} as Config;
    expect(isHunterEnabled(minimalConfig, "webpush")).toBe(false);
    expect(
      isHunterEnabled({ hunters: { webpush: true } } as Config, "webpush")
    ).toBe(true);
    expect(
      isHunterEnabled({ hunters: { webpush: false } } as Config, "webpush")
    ).toBe(false);
  });

  it("resolves default WebPush settings when omitted", () => {
    expect(resolveWebPushConfig(undefined)).toEqual(DEFAULT_WEBPUSH_CONFIG);
    expect(
      resolveWebPushConfig({
        profileDir: "  data/custom-profile  ",
        maxSubscriptions: 30,
        offPeakProcess: true,
      })
    ).toEqual({
      profileDir: "data/custom-profile",
      maxSubscriptions: 30,
      maxClicksPerCycle: 3,
      maxNotificationAgeMin: 60,
      offPeakProcess: true,
    });
  });

  it("validates webpush config bounds", () => {
    expect(() =>
      validateWebPushConfig({
        profileDir: "data/webpush-profile",
        maxSubscriptions: 50,
        maxClicksPerCycle: 3,
        maxNotificationAgeMin: 60,
        offPeakProcess: false,
      })
    ).not.toThrow();

    expect(() => validateWebPushConfig(null)).toThrow(/must be an object/);
    expect(() => validateWebPushConfig({ profileDir: "   " })).toThrow(
      /profileDir/
    );
    expect(() => validateWebPushConfig({ maxSubscriptions: 0 })).toThrow(
      /maxSubscriptions/
    );
    expect(() => validateWebPushConfig({ maxSubscriptions: 501 })).toThrow(
      /maxSubscriptions/
    );
    expect(() => validateWebPushConfig({ maxClicksPerCycle: 0 })).toThrow(
      /maxClicksPerCycle/
    );
    expect(() => validateWebPushConfig({ maxClicksPerCycle: 26 })).toThrow(
      /maxClicksPerCycle/
    );
    expect(() => validateWebPushConfig({ maxNotificationAgeMin: 0 })).toThrow(
      /maxNotificationAgeMin/
    );
    expect(() =>
      validateWebPushConfig({ maxNotificationAgeMin: 1441 })
    ).toThrow(/maxNotificationAgeMin/);
    expect(() =>
      validateWebPushConfig({ offPeakProcess: "yes" as unknown as boolean })
    ).toThrow(/offPeakProcess/);
  });
});
