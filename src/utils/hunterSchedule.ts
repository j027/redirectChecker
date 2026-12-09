export interface HunterPacingConfig {
  /** IANA timezone used for peak/off-peak windows. Defaults to America/New_York. */
  timeZone?: string;
  /** ISO weekdays (1=Mon..7=Sun) treated as peak days. Defaults to [1,2,3,4,5]. */
  peakDays?: number[];
  /** Inclusive local start hour (0..23) of peak window. Defaults to 9. */
  peakStartHour?: number;
  /** Exclusive local end hour (1..24) of peak window. Defaults to 17. */
  peakEndHour?: number;
  /** Minimum delay in seconds between cycles during peak hours. Defaults to 120. */
  peakMinDelaySec?: number;
  /** Maximum delay in seconds between cycles during peak hours. Defaults to 240. */
  peakMaxDelaySec?: number;
  /** Minimum delay in seconds between cycles during off-peak hours. Defaults to 1200. */
  offPeakMinDelaySec?: number;
  /** Maximum delay in seconds between cycles during off-peak hours. Defaults to 1800. */
  offPeakMaxDelaySec?: number;
}

export interface ResolvedHunterPacingConfig {
  timeZone: string;
  peakDays: number[];
  peakStartHour: number;
  peakEndHour: number;
  peakMinDelaySec: number;
  peakMaxDelaySec: number;
  offPeakMinDelaySec: number;
  offPeakMaxDelaySec: number;
}

export type HunterPacingMode = "peak" | "off_peak";

export interface HunterPacingWindow {
  isPeak: boolean;
  mode: HunterPacingMode;
  timeZone: string;
  hour: number;
  isodow: number;
  minDelaySec: number;
  maxDelaySec: number;
}

export interface NextHunterDelay {
  delayMs: number;
  delaySec: number;
  clampedToPeakOpen: boolean;
  window: HunterPacingWindow;
}

export const DEFAULT_HUNTER_PACING: ResolvedHunterPacingConfig = {
  timeZone: "America/New_York",
  peakDays: [1, 2, 3, 4, 5],
  peakStartHour: 9,
  peakEndHour: 17,
  peakMinDelaySec: 120,
  peakMaxDelaySec: 240,
  offPeakMinDelaySec: 1200,
  offPeakMaxDelaySec: 1800,
};

const WEEKDAY_TO_ISODOW: Record<string, number> = {
  Mon: 1,
  Tue: 2,
  Wed: 3,
  Thu: 4,
  Fri: 5,
  Sat: 6,
  Sun: 7,
};

const formatterCache = new Map<string, Intl.DateTimeFormat>();

function getFormatter(timeZone: string): Intl.DateTimeFormat {
  let formatter = formatterCache.get(timeZone);
  if (!formatter) {
    formatter = new Intl.DateTimeFormat("en-US", {
      timeZone,
      weekday: "short",
      hour: "2-digit",
      hourCycle: "h23",
    });
    formatterCache.set(timeZone, formatter);
  }
  return formatter;
}

export function validateHunterPacingConfig(config: HunterPacingConfig): void {
  if (config.timeZone !== undefined) {
    if (typeof config.timeZone !== "string" || config.timeZone.trim() === "") {
      throw new Error("config.json hunterPacing.timeZone must be a non-empty IANA timezone string.");
    }
    try {
      new Intl.DateTimeFormat("en-US", { timeZone: config.timeZone });
    } catch {
      throw new Error(`config.json hunterPacing.timeZone "${config.timeZone}" is not a valid IANA timezone.`);
    }
  }

  if (config.peakDays !== undefined) {
    if (
      !Array.isArray(config.peakDays) ||
      config.peakDays.some((day) => !Number.isInteger(day) || day < 1 || day > 7)
    ) {
      throw new Error("config.json hunterPacing.peakDays must be an array of ISO weekdays (1..7).");
    }
  }

  const startHour = config.peakStartHour ?? DEFAULT_HUNTER_PACING.peakStartHour;
  const endHour = config.peakEndHour ?? DEFAULT_HUNTER_PACING.peakEndHour;

  if (!Number.isInteger(startHour) || startHour < 0 || startHour > 23) {
    throw new Error("config.json hunterPacing.peakStartHour must be an integer between 0 and 23.");
  }
  if (!Number.isInteger(endHour) || endHour < 1 || endHour > 24) {
    throw new Error("config.json hunterPacing.peakEndHour must be an integer between 1 and 24.");
  }
  if (startHour >= endHour) {
    throw new Error("config.json hunterPacing.peakStartHour must be less than peakEndHour.");
  }

  const peakMin = config.peakMinDelaySec ?? DEFAULT_HUNTER_PACING.peakMinDelaySec;
  const peakMax = config.peakMaxDelaySec ?? DEFAULT_HUNTER_PACING.peakMaxDelaySec;
  if (typeof peakMin !== "number" || !Number.isFinite(peakMin) || peakMin <= 0) {
    throw new Error("config.json hunterPacing.peakMinDelaySec must be a positive number.");
  }
  if (typeof peakMax !== "number" || !Number.isFinite(peakMax) || peakMax < peakMin) {
    throw new Error("config.json hunterPacing.peakMaxDelaySec must be a number >= peakMinDelaySec.");
  }

  const offPeakMin = config.offPeakMinDelaySec ?? DEFAULT_HUNTER_PACING.offPeakMinDelaySec;
  const offPeakMax = config.offPeakMaxDelaySec ?? DEFAULT_HUNTER_PACING.offPeakMaxDelaySec;
  if (typeof offPeakMin !== "number" || !Number.isFinite(offPeakMin) || offPeakMin <= 0) {
    throw new Error("config.json hunterPacing.offPeakMinDelaySec must be a positive number.");
  }
  if (typeof offPeakMax !== "number" || !Number.isFinite(offPeakMax) || offPeakMax < offPeakMin) {
    throw new Error("config.json hunterPacing.offPeakMaxDelaySec must be a number >= offPeakMinDelaySec.");
  }
}

export function resolveHunterPacingConfig(
  config?: HunterPacingConfig
): ResolvedHunterPacingConfig {
  return {
    timeZone: config?.timeZone ?? DEFAULT_HUNTER_PACING.timeZone,
    peakDays: config?.peakDays
      ? Array.from(new Set(config.peakDays)).sort((a, b) => a - b)
      : [...DEFAULT_HUNTER_PACING.peakDays],
    peakStartHour: config?.peakStartHour ?? DEFAULT_HUNTER_PACING.peakStartHour,
    peakEndHour: config?.peakEndHour ?? DEFAULT_HUNTER_PACING.peakEndHour,
    peakMinDelaySec: config?.peakMinDelaySec ?? DEFAULT_HUNTER_PACING.peakMinDelaySec,
    peakMaxDelaySec: config?.peakMaxDelaySec ?? DEFAULT_HUNTER_PACING.peakMaxDelaySec,
    offPeakMinDelaySec: config?.offPeakMinDelaySec ?? DEFAULT_HUNTER_PACING.offPeakMinDelaySec,
    offPeakMaxDelaySec: config?.offPeakMaxDelaySec ?? DEFAULT_HUNTER_PACING.offPeakMaxDelaySec,
  };
}

function getLocalWeekdayAndHour(
  now: Date,
  timeZone: string
): { isodow: number; hour: number } {
  const parts = getFormatter(timeZone).formatToParts(now);
  const weekday = parts.find((part) => part.type === "weekday")?.value ?? "Mon";
  const rawHour = Number(parts.find((part) => part.type === "hour")?.value ?? "0");
  const hour = Number.isFinite(rawHour) ? rawHour % 24 : 0;
  const isodow = WEEKDAY_TO_ISODOW[weekday] ?? 1;
  return { isodow, hour };
}

export function getHunterPacingWindow(
  config?: HunterPacingConfig,
  now: Date = new Date()
): HunterPacingWindow {
  const resolved = resolveHunterPacingConfig(config);
  const { isodow, hour } = getLocalWeekdayAndHour(now, resolved.timeZone);
  const isPeak =
    resolved.peakDays.includes(isodow) &&
    hour >= resolved.peakStartHour &&
    hour < resolved.peakEndHour;

  return {
    isPeak,
    mode: isPeak ? "peak" : "off_peak",
    timeZone: resolved.timeZone,
    hour,
    isodow,
    minDelaySec: isPeak ? resolved.peakMinDelaySec : resolved.offPeakMinDelaySec,
    maxDelaySec: isPeak ? resolved.peakMaxDelaySec : resolved.offPeakMaxDelaySec,
  };
}

function clampUnitRandom(value: number): number {
  if (!Number.isFinite(value)) return 0;
  if (value < 0) return 0;
  if (value >= 1) return 0.999999999;
  return value;
}

/**
 * Computes the next randomized inter-cycle delay for the ad hunter.
 *
 * When currently in off-peak and the chosen delay would sleep past the opening
 * of a peak window, the delay is clamped to the peak opening plus a small
 * jitter (0..min(120, peakMinDelaySec) seconds) so peak hours start promptly.
 */
export function computeNextHunterDelay(
  config?: HunterPacingConfig,
  now: Date = new Date(),
  random: () => number = Math.random
): NextHunterDelay {
  const resolved = resolveHunterPacingConfig(config);
  const window = getHunterPacingWindow(resolved, now);
  const span = Math.max(0, window.maxDelaySec - window.minDelaySec);
  let delaySec = Math.round(window.minDelaySec + clampUnitRandom(random()) * span);
  let clampedToPeakOpen = false;

  if (!window.isPeak && delaySec > 0) {
    const candidate = new Date(now.getTime() + delaySec * 1000);
    if (getHunterPacingWindow(resolved, candidate).isPeak) {
      // Binary search for the first second where the peak window opens.
      let lo = 1;
      let hi = delaySec;
      while (lo < hi) {
        const mid = Math.floor((lo + hi) / 2);
        const probe = new Date(now.getTime() + mid * 1000);
        if (getHunterPacingWindow(resolved, probe).isPeak) {
          hi = mid;
        } else {
          lo = mid + 1;
        }
      }

      const maxOpenJitterSec = Math.min(120, Math.round(resolved.peakMinDelaySec));
      const openJitterSec = Math.floor(clampUnitRandom(random()) * (maxOpenJitterSec + 1));
      const clampedSec = Math.min(delaySec, lo + openJitterSec);
      if (clampedSec < delaySec) {
        delaySec = clampedSec;
        clampedToPeakOpen = true;
      }
    }
  }

  return {
    delayMs: delaySec * 1000,
    delaySec,
    clampedToPeakOpen,
    window,
  };
}
