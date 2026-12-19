import { beforeEach, describe, expect, it, vi } from "vitest";

const mockProcessAd = vi.fn();
const mockReadConfig = vi.fn();
const mockGetTyposquatPool = vi.fn();
const mockGetTyposquatRunContext = vi.fn();
const mockLogHunterEvent = vi.fn();

vi.mock("../../../src/services/hunters/hunterService.js", () => ({
  hunterService: {
    processAd: (...args: unknown[]) => mockProcessAd(...args),
    findExistingDestination: vi.fn(),
    findCloakerCandidate: vi.fn(),
    pgArray: vi.fn((arr: string[]) => arr),
  },
}));

vi.mock("../../../src/config.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../../src/config.js")>();
  return {
    ...actual,
    readConfig: (...args: unknown[]) => mockReadConfig(...args),
  };
});

vi.mock("../../../src/services/hunters/typosquatPoolService.js", async (importOriginal) => {
  const actual = await importOriginal<
    typeof import("../../../src/services/hunters/typosquatPoolService.js")
  >();
  return {
    ...actual,
    getTyposquatPool: (...args: unknown[]) => mockGetTyposquatPool(...args),
    getTyposquatRunContext: (...args: unknown[]) =>
      mockGetTyposquatRunContext(...args),
  };
});

vi.mock("../../../src/services/logging/hunterEventLogger.js", () => ({
  logHunterEvent: (...args: unknown[]) => mockLogHunterEvent(...args),
}));

import { TyposquatHunter } from "../../../src/services/hunters/typosquatHunter.js";

function makeHunter(domains: string[]): TyposquatHunter {
  const hunter = new TyposquatHunter();
  (hunter as unknown as { typosquatDomains: string[] }).typosquatDomains = domains;
  return hunter;
}

describe("TyposquatHunter batched sequential execution", () => {
  beforeEach(() => {
    mockProcessAd.mockReset();
    mockReadConfig.mockReset();
    mockGetTyposquatPool.mockReset();
    mockGetTyposquatRunContext.mockReset();
    mockLogHunterEvent.mockReset();

    mockReadConfig.mockResolvedValue({
      typosquat: {
        peakBatchSize: 3,
        offPeakBatchSize: 2,
        minStaggerSec: 0,
        maxStaggerSec: 0,
      },
    });
    mockGetTyposquatRunContext.mockReturnValue({
      isPeak: true,
      hourEt: 11,
      isodow: 2,
    });
    mockLogHunterEvent.mockResolvedValue(undefined);
  });

  it("runs selected domains sequentially and isolates per-domain errors", async () => {
    const domains = ["one.example", "two.example", "three.example"];
    mockGetTyposquatPool.mockResolvedValue(
      domains.map((domain, idx) => ({
        domain,
        tier: "normal",
        stats: {
          offpeakRows: 10,
          distinctFinalParents: 20,
          distinctFinalHosts: 25,
          meanDistinctHosts: 5,
          maxFanIn: 2,
          pctShortPaths: 0,
          pctTrackerPaths: 0,
          recentScams: 0,
          recentErrors: 0,
          recentCycles: 5,
          lastSeen: null,
          primaryGatewayParent: `gw-${idx}.example`,
        },
      }))
    );

    const callOrder: string[] = [];
    let inFlight = 0;
    let maxConcurrency = 0;

    mockProcessAd.mockImplementation(async (url: string) => {
      inFlight++;
      maxConcurrency = Math.max(maxConcurrency, inFlight);
      callOrder.push(url);
      await Promise.resolve();
      inFlight--;

      if (callOrder.length === 1) {
        return null; // failure on first domain should not stop the rest
      }
      return {
        screenshot: Buffer.from(""),
        html: "<html></html>",
        redirectionPath: [url], // <= 1 hop -> skipped cleanly without DB/AI
        signals: {},
      };
    });

    const hunter = makeHunter(domains);
    const result = await hunter.huntTyposquat();

    expect(maxConcurrency).toBe(1);
    expect(callOrder).toHaveLength(3);
    expect(new Set(callOrder).size).toBe(3);
    expect(result).toEqual({
      checked: 3,
      planned: 3,
      scamsFound: 0,
      errors: 1,
      stoppedEarlyReason: null,
    });
  });

  it("stops remaining batch items immediately when cancelled", async () => {
    const domains = ["one.example", "two.example", "three.example"];
    mockGetTyposquatPool.mockResolvedValue(
      domains.map((domain) => ({ domain, tier: "unknown", stats: null }))
    );

    const hunter = makeHunter(domains);
    mockProcessAd.mockImplementationOnce(async (url: string) => {
      await hunter.cancel();
      return {
        screenshot: Buffer.from(""),
        html: "",
        redirectionPath: [url],
        signals: {},
      };
    });

    const result = await hunter.huntTyposquat();

    expect(mockProcessAd).toHaveBeenCalledTimes(1);
    expect(result).toEqual({
      checked: 1,
      planned: 3,
      scamsFound: 0,
      errors: 0,
      stoppedEarlyReason: "cancelled",
    });
  });

  it("stops cleanly before starting the next domain once softBatchBudgetMs is reached", async () => {
    const domains = ["one.example", "two.example", "three.example"];
    mockGetTyposquatPool.mockResolvedValue(
      domains.map((domain) => ({ domain, tier: "unknown", stats: null }))
    );

    const hunter = makeHunter(domains);
    hunter.softBatchBudgetMs = 0;

    mockProcessAd.mockResolvedValue({
      screenshot: Buffer.from(""),
      html: "",
      redirectionPath: ["http://one.example"],
      signals: {},
    });

    const result = await hunter.huntTyposquat();

    expect(mockProcessAd).toHaveBeenCalledTimes(1);
    expect(result).toEqual({
      checked: 1,
      planned: 3,
      scamsFound: 0,
      errors: 0,
      stoppedEarlyReason: "soft_budget",
    });
  });

  it("uses offPeakBatchSize during off-peak hours", async () => {
    mockGetTyposquatRunContext.mockReturnValue({
      isPeak: false,
      hourEt: 22,
      isodow: 2,
    });
    const domains = ["one.example", "two.example", "three.example"];
    mockGetTyposquatPool.mockResolvedValue(
      domains.map((domain) => ({ domain, tier: "unknown", stats: null }))
    );
    mockProcessAd.mockResolvedValue({
      screenshot: Buffer.from(""),
      html: "",
      redirectionPath: ["http://one.example"],
      signals: {},
    });

    const hunter = makeHunter(domains);
    const result = await hunter.huntTyposquat();

    expect(mockProcessAd).toHaveBeenCalledTimes(2);
    expect(result.planned).toBe(2);
    expect(result.checked).toBe(2);
  });
});
