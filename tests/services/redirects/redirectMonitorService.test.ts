import { describe, it, expect } from "vitest";
import {
  shouldRetryContradictoryClean,
  shouldRetryDestinationAfterDecisionModelError,
} from "../../../src/services/redirects/redirectMonitorService.js";

describe("shouldRetryContradictoryClean", () => {
  it("retries when a strict-token destination scores clean despite 2+ active browser-lock signals", () => {
    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 3 },
        { action: "none", applied: false, targetProbability: 0.214 },
        true
      )
    ).toBe(true);

    // Even if Drex scored low on a blank/half-rendered strict-token page,
    // 2+ active browser-lock APIs without an explicit veto warrants retry.
    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 2 },
        { action: "none", applied: false, targetProbability: 0.05 },
        true
      )
    ).toBe(true);
  });

  it("retries non-strict destinations only when Drex is not strongly negative", () => {
    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 2 },
        { action: "none", applied: false, targetProbability: 0.25 },
        false
      )
    ).toBe(true);

    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 2 },
        { action: "none", applied: false, targetProbability: 0.01 },
        false
      )
    ).toBe(false);
  });

  it("does not retry when already classified as scam, fewer than 2 active signals, or vetoed by Drex", () => {
    expect(
      shouldRetryContradictoryClean(
        true,
        { activeSignalCount: 3 },
        { action: "agree", applied: false, targetProbability: 0.99 },
        true
      )
    ).toBe(false);

    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 1 },
        { action: "none", applied: false, targetProbability: 0.3 },
        true
      )
    ).toBe(false);

    // On a strict-token page where all 3 browser-lock APIs fired and it is not
    // an affiliate, retry a Drex veto once (e.g. fake BSOD intro frame).
    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 3 },
        {
          action: "veto",
          applied: true,
          targetProbability: 0.09,
          affiliateProbability: 0.007,
        },
        true
      )
    ).toBe(true);

    // Non-strict or fewer than 3 active signals still respect a Drex veto.
    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 2 },
        {
          action: "veto",
          applied: true,
          targetProbability: 0.01,
          affiliateProbability: 0.01,
        },
        true
      )
    ).toBe(false);

    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 3 },
        {
          action: "veto",
          applied: true,
          targetProbability: 0.01,
          affiliateProbability: 0.01,
        },
        false
      )
    ).toBe(false);

    expect(
      shouldRetryContradictoryClean(
        false,
        { activeSignalCount: 3 },
        {
          action: "affiliate_suppression",
          applied: true,
          targetProbability: 0.02,
          affiliateProbability: 0.95,
        },
        true
      )
    ).toBe(false);
  });
});

describe("shouldRetryDestinationAfterDecisionModelError", () => {
  it("retries non-scam destinations with a prior decision model error while healthy", () => {
    expect(
      shouldRetryDestinationAfterDecisionModelError(
        false,
        "HTTP 404: No endpoints found",
        true
      )
    ).toBe(true);
  });

  it("does not retry scams, rows without errors, or during total model outage", () => {
    expect(
      shouldRetryDestinationAfterDecisionModelError(
        true,
        "HTTP 404: No endpoints found",
        true
      )
    ).toBe(false);
    expect(
      shouldRetryDestinationAfterDecisionModelError(false, null, true)
    ).toBe(false);
    expect(
      shouldRetryDestinationAfterDecisionModelError(false, "   ", true)
    ).toBe(false);
    expect(
      shouldRetryDestinationAfterDecisionModelError(
        false,
        "HTTP 404: No endpoints found",
        false
      )
    ).toBe(false);
  });
});
