import { describe, expect, it, vi } from "vitest";
import {
  NETCRAFT_SCREENSHOT_MAX_BYTES,
  buildNetcraftReportPayload,
  buildNetcraftReportReason,
  classifierScamProbability,
  describeNetcraftEvidenceBasis,
  encodeNetcraftScreenshot,
  formatClassifierEvidence,
  formatDecisionModelEvidence,
  selectSupportingScamScore,
  shouldRetryNetcraftWithoutScreenshot,
  submitNetcraftUrlReport,
  type NetcraftFetch,
} from "../../../src/services/reporting/netcraftReportPayload.js";

function response(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
  };
}

describe("Netcraft report reasons", () => {
  it("uses the decision model target probability and omits the ONNX score", () => {
    const reason = buildNetcraftReportReason({
      classification: {
        classifierIsScam: true,
        classifierConfidence: 0.91,
        decisionModel: {
          targetProbability: 0.98,
          action: "agree",
          applied: false,
          finalIsScam: true,
        },
      },
      signals: { fullscreenRequested: true, keyboardLockRequested: true },
      discoveryNote: "DOM sibling of example.com",
    });

    expect(reason).toContain("Visual decision model target probability: 98.0%.");
    expect(reason).toContain(
      "Observed page behavior: fullscreen trap, keyboard lock."
    );
    expect(reason).toContain("Discovery: DOM sibling of example.com.");
    expect(reason).not.toContain("91");
    expect(reason).not.toContain("Page classifier");
  });

  it("uses the decision model on rescue even when the classifier strongly predicted non-scam", () => {
    const reason = buildNetcraftReportReason({
      classification: {
        classifierIsScam: false,
        classifierConfidence: 0.99,
        decisionModel: {
          targetProbability: 0.97,
          action: "rescue",
          applied: true,
          finalIsScam: true,
        },
      },
    });

    expect(reason).toContain("Visual decision model target probability: 97.0%.");
    expect(reason).not.toContain("Classifier");
    expect(reason).not.toContain("99");
    expect(reason).not.toContain("rescue");
  });

  it("converts classifier confidence to scam probability only when the classifier is the fallback", () => {
    expect(classifierScamProbability(true, 0.92)).toBeCloseTo(0.92);
    expect(classifierScamProbability(false, 0.92)).toBeCloseTo(0.08);
    expect(classifierScamProbability(null, 0.92)).toBeNull();

    const fallback = buildNetcraftReportReason({
      classification: {
        classifierIsScam: false,
        classifierConfidence: 0.99,
        decisionModel: null,
      },
    });
    expect(fallback).toContain("Page classifier scam probability: 1.0%.");
    expect(fallback).not.toContain("Decision model");
  });

  it("does not cite a veto or affiliate suppression as supporting evidence", () => {
    for (const action of ["veto", "affiliate_suppression"] as const) {
      const summary = {
        classifierIsScam: true,
        classifierConfidence: 0.9,
        decisionModel: {
          targetProbability: 0.99,
          action,
          applied: true,
          finalIsScam: false,
        },
      };
      expect(selectSupportingScamScore(summary)).toEqual({
        score: 0.9,
        source: "classifier",
      });
      expect(buildNetcraftReportReason({ classification: summary })).toContain(
        "Page classifier scam probability: 90.0%."
      );
    }
  });

  it("handles missing or unusable scores", () => {
    const reason = buildNetcraftReportReason({
      classification: {
        classifierIsScam: true,
        classifierConfidence: 0.9,
        decisionModel: null,
      },
    });
    expect(reason).toContain("Page classifier scam probability: 90.0%.");
    expect(reason).not.toContain("Decision model");

    const empty = buildNetcraftReportReason({ classification: {} });
    expect(empty).not.toContain("probability");
    expect(empty).not.toContain("redirect-checker");
    expect(empty).not.toContain("Automated report");
    expect(empty).toContain("Tech support scam hunter");
    expect(empty).toContain("tech-support scam");
  });
});

describe("Netcraft evidence display", () => {
  it("labels a rescue basis while showing both raw model outputs", () => {
    const summary = {
      classifierIsScam: false,
      classifierConfidence: 0.99,
      decisionModel: {
        targetProbability: 0.98,
        action: "rescue",
        applied: true,
      },
    };
    expect(describeNetcraftEvidenceBasis(summary)).toBe(
      "visual decision model rescue"
    );
    expect(formatDecisionModelEvidence(0.98, "rescue")).toBe(
      "Decision model: 98.0% target · rescue"
    );
    expect(formatClassifierEvidence(false, 0.99)).toBe(
      "Classifier: non-scam (99.0% confident)"
    );
  });

  it("labels classifier fallback and missing evidence clearly", () => {
    expect(
      describeNetcraftEvidenceBasis({
        classifierIsScam: true,
        classifierConfidence: 0.91,
        decisionModel: null,
      })
    ).toBe("page classifier only");
    expect(formatClassifierEvidence(null, 0.91)).toBe(
      "Classifier: unknown (91.0% confident)"
    );
    expect(describeNetcraftEvidenceBasis({})).toBe("no supporting score");
    expect(formatDecisionModelEvidence(null, null)).toBe(
      "Decision model: n/a target"
    );
  });
});

describe("Netcraft screenshot payloads", () => {
  it("encodes a PNG as plain Base64 with the png extension", () => {
    const screenshot = Buffer.from([1, 2, 3, 4]);
    const encoded = encodeNetcraftScreenshot(screenshot);
    expect(encoded).toEqual({
      state: "attached",
      bytes: 4,
      screenshot: {
        base64: screenshot.toString("base64"),
        ext: "png",
      },
    });
    expect(encoded.screenshot?.base64.startsWith("data:")).toBe(false);
  });

  it("omits missing, empty, and oversized screenshots", () => {
    expect(encodeNetcraftScreenshot(null)).toEqual({
      state: "omitted_missing",
    });
    expect(encodeNetcraftScreenshot(Buffer.alloc(0))).toEqual({
      state: "omitted_empty",
      bytes: 0,
    });
    expect(
      encodeNetcraftScreenshot(Buffer.alloc(NETCRAFT_SCREENSHOT_MAX_BYTES + 1))
    ).toEqual({
      state: "omitted_too_large",
      bytes: NETCRAFT_SCREENSHOT_MAX_BYTES + 1,
    });
  });

  it("builds a one-URL payload without null screenshot fields", () => {
    expect(
      buildNetcraftReportPayload({
        email: "reporter@example.com",
        url: "https://scam.example/",
        reason: "reason",
        screenshot: null,
      })
    ).toEqual({
      email: "reporter@example.com",
      urls: [{ url: "https://scam.example/", country: "US", reason: "reason" }],
    });
  });

  it("retries only 400/413 responses when a screenshot was attached", () => {
    expect(shouldRetryNetcraftWithoutScreenshot(400, true)).toBe(true);
    expect(shouldRetryNetcraftWithoutScreenshot(413, true)).toBe(true);
    expect(shouldRetryNetcraftWithoutScreenshot(400, false)).toBe(false);
    expect(shouldRetryNetcraftWithoutScreenshot(500, true)).toBe(false);
  });
});

describe("submitNetcraftUrlReport", () => {
  it("posts reason and screenshot and preserves audit metadata", async () => {
    const fetchImpl = vi.fn<NetcraftFetch>().mockResolvedValue(
      response(200, { message: "Reported", uuid: "submission-1" })
    );
    const screenshot = Buffer.from("png");

    const result = await submitNetcraftUrlReport({
      fetchImpl,
      email: "reporter@example.com",
      url: "https://scam.example/",
      reason: "Automated report",
      screenshot,
    });

    expect(result.ok).toBe(true);
    expect(result.metadata).toMatchObject({
      netcraft_screenshot: "attached",
      netcraft_screenshot_bytes: screenshot.length,
      netcraft_screenshot_fallback: false,
    });
    const body = JSON.parse(fetchImpl.mock.calls[0][1].body);
    expect(body).toEqual({
      email: "reporter@example.com",
      urls: [
        {
          url: "https://scam.example/",
          country: "US",
          reason: "Automated report",
          screenshot: {
            base64: screenshot.toString("base64"),
            ext: "png",
          },
        },
      ],
    });
  });

  it("retries without the screenshot on 413 while preserving the reason", async () => {
    const fetchImpl = vi
      .fn<NetcraftFetch>()
      .mockResolvedValueOnce(response(413, { error: "too large" }))
      .mockResolvedValueOnce(
        response(200, { message: "Reported", uuid: "submission-2" })
      );

    const result = await submitNetcraftUrlReport({
      fetchImpl,
      email: "reporter@example.com",
      url: "https://scam.example/",
      reason: "Automated report",
      screenshot: Buffer.from("png"),
    });

    expect(result.ok).toBe(true);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    expect(result.metadata).toMatchObject({
      netcraft_screenshot: "fallback_without_screenshot",
      netcraft_screenshot_fallback: true,
      netcraft_screenshot_fallback_http_status: 413,
    });
    const retryBody = JSON.parse(fetchImpl.mock.calls[1][1].body);
    expect(retryBody.urls[0]).toEqual({
      url: "https://scam.example/",
      country: "US",
      reason: "Automated report",
    });
  });

  it("does not retry a 500 or a 400 without a screenshot", async () => {
    const serverError = vi
      .fn<NetcraftFetch>()
      .mockResolvedValue(response(500, { error: "server" }));
    await submitNetcraftUrlReport({
      fetchImpl: serverError,
      email: "reporter@example.com",
      url: "https://scam.example/",
      screenshot: Buffer.from("png"),
    });
    expect(serverError).toHaveBeenCalledTimes(1);

    const noScreenshot = vi
      .fn<NetcraftFetch>()
      .mockResolvedValue(response(400, { error: "invalid reason" }));
    await submitNetcraftUrlReport({
      fetchImpl: noScreenshot,
      email: "reporter@example.com",
      url: "https://scam.example/",
      reason: "bad",
      screenshot: null,
    });
    expect(noScreenshot).toHaveBeenCalledTimes(1);
  });

  it("records omitted states without sending a screenshot field", async () => {
    const fetchImpl = vi.fn<NetcraftFetch>().mockResolvedValue(
      response(200, { uuid: "submission-3" })
    );
    const result = await submitNetcraftUrlReport({
      fetchImpl,
      email: "reporter@example.com",
      url: "https://scam.example/",
      screenshot: null,
    });
    expect(result.metadata.netcraft_screenshot).toBe("omitted_missing");
    const body = JSON.parse(fetchImpl.mock.calls[0][1].body);
    expect(body.urls[0]).not.toHaveProperty("screenshot");
  });
});
