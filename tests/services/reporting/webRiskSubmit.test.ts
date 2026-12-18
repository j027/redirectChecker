import { describe, expect, it } from "vitest";
import { protos } from "@google-cloud/web-risk";
import { buildWebRiskSubmitUriRequest } from "../../../src/services/reporting/reportService.js";
import type { DetectedSignals } from "../../../src/services/classification/signalService.js";

function makeSignals(overrides: Partial<DetectedSignals> = {}): DetectedSignals {
  return {
    fullscreenRequested: false,
    keyboardLockRequested: false,
    pointerLockRequested: false,
    isThirdPartyHosting: false,
    isIpAddress: false,
    pageLoadFrozen: false,
    workerBombDetected: false,
    ...overrides,
  };
}

describe("buildWebRiskSubmitUriRequest", () => {
  it("builds a schema-valid SubmitUriRequest with score, signals, URLScan link, and Windows/US discovery", () => {
    const req = buildWebRiskSubmitUriRequest(
      "projects/123456789",
      "https://scam.example.test/landing",
      {
        confidenceScore: 0.98765,
        signals: makeSignals({
          fullscreenRequested: true,
          keyboardLockRequested: true,
        }),
        urlscanUuid: "abc-123-uuid",
      }
    );

    expect(
      protos.google.cloud.webrisk.v1.SubmitUriRequest.verify(req)
    ).toBeNull();

    expect(req.parent).toBe("projects/123456789");
    expect(req.submission?.uri).toBe("https://scam.example.test/landing");
    expect(req.threatInfo?.abuseType).toBe(
      protos.google.cloud.webrisk.v1.ThreatInfo.AbuseType.SOCIAL_ENGINEERING
    );
    expect(req.threatInfo?.threatConfidence).toEqual({ score: 0.9877 });
    expect(req.threatInfo?.threatJustification?.labels).toEqual([
      protos.google.cloud.webrisk.v1.ThreatInfo.ThreatJustification
        .JustificationLabel.AUTOMATED_REPORT,
    ]);
    expect(req.threatInfo?.threatJustification?.comments).toHaveLength(1);
    const comment = req.threatInfo?.threatJustification?.comments?.[0] ?? "";
    expect(comment).toContain("98.8%");
    expect(comment).toContain("fullscreen trap");
    expect(comment).toContain("keyboard lock");
    expect(comment).toContain("https://urlscan.io/result/abc-123-uuid/");
    expect(req.threatDiscovery).toEqual({
      platform: protos.google.cloud.webrisk.v1.ThreatDiscovery.Platform.WINDOWS,
      regionCodes: ["US"],
    });
  });

  it("falls back to ConfidenceLevel.HIGH when confidenceScore is omitted or non-finite", () => {
    const omitted = buildWebRiskSubmitUriRequest(
      "projects/123456789",
      "https://scam.example.test/"
    );
    expect(
      protos.google.cloud.webrisk.v1.SubmitUriRequest.verify(omitted)
    ).toBeNull();
    expect(omitted.threatInfo?.threatConfidence).toEqual({
      level:
        protos.google.cloud.webrisk.v1.ThreatInfo.Confidence.ConfidenceLevel
          .HIGH,
    });

    const nonFinite = buildWebRiskSubmitUriRequest(
      "projects/123456789",
      "https://scam.example.test/",
      { confidenceScore: Number.NaN }
    );
    expect(nonFinite.threatInfo?.threatConfidence).toEqual({
      level:
        protos.google.cloud.webrisk.v1.ThreatInfo.Confidence.ConfidenceLevel
          .HIGH,
    });
  });

  it("clamps out-of-range confidence scores into [0, 1]", () => {
    const over = buildWebRiskSubmitUriRequest(
      "projects/123456789",
      "https://scam.example.test/",
      { confidenceScore: 1.5 }
    );
    expect(over.threatInfo?.threatConfidence).toEqual({ score: 1 });

    const under = buildWebRiskSubmitUriRequest(
      "projects/123456789",
      "https://scam.example.test/",
      { confidenceScore: -0.2 }
    );
    expect(under.threatInfo?.threatConfidence).toEqual({ score: 0 });
  });
});
