import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
    connect: vi.fn(),
  },
}));

vi.mock("../../../src/config.js", async () => {
  const actual = await vi.importActual<typeof import("../../../src/config.js")>(
    "../../../src/config.js"
  );
  return {
    ...actual,
    readConfig: vi.fn(),
  };
});

vi.mock("../../../src/services/hunters/hunterService.js", () => ({
  hunterService: {
    processAd: vi.fn(),
    findExistingDestination: vi.fn(),
    findCloakerCandidate: vi.fn(),
    pgArray: (values: string[]) => `{${values.join(",")}}`,
  },
}));

vi.mock("../../../src/services/classification/aiClassifierService.js", () => ({
  aiClassifierService: {
    isWhitelisted: vi.fn(),
    runInference: vi.fn(),
    saveData: vi.fn(),
  },
}));

vi.mock("../../../src/services/classification/decisionModelService.js", () => ({
  decisionModelService: {
    updateAdSummary: vi.fn(),
  },
}));

vi.mock("../../../src/services/core/alertService.js", () => ({
  sendAlert: vi.fn(),
  sendCloakerAddedAlert: vi.fn(),
}));

vi.mock("../../../src/services/logging/hunterEventLogger.js", () => ({
  logHunterEvent: vi.fn(),
}));

vi.mock("../../../src/services/redirects/redirectAddService.js", () => ({
  trySightingAdd: vi.fn(),
}));

import pool from "../../../src/dbPool.js";
import { readConfig, type Config } from "../../../src/config.js";
import { hunterService } from "../../../src/services/hunters/hunterService.js";
import { aiClassifierService } from "../../../src/services/classification/aiClassifierService.js";
import { decisionModelService } from "../../../src/services/classification/decisionModelService.js";
import { sendAlert, sendCloakerAddedAlert } from "../../../src/services/core/alertService.js";
import { trySightingAdd } from "../../../src/services/redirects/redirectAddService.js";
import { createEmptySignals } from "../../../src/services/classification/signalService.js";
import {
  WebPushHunter,
  selectDeduplicatedNotifications,
} from "../../../src/services/hunters/webPushHunter.js";

const mockPoolQuery = vi.mocked(pool.query);
const mockPoolConnect = vi.mocked(pool.connect);
const mockReadConfig = vi.mocked(readConfig);
const mockProcessAd = vi.mocked(hunterService.processAd);
const mockFindExistingDest = vi.mocked(hunterService.findExistingDestination);
const mockFindCloaker = vi.mocked(hunterService.findCloakerCandidate);
const mockIsWhitelisted = vi.mocked(aiClassifierService.isWhitelisted);
const mockRunInference = vi.mocked(aiClassifierService.runInference);
const mockSaveData = vi.mocked(aiClassifierService.saveData);
const mockUpdateAdSummary = vi.mocked(decisionModelService.updateAdSummary);
const mockSendAlert = vi.mocked(sendAlert);
const mockSendCloakerAlert = vi.mocked(sendCloakerAddedAlert);
const mockTrySightingAdd = vi.mocked(trySightingAdd);

describe("WebPushHunter", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockReadConfig.mockResolvedValue({
      webpush: {
        maxClicksPerCycle: 3,
        maxNotificationAgeMin: 60,
        offPeakProcess: false,
      },
    } as Config);
    mockIsWhitelisted.mockReturnValue(false);
    mockFindCloaker.mockReturnValue(null);
    mockTrySightingAdd.mockResolvedValue({
      attempted: false,
      added: false,
      strategy: null,
    });
  });

  describe("selectDeduplicatedNotifications", () => {
    it("deduplicates identical click URLs and caps selection at maxClicks", () => {
      const rows = [
        { id: 1, click_url: "https://t.dlserve.ai/c/a" },
        { id: 2, click_url: "https://t.dlserve.ai/c/a" },
        { id: 3, click_url: "https://t.dlserve.ai/c/b" },
        { id: 4, click_url: "https://t.dlserve.ai/c/c" },
        { id: 5, click_url: "https://t.dlserve.ai/c/d" },
      ];
      const { selected, duplicateIds } = selectDeduplicatedNotifications(rows, 3);
      expect(selected.map((r) => r.id)).toEqual([1, 3, 4]);
      expect(duplicateIds).toEqual([2]);
    });
  });

  it("expires stale rows and skips click processing during off-peak hours when offPeakProcess is false", async () => {
    mockPoolQuery
      .mockResolvedValueOnce({ rowCount: 2, rows: [{ id: 10 }, { id: 11 }] } as never)
      .mockResolvedValueOnce({ rowCount: 1, rows: [{ cnt: "4" }] } as never);

    // Friday 2026-12-18 02:00 ET (07:00 UTC) -> off-peak
    const offPeakDate = new Date("2026-12-18T07:00:00Z");
    const hunter = new WebPushHunter();
    const res = await hunter.huntWebPush({ now: offPeakDate });

    expect(res).toEqual({
      status: "off_peak_skipped",
      expiredCount: 2,
      processedCount: 0,
      scamsFound: 0,
    });
    expect(mockProcessAd).not.toHaveBeenCalled();
  });

  it("applies active Drex rescue verdict, alerts, and adds cloaker during peak hours", async () => {
    const clientQuery = vi.fn().mockResolvedValue({ rowCount: 1, rows: [] });
    const clientRelease = vi.fn();
    mockPoolConnect.mockResolvedValue({
      query: clientQuery,
      release: clientRelease,
    } as never);

    mockPoolQuery
      // Expire stale
      .mockResolvedValueOnce({ rowCount: 0, rows: [] } as never)
      // Dequeue queued
      .mockResolvedValueOnce({
        rowCount: 1,
        rows: [
          {
            id: 42,
            subscription_id: 7,
            origin: "https://claimdepo.com",
            title: "Virus Detected!",
            body: "Click to scan",
            click_url: "https://t.dlserve.ai/c/tok123",
            received_at: new Date("2026-12-18T15:00:00Z"),
          },
        ],
      } as never);

    mockProcessAd.mockResolvedValue({
      screenshot: Buffer.from("png"),
      html: "<html>scam</html>",
      redirectionPath: [
        "https://t.dlserve.ai/c/tok123",
        "https://cloaker.example/click?key=1",
        "https://scam-landing.example/win/",
      ],
      signals: { ...createEmptySignals(), fullscreenRequested: true },
    });
    // ONNX misses, active Drex rescues
    mockRunInference.mockResolvedValue({ isScam: false, confidenceScore: 0.42 });
    mockSaveData.mockResolvedValue({
      targetProbability: 0.96,
      affiliateProbability: 0.01,
      isTarget: true,
      affiliateIsScareware: false,
      threshold: 0.9,
      model: "nace-ai/drex-max",
      promptVersion: "v1",
      latencyMs: 300,
      cost: 0.001,
      error: null,
      mode: "active",
      action: "rescue",
      applied: true,
      wouldChange: true,
      finalIsScam: true,
    } as never);
    mockFindExistingDest.mockResolvedValue(null);
    mockFindCloaker.mockReturnValue("https://cloaker.example/click?key=1");
    mockTrySightingAdd.mockResolvedValue({
      attempted: true,
      added: true,
      strategy: "BrowserRedirect",
    });

    // Friday 2026-12-18 11:00 ET (16:00 UTC) -> peak
    const peakDate = new Date("2026-12-18T16:00:00Z");
    const hunter = new WebPushHunter();
    const res = await hunter.huntWebPush({ now: peakDate });

    expect(res).toEqual({
      status: "completed",
      expiredCount: 0,
      processedCount: 1,
      scamsFound: 1,
    });
    expect(mockSendAlert).toHaveBeenCalledWith(
      expect.objectContaining({
        type: "webpush",
        initialUrl: "https://t.dlserve.ai/c/tok123",
        finalUrl: "https://scam-landing.example/win/",
        adText: "Virus Detected! — Click to scan",
        decisionReason: "drex_rescue",
      })
    );
    expect(mockSendCloakerAlert).toHaveBeenCalledWith(
      "https://cloaker.example/click?key=1",
      "Web Push",
      "BrowserRedirect"
    );
    expect(mockUpdateAdSummary).toHaveBeenCalledTimes(1);
    expect(clientRelease).toHaveBeenCalledTimes(1);
  });

  it("preserves is_scam = true on revisit when a previously confirmed scam loads clean", async () => {
    const clientQuery = vi
      .fn()
      // BEGIN
      .mockResolvedValueOnce({ rowCount: 0, rows: [] })
      // UPDATE ads ... RETURNING is_scam (still true because existing row was scam!)
      .mockResolvedValueOnce({ rowCount: 1, rows: [{ is_scam: true }] })
      // UPDATE webpush_notifications
      .mockResolvedValueOnce({ rowCount: 1, rows: [] })
      // COMMIT
      .mockResolvedValueOnce({ rowCount: 0, rows: [] });
    const clientRelease = vi.fn();
    mockPoolConnect.mockResolvedValue({
      query: clientQuery,
      release: clientRelease,
    } as never);

    mockPoolQuery
      .mockResolvedValueOnce({ rowCount: 0, rows: [] } as never)
      .mockResolvedValueOnce({
        rowCount: 1,
        rows: [
          {
            id: 55,
            subscription_id: 7,
            origin: "https://claimdepo.com",
            title: "Alert",
            body: "Check now",
            click_url: "https://t.dlserve.ai/c/revisit",
            received_at: new Date("2026-12-18T15:00:00Z"),
          },
        ],
      } as never);

    mockProcessAd.mockResolvedValue({
      screenshot: Buffer.from("png"),
      html: "<html>decoy</html>",
      redirectionPath: ["https://t.dlserve.ai/c/revisit", "https://scam.example/"],
      signals: createEmptySignals(),
    });
    mockRunInference.mockResolvedValue({ isScam: false, confidenceScore: 0.05 });
    mockSaveData.mockResolvedValue(null);
    mockFindExistingDest.mockResolvedValue("existing-ad-uuid");

    const peakDate = new Date("2026-12-18T16:00:00Z");
    const hunter = new WebPushHunter();
    const res = await hunter.huntWebPush({ now: peakDate });

    expect(res.scamsFound).toBe(0);
    // Must NOT overwrite decisionModel summary when preserving prior confirmed scam
    expect(mockUpdateAdSummary).not.toHaveBeenCalled();
    expect(mockSendAlert).not.toHaveBeenCalled();
    const updateSql = clientQuery.mock.calls[1][0] as string;
    expect(updateSql).toContain("is_scam = is_scam OR $4");
  });
});
