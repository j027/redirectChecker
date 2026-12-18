import { afterEach, describe, expect, it, vi } from "vitest";
import type { Browser } from "patchright";
import { BrowserManagerService } from "../../../src/services/browser/browserManagerService.js";
import { AiClassifierService } from "../../../src/services/classification/aiClassifierService.js";
import { BrowserReportService } from "../../../src/services/reporting/browserReportService.js";

describe("on-demand idle-closing browsers for classifier and report services", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("AiClassifierService does not launch Chrome on init and closes after idleCloseMs", async () => {
    const fakeBrowser = {
      isConnected: vi.fn().mockReturnValue(true),
      newContext: vi.fn().mockRejectedValue(new Error("stop-after-launch")),
      close: vi.fn().mockResolvedValue(undefined),
    } as unknown as Browser;

    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockResolvedValue(fakeBrowser);
    const closeSpy = vi
      .spyOn(BrowserManagerService, "closeBrowser")
      .mockResolvedValue(undefined);

    const classifier = new AiClassifierService();
    classifier.idleCloseMs = 120;
    // Provide a dummy model without loading ONNX from disk in this unit test.
    (classifier as any).model = {};

    expect(createSpy).not.toHaveBeenCalled();

    // Burst of two back-to-back calls reuses the same browser.
    await Promise.all([
      classifier.classifyUrl("https://example.test/a").catch(() => null),
      classifier.classifyUrl("https://example.test/b").catch(() => null),
    ]);

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(closeSpy).not.toHaveBeenCalled();

    // After idleCloseMs with empty queue, the browser closes automatically.
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(closeSpy).toHaveBeenCalledTimes(1);
    expect(closeSpy).toHaveBeenCalledWith(fakeBrowser);
  });

  it("BrowserReportService does not launch Chrome on init, shares concurrent launch, and closes after idleCloseMs", async () => {
    const fakeBrowser = {
      isConnected: vi.fn().mockReturnValue(true),
      newContext: vi.fn().mockRejectedValue(new Error("stop-after-launch")),
      close: vi.fn().mockResolvedValue(undefined),
    } as unknown as Browser;

    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockImplementation(async () => {
        await new Promise((resolve) => setTimeout(resolve, 25));
        return fakeBrowser;
      });
    const closeSpy = vi
      .spyOn(BrowserManagerService, "closeBrowser")
      .mockResolvedValue(undefined);

    const reportService = new BrowserReportService();
    reportService.idleCloseMs = 120;

    await reportService.init();
    expect(createSpy).not.toHaveBeenCalled();

    // Concurrent Safe Browsing calls share a single Chrome launch via launchPromise.
    await Promise.all([
      reportService.reportToGoogleSafeBrowsing("https://example.test/1"),
      reportService.reportToGoogleSafeBrowsing("https://example.test/2"),
    ]);

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(closeSpy).not.toHaveBeenCalled();

    // After idleCloseMs with 0 active ops and empty queue, Chrome closes.
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(closeSpy).toHaveBeenCalledWith(fakeBrowser);
  });
});
