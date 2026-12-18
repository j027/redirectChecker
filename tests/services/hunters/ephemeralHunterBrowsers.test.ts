import { afterEach, describe, expect, it, vi } from "vitest";
import type { Browser, BrowserContext } from "patchright";
import { BrowserManagerService } from "../../../src/services/browser/browserManagerService.js";
import {
  HunterService,
  adsenseHunter,
  taboolaHunter,
  adSpyGlassHunter,
  exoclickHunter,
  trafficStarsHunter,
  clickadillaHunter,
  hilltopAdsHunter,
  searchAdHunter,
  pornhubAdHunter,
} from "../../../src/services/hunters/hunterService.js";
import { ExoClickHunter } from "../../../src/services/hunters/exoclickHunter.js";

describe("ephemeral hunter browser lifecycle", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("does not launch Chrome during hunter or HunterService init()", async () => {
    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockRejectedValue(new Error("should not launch Chrome during init"));

    await adsenseHunter.init();
    await taboolaHunter.init();
    await adSpyGlassHunter.init();
    await exoclickHunter.init();
    await trafficStarsHunter.init();
    await clickadillaHunter.init();
    await hilltopAdsHunter.init();
    await searchAdHunter.init();
    await pornhubAdHunter.init();

    const service = new HunterService();
    await service.init(false, [
      "adsense",
      "taboola",
      "exoclick",
      "trafficstars",
      "clickadilla",
      "hilltopads",
    ]);

    expect(createSpy).not.toHaveBeenCalled();
  });

  it("does not launch HunterService browser when processAd() receives a caller context", async () => {
    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockRejectedValue(new Error("should not launch processor browser"));

    const fakeContext = {
      newPage: vi.fn().mockRejectedValue(new Error("stop after verifying no launch")),
    } as unknown as BrowserContext;

    const service = new HunterService();
    await expect(
      service.processAd("https://example.test/ad", undefined, {
        context: fakeContext,
      })
    ).rejects.toThrow("stop after verifying no launch");

    expect(createSpy).not.toHaveBeenCalled();
  });

  it("launches PopunderHunter browser on demand and closes it in finally even on error", async () => {
    const fakeBrowser = {
      isConnected: vi.fn().mockReturnValue(true),
      newContext: vi.fn().mockRejectedValue(new Error("simulated context failure")),
      close: vi.fn().mockResolvedValue(undefined),
    } as unknown as Browser;

    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockResolvedValue(fakeBrowser);
    const closeSpy = vi
      .spyOn(BrowserManagerService, "closeBrowser")
      .mockResolvedValue(undefined);

    const hunter = new ExoClickHunter();
    const result = await hunter.huntExoClickAds({
      dryRun: true,
      target: {
        name: "example.test",
        url: "https://example.test/",
        maxClicks: 1,
        maxPopups: 1,
      },
    });

    expect(result.status).toBe("failed");
    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(closeSpy).toHaveBeenCalledWith(fakeBrowser);
  });

  it("createBrowserWithRetry retries transient launch failures", async () => {
    const fakeBrowser = {
      isConnected: vi.fn().mockReturnValue(true),
    } as unknown as Browser;

    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockRejectedValueOnce(new Error("transient chrome startup error"))
      .mockResolvedValueOnce(fakeBrowser);

    const browser = await BrowserManagerService.createBrowserWithRetry(
      false,
      2,
      "TestHunter"
    );

    expect(browser).toBe(fakeBrowser);
    expect(createSpy).toHaveBeenCalledTimes(2);
  });
});
