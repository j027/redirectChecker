import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { Browser } from "patchright";
import { BrowserRedirectService } from "../../src/services/browserRedirectService.js";
import { BrowserManagerService } from "../../src/services/browserManagerService.js";

function createFakeBrowser(label: string) {
  const newContext = vi.fn().mockRejectedValue(new Error(`stop-${label}`));
  const close = vi.fn().mockResolvedValue(undefined);
  const browser = {
    isConnected: vi.fn().mockReturnValue(true),
    newContext,
    close,
  } as unknown as Browser;
  return { browser, newContext, close };
}

describe("BrowserRedirectService cycle vs ephemeral browsers", () => {
  let service: BrowserRedirectService;

  beforeEach(() => {
    service = new BrowserRedirectService();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("does not launch Chrome during init()", async () => {
    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockRejectedValue(new Error("should not launch Chrome during init"));

    await service.init();
    expect(createSpy).not.toHaveBeenCalled();
  });

  it("reuses one browser across calls inside runWithCycleBrowser() and closes it in finally", async () => {
    const fake = createFakeBrowser("cycle");
    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockResolvedValue(fake.browser);
    const closeSpy = vi
      .spyOn(BrowserManagerService, "closeBrowser")
      .mockResolvedValue(undefined);

    await service.runWithCycleBrowser(async () => {
      await service.handleRedirect("https://example.test/one");
      await service.handleRedirect("https://example.test/two");
      // Still open while inside the cycle.
      expect(closeSpy).not.toHaveBeenCalled();
    });

    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(fake.newContext).toHaveBeenCalledTimes(2);
    expect(closeSpy).toHaveBeenCalledTimes(1);
    expect(closeSpy).toHaveBeenCalledWith(fake.browser);
  });

  it("gives off-cycle calls an isolated ephemeral browser that does not collide with an active cycle", async () => {
    const cycleFake = createFakeBrowser("cycle");
    const offCycleFake = createFakeBrowser("ephemeral");

    const createSpy = vi
      .spyOn(BrowserManagerService, "createBrowser")
      .mockResolvedValueOnce(cycleFake.browser)
      .mockResolvedValueOnce(offCycleFake.browser);
    const closeSpy = vi
      .spyOn(BrowserManagerService, "closeBrowser")
      .mockResolvedValue(undefined);

    let releaseCycle!: () => void;
    const cycleGate = new Promise<void>((resolve) => {
      releaseCycle = resolve;
    });

    const cyclePromise = service.runWithCycleBrowser(async () => {
      await service.handleRedirect("https://example.test/in-cycle");
      await cycleGate;
    });

    // Wait briefly so the cycle browser has launched.
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(createSpy).toHaveBeenCalledTimes(1);
    expect(closeSpy).not.toHaveBeenCalled();

    // Off-cycle call (e.g. /add) runs outside the cycle's AsyncLocalStorage scope.
    await service.handleRedirect("https://example.test/off-cycle");

    expect(createSpy).toHaveBeenCalledTimes(2);
    expect(closeSpy).toHaveBeenCalledTimes(1);
    expect(closeSpy).toHaveBeenCalledWith(offCycleFake.browser);

    // Cycle finishes and closes its own browser independently.
    releaseCycle();
    await cyclePromise;

    expect(closeSpy).toHaveBeenCalledTimes(2);
    expect(closeSpy).toHaveBeenLastCalledWith(cycleFake.browser);
  });
});
