import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { Browser } from "patchright";

vi.mock("../../../src/utils/playwrightUtilities.js", () => ({
  blockGoogleAnalytics: vi.fn().mockResolvedValue(undefined),
  blockMailtoLinks: vi.fn().mockResolvedValue(undefined),
  blockPageResources: vi.fn().mockResolvedValue(undefined),
  spoofWindowsChrome: vi.fn().mockResolvedValue(undefined),
  parseProxy: vi.fn().mockResolvedValue({ server: "http://proxy.test:8080" }),
  simulateRandomMouseMovements: vi.fn().mockResolvedValue(undefined),
  trackRedirectionPath: vi
    .fn()
    .mockResolvedValue({ getPath: () => [] as string[] }),
}));

import {
  BrowserRedirectService,
  didLeaveStartHost,
} from "../../../src/services/redirects/browserRedirectService.js";
import { BrowserManagerService } from "../../../src/services/browser/browserManagerService.js";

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

function createInteractiveFakeBrowser(navigations: string[]) {
  let closed = false;
  let currentUrl = navigations[0] ?? "about:blank";
  const listeners = new Map<string, Array<(...args: any[]) => void>>();

  const mainFrame = {
    url: () => currentUrl,
  };

  const page = {
    mainFrame: () => mainFrame,
    url: () => currentUrl,
    on: (event: string, handler: (...args: any[]) => void) => {
      const list = listeners.get(event) ?? [];
      list.push(handler);
      listeners.set(event, list);
    },
    goto: vi.fn().mockImplementation(async () => {
      for (const nextUrl of navigations) {
        if (closed) {
          throw new Error("Target page, context or browser has been closed");
        }
        currentUrl = nextUrl;
        for (const handler of listeners.get("framenavigated") ?? []) {
          handler(mainFrame);
        }
      }
      if (closed) {
        throw new Error("Target page, context or browser has been closed");
      }
    }),
    waitForURL: vi.fn().mockImplementation(async () => {
      if (closed) {
        throw new Error("Target page, context or browser has been closed");
      }
    }),
    waitForTimeout: vi.fn().mockResolvedValue(undefined),
    close: vi.fn().mockImplementation(async () => {
      closed = true;
    }),
  };

  const context = {
    newPage: vi.fn().mockResolvedValue(page),
    close: vi.fn().mockResolvedValue(undefined),
  };

  const browser = {
    isConnected: vi.fn().mockReturnValue(true),
    newContext: vi.fn().mockResolvedValue(context),
    close: vi.fn().mockResolvedValue(undefined),
  } as unknown as Browser;

  return { browser, page, context };
}

describe("BrowserRedirectService navigation loop vs pushState trap handling", () => {
  let service: BrowserRedirectService;

  beforeEach(() => {
    service = new BrowserRedirectService();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("returns the landed destination when a scam page runs a same-host history.pushState trap", async () => {
    const startUrl = "https://cloaker.example/click?key=abc";
    const landedUrl = "https://scam.example/win/1/?lp_key=deadbeef";
    const fake = createInteractiveFakeBrowser([
      startUrl,
      "https://cloaker.example/click?key=abc&__bcid=1",
      landedUrl,
      `${landedUrl}#trap1`,
      `${landedUrl}#trap2`,
      `${landedUrl}#trap3`,
      `${landedUrl}#trap4`,
    ]);

    vi.spyOn(BrowserManagerService, "createBrowser").mockResolvedValue(
      fake.browser
    );
    vi.spyOn(BrowserManagerService, "closeBrowser").mockResolvedValue(
      undefined
    );

    const dest = await service.handleRedirect(startUrl);
    expect(dest).toBe(landedUrl);
  });

  it("aborts and returns null on a true cross-hostname redirect loop", async () => {
    const startUrl = "https://loop-a.example/start";
    const fake = createInteractiveFakeBrowser([
      "https://loop-a.example/start",
      "https://loop-b.example/hop",
      "https://loop-a.example/hop",
      "https://loop-b.example/hop",
      "https://loop-a.example/hop",
      "https://loop-b.example/hop",
      "https://loop-a.example/hop",
    ]);

    vi.spyOn(BrowserManagerService, "createBrowser").mockResolvedValue(
      fake.browser
    );
    vi.spyOn(BrowserManagerService, "closeBrowser").mockResolvedValue(
      undefined
    );

    const dest = await service.handleRedirect(startUrl);
    expect(dest).toBeNull();
  });

  it("aborts and returns null if the starting hostname loops on itself indefinitely", async () => {
    const startUrl = "https://cloaker.example/click?key=abc";
    const fake = createInteractiveFakeBrowser(
      Array.from(
        { length: 9 },
        (_, i) => `https://cloaker.example/click?key=abc&step=${i}`
      )
    );

    vi.spyOn(BrowserManagerService, "createBrowser").mockResolvedValue(
      fake.browser
    );
    vi.spyOn(BrowserManagerService, "closeBrowser").mockResolvedValue(
      undefined
    );

    const dest = await service.handleRedirect(startUrl);
    expect(dest).toBeNull();
  });

  it("returns null when the cloaker only reorders query parameters on the same hostname", async () => {
    const startUrl =
      "https://ramateswu.shop/click?key=71336a377518&ID=1190539926&CAMPAIGNID=4072093";
    const reorderedUrl =
      "https://ramateswu.shop/click?CAMPAIGNID=4072093&ID=1190539926&key=71336a377518";
    const fake = createInteractiveFakeBrowser([startUrl, reorderedUrl]);

    vi.spyOn(BrowserManagerService, "createBrowser").mockResolvedValue(
      fake.browser
    );
    vi.spyOn(BrowserManagerService, "closeBrowser").mockResolvedValue(
      undefined
    );

    const dest = await service.handleRedirect(startUrl);
    expect(dest).toBeNull();
  });

  it("returns null when navigation lands on a non-http browser error page", async () => {
    const startUrl = "https://cloaker.example/click?key=abc";
    const fake = createInteractiveFakeBrowser([
      startUrl,
      "chrome-error://chromewebdata/",
    ]);

    vi.spyOn(BrowserManagerService, "createBrowser").mockResolvedValue(
      fake.browser
    );
    vi.spyOn(BrowserManagerService, "closeBrowser").mockResolvedValue(
      undefined
    );

    const dest = await service.handleRedirect(startUrl);
    expect(dest).toBeNull();
  });
});

describe("didLeaveStartHost", () => {
  it("returns true only for http(s) destinations on a different hostname", () => {
    expect(
      didLeaveStartHost(
        "https://ramateswu.shop/click?key=1",
        "https://mychart.us.org/win/1/?lp_key=abc"
      )
    ).toBe(true);
    expect(
      didLeaveStartHost(
        "https://ramateswu.shop/click?key=1&a=2",
        "https://RAMATESWU.SHOP/click?a=2&key=1"
      )
    ).toBe(false);
    expect(
      didLeaveStartHost(
        "https://ramateswu.shop/click?key=1",
        "chrome-error://chromewebdata/"
      )
    ).toBe(false);
  });
});
