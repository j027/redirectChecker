import { EventEmitter } from "events";
import { beforeEach, describe, expect, it, vi } from "vitest";

const { mockIsWhitelisted, mockRunInference, mockLogHunterEvent } = vi.hoisted(
  () => ({
    mockIsWhitelisted: vi.fn<(url: string) => boolean>(),
    mockRunInference: vi.fn(),
    mockLogHunterEvent: vi.fn(async () => {}),
  }),
);

vi.mock("../../../src/services/classification/aiClassifierService.js", () => ({
  aiClassifierService: {
    isWhitelisted: mockIsWhitelisted,
    runInference: mockRunInference,
    saveData: vi.fn(),
  },
}));

vi.mock("../../../src/services/logging/hunterEventLogger.js", () => ({
  logHunterEvent: mockLogHunterEvent,
}));

vi.mock("../../../src/services/hunters/hunterService.js", () => ({
  hunterService: {
    findExistingDestination: vi.fn(),
    pgArray: vi.fn((arr: string[]) => arr),
    findCloakerCandidate: vi.fn(() => null),
  },
}));

import {
  PopunderHunter,
  waitForPopupLoadOrWhitelist,
  withPopupDeadline,
  type PopupWhitelistPageLike,
} from "../../../src/services/hunters/popunderHunter.js";
import { createEmptySignals } from "../../../src/services/classification/signalService.js";

function createFakePopupPage(initialUrl: string) {
  const emitter = new EventEmitter();
  let currentUrl = initialUrl;
  const mainFrame = { url: () => currentUrl };
  let resolveLoad: (() => void) | null = null;
  let listenerCount = 0;

  const page: PopupWhitelistPageLike = {
    url: () => currentUrl,
    isClosed: () => false,
    mainFrame: () => mainFrame,
    on: (event, listener) => {
      listenerCount++;
      emitter.on(event, listener);
      return page;
    },
    off: (event, listener) => {
      listenerCount--;
      emitter.off(event, listener);
      return page;
    },
    waitForLoadState: () =>
      new Promise<void>((resolve) => {
        resolveLoad = resolve;
      }),
  };

  return {
    page,
    mainFrame,
    getListenerCount: () => listenerCount,
    navigateMain: (nextUrl: string) => {
      currentUrl = nextUrl;
      emitter.emit("framenavigated", mainFrame);
    },
    navigateSubframe: (subUrl: string) => {
      emitter.emit("framenavigated", { url: () => subUrl });
    },
    finishLoad: () => resolveLoad?.(),
  };
}

// All domains in these tests are synthetic RFC 2606 example.* fixtures.
describe("waitForPopupLoadOrWhitelist", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("short-circuits immediately if the initial URL is already whitelisted", async () => {
    const fake = createFakePopupPage("https://allowed.example.com/live");
    const result = await waitForPopupLoadOrWhitelist(
      fake.page,
      15_000,
      (u) => u.includes("allowed.example.com"),
    );

    expect(result).toEqual({
      whitelisted: true,
      url: "https://allowed.example.com/live",
    });
    expect(fake.getListenerCount()).toBe(0);
  });

  it("aborts load wait the moment the main frame redirects to a whitelisted domain and ignores subframes", async () => {
    const fake = createFakePopupPage("https://tracker.example.org/click");
    const promise = waitForPopupLoadOrWhitelist(
      fake.page,
      15_000,
      (u) => u.includes("allowed.example.com"),
    );

    // Subframe navigating to a whitelisted host must NOT abort the main page
    fake.navigateSubframe("https://allowed.example.com/embed");
    expect(fake.getListenerCount()).toBe(1);

    // Main frame landing on the whitelisted host aborts immediately without waiting for load
    fake.navigateMain("https://allowed.example.com/room/123");
    const result = await promise;

    expect(result).toEqual({
      whitelisted: true,
      url: "https://allowed.example.com/room/123",
    });
    expect(fake.getListenerCount()).toBe(0);
  });

  it("resolves non-whitelisted when load completes and cleans up listener", async () => {
    const fake = createFakePopupPage("https://offer.example.net/promo");
    const promise = waitForPopupLoadOrWhitelist(
      fake.page,
      15_000,
      (u) => u.includes("allowed.example.com"),
    );

    fake.finishLoad();
    const result = await promise;

    expect(result).toEqual({
      whitelisted: false,
      url: "https://offer.example.net/promo",
    });
    expect(fake.getListenerCount()).toBe(0);
  });
});

describe("withPopupDeadline", () => {
  it("resolves normally when work finishes before the deadline", async () => {
    const onTimeout = vi.fn();
    const res = await withPopupDeadline(async () => "captured", 500, onTimeout);
    expect(res).toEqual({ timedOut: false, value: "captured" });
    expect(onTimeout).not.toHaveBeenCalled();
  });

  it("fires onTimeout and returns timedOut=true when a popup hangs past deadline", async () => {
    const onTimeout = vi.fn();
    let rejectLate: ((err: Error) => void) | null = null;
    const hungWork = () =>
      new Promise<string>((_resolve, reject) => {
        rejectLate = reject;
      });

    const res = await withPopupDeadline(hungWork, 30, onTimeout);
    expect(res).toEqual({ timedOut: true, value: null });
    expect(onTimeout).toHaveBeenCalledTimes(1);

    // Late rejection after tab close must not produce an unhandled rejection
    rejectLate?.(new Error("Target page closed"));
    await new Promise((r) => setTimeout(r, 10));
  });
});

describe("PopunderHunter whitelist ordering", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("checks isWhitelisted before running ONNX inference in processCapturedAd", async () => {
    mockIsWhitelisted.mockReturnValue(true);

    const hunter = new PopunderHunter({
      hunterType: "trafficstars",
      displayName: "TrafficStars",
      alertType: "trafficstars",
      targetsFile: "trafficstars.json",
      configTargetsKey: "trafficstarsTargets",
      fallbackTargets: [],
    });

    const result = await (hunter as any).processCapturedAd(
      {
        name: "publisher.example.org",
        url: "https://publisher.example.org/",
        maxClicks: 3,
        maxPopups: 2,
      },
      "https://tracker.example.org/go",
      Buffer.from("fake-png"),
      "<html></html>",
      ["https://tracker.example.org/go", "https://allowed.example.com/live"],
      createEmptySignals(),
      false,
    );

    expect(result).toBeNull();
    expect(mockIsWhitelisted).toHaveBeenCalledWith(
      "https://allowed.example.com/live",
    );
    expect(mockRunInference).not.toHaveBeenCalled();
    expect(mockLogHunterEvent).toHaveBeenCalledWith(
      "trafficstars",
      "whitelisted",
      "Whitelisted: https://allowed.example.com/live",
      expect.objectContaining({
        target: "publisher.example.org",
        final_url: "https://allowed.example.com/live",
      }),
    );
  });
});
