import { describe, expect, it, vi } from "vitest";
import {
  WebPushInboxService,
  shouldReplayPushSourceUrl,
} from "../../../src/services/hunters/webPushInboxService.js";

describe("WebPushInboxService helpers & bindings", () => {
  it("only replays reusable sourceUrl entries for typosquat candidates", () => {
    expect(
      shouldReplayPushSourceUrl(
        "typosquat",
        "http://typo.example.com/",
        "https://trap.example.org/p?tok=1"
      )
    ).toBe(true);

    // Same URL should not replay
    expect(
      shouldReplayPushSourceUrl(
        "typosquat",
        "https://trap.example.org/",
        "https://trap.example.org/"
      )
    ).toBe(false);

    // Single-use popunder ad click URLs should not replay
    expect(
      shouldReplayPushSourceUrl(
        "clickadilla",
        "https://adnet.example.org/click/once",
        "https://trap.example.net/?lpkey=abc"
      )
    ).toBe(false);
  });

  it("registers exposeBinding handlers that grant permissions and capture traces for main and iframe origins", async () => {
    const bindings = new Map<
      string,
      (source: { frame?: { url(): string } }, ...args: unknown[]) => Promise<unknown>
    >();
    const grantPermissions = vi.fn(async () => {});
    const fakeContext = {
      exposeBinding: vi.fn(
        async (
          name: string,
          fn: (source: { frame?: { url(): string } }, ...args: unknown[]) => Promise<unknown>
        ) => {
          bindings.set(name, fn);
        }
      ),
      grantPermissions,
      on: vi.fn(),
    };

    const service = new WebPushInboxService();
    const visitState = {
      lastPushActivityAt: 0,
      swUrl: null as string | null,
      collectorUrl: null as string | null,
      channelId: null as string | null,
      fcmEndpoint: null as string | null,
      grantedOrigins: new Set<string>(),
      traceEvents: [] as string[],
    };
    (service as any).activeVisitState = visitState;

    await (service as any).attachContextRoutesAndListeners(fakeContext);

    expect(bindings.has("__pwGrantNotif")).toBe(true);
    expect(bindings.has("__pwPushTrace")).toBe(true);

    // Grant from a cross-origin iframe
    await bindings.get("__pwGrantNotif")!({
      frame: { url: () => "https://iframe-push.example.org/prompt" },
    });
    expect(grantPermissions).toHaveBeenCalledWith(["notifications"], {
      origin: "https://iframe-push.example.org",
    });

    // Trace SW registration & FCM endpoint from iframe
    await bindings.get("__pwPushTrace")!(
      { frame: { url: () => "https://iframe-push.example.org/prompt" } },
      "sw_register",
      "/sw.js"
    );
    await bindings.get("__pwPushTrace")!(
      { frame: { url: () => "https://iframe-push.example.org/prompt" } },
      "push_subscribe_ok",
      "https://fcm.googleapis.com/fcm/send/sample-token"
    );

    expect(visitState.swUrl).toBe("https://iframe-push.example.org/sw.js");
    expect(visitState.fcmEndpoint).toBe(
      "https://fcm.googleapis.com/fcm/send/sample-token"
    );
    expect(visitState.traceEvents).toEqual([
      "sw_register:/sw.js",
      "push_subscribe_ok:https://fcm.googleapis.com/fcm/send/sample-token",
    ]);
  });
});
