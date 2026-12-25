import { describe, expect, it } from "vitest";
import {
  WEBPUSH_FCM_PROXY_BYPASS,
  buildWebPushProxyConfig,
  detectPushTrapInHtml,
  evaluatePushCandidateDetection,
  extractFallbackClickUrl,
  extractOrigin,
  extractRefererFromRedirectPath,
  formatPushFailureError,
  isNotificationExpired,
  parseSubscriptionPost,
} from "../../src/utils/webPushUtils.js";

describe("webPushUtils", () => {
  describe("extractOrigin", () => {
    it("normalizes valid http and https URLs to lowercase origins", () => {
      expect(extractOrigin("https://ClaimDepo.com/new/sys?sub1=abc")).toBe(
        "https://claimdepo.com"
      );
      expect(extractOrigin("http://127.0.0.1:8080/sw.js")).toBe(
        "http://127.0.0.1:8080"
      );
    });

    it("rejects non-http(s) and malformed URLs", () => {
      expect(extractOrigin("chrome-error://chromewebdata/")).toBeNull();
      expect(extractOrigin("javascript:alert(1)")).toBeNull();
      expect(extractOrigin("not-a-url")).toBeNull();
      expect(extractOrigin("")).toBeNull();
    });
  });

  describe("detectPushTrapInHtml", () => {
    it("detects click-gated dlserve.ai push traps", () => {
      const html = `
        <html><body>
          <button>Finish Verification</button>
          <script src="https://cdn.dlserve.ai/sdk/v1/loader.js"></script>
        </body></html>
      `;
      const result = detectPushTrapInHtml(html, "https://claimdepo.com/new/sys");
      expect(result).toEqual({
        isPushTrap: true,
        reason: "html_sdk:dlserve.ai",
      });
    });

    it("detects pushub.net and notix SDK markers", () => {
      expect(
        detectPushTrapInHtml(
          `<script src="https://cdn.pushub.net/sw.js"></script>`,
          "https://trap.example"
        )
      ).toEqual({ isPushTrap: true, reason: "html_sdk:pushub.net" });

      expect(
        detectPushTrapInHtml(
          `<script src="https://notix.io/ent/current/enot.min.js"></script>`,
          "https://trap.example"
        )
      ).toEqual({ isPushTrap: true, reason: "html_sdk:notix" });
    });

    it("detects Notification.requestPermission paired with a push-trap lure or sw.js", () => {
      const lureHtml = `
        <html><body>
          <h1>Click Allow to continue</h1>
          <script>btn.onclick = () => Notification.requestPermission();</script>
        </body></html>
      `;
      expect(detectPushTrapInHtml(lureHtml, "https://verify.example/gate")).toEqual({
        isPushTrap: true,
        reason: "html_push_api_lure",
      });

      const swHtml = `
        <script>
          navigator.serviceWorker.register('/sw.js').then(r => r.pushManager.subscribe({userVisibleOnly:true}));
        </script>
      `;
      expect(detectPushTrapInHtml(swHtml, "https://push.example/")).toEqual({
        isPushTrap: true,
        reason: "html_push_api_sw",
      });
    });

    it("does not flag ordinary clean pages", () => {
      const cleanHtml = `
        <html><body>
          <h1>Welcome to our blog</h1>
          <p>Turn on notifications in your phone settings for updates.</p>
          <script>console.log("hello");</script>
        </body></html>
      `;
      expect(detectPushTrapInHtml(cleanHtml, "https://blog.example/post")).toEqual({
        isPushTrap: false,
        reason: null,
      });

      const benignPwa = `
        <html><body>
          <h1>Weather App</h1>
          <script>navigator.serviceWorker.register('/service-worker.js');</script>
        </body></html>
      `;
      expect(detectPushTrapInHtml(benignPwa, "https://weather.example/")).toEqual({
        isPushTrap: false,
        reason: null,
      });
    });
  });

  describe("parseSubscriptionPost", () => {
    it("parses captured dlserve.ai JSON subscription payload", () => {
      const body = JSON.stringify({
        endpoint: "https://fcm.googleapis.com/fcm/send/cAbCdEf123:APA91bTestToken",
        keys: { p256dh: "BNcRdreALRFXTkOOUHK1EtK2wtaz5Ry4YfYCA_0QTpQ", auth: "tBHItJI5svbpez7KI4CCXg" },
        channel_id: "965920",
        pull: true,
      });
      const parsed = parseSubscriptionPost(
        "https://t.dlserve.ai/collect/subscribe?v=2",
        body
      );
      expect(parsed).toEqual({
        collectorUrl: "https://t.dlserve.ai/collect/subscribe",
        channelId: "965920",
        fcmEndpoint:
          "https://fcm.googleapis.com/fcm/send/cAbCdEf123:APA91bTestToken",
      });
    });

    it("extracts nested subscription endpoint and query-string zone fallback", () => {
      const body = JSON.stringify({
        subscription: {
          endpoint: "https://fcm.googleapis.com/fcm/send/nestedToken999",
          keys: { p256dh: "abc", auth: "def" },
        },
      });
      const parsed = parseSubscriptionPost(
        "https://collector.example/sub?zone_id=z42",
        body
      );
      expect(parsed).toEqual({
        collectorUrl: "https://collector.example/sub",
        channelId: "z42",
        fcmEndpoint: "https://fcm.googleapis.com/fcm/send/nestedToken999",
      });
    });

    it("ignores unrelated POST bodies", () => {
      expect(
        parseSubscriptionPost(
          "https://analytics.example/event",
          JSON.stringify({ event: "pageview", ts: 12345 })
        )
      ).toBeNull();
    });
  });

  describe("extractFallbackClickUrl", () => {
    it("extracts direct, nested, JSON-encoded, and relative URLs", () => {
      expect(
        extractFallbackClickUrl({ click_url: "https://t.dlserve.ai/c/abc123" })
      ).toBe("https://t.dlserve.ai/c/abc123");

      expect(
        extractFallbackClickUrl({
          custom: { launchURL: "https://redirect.example/offer?k=1" },
        })
      ).toBe("https://redirect.example/offer?k=1");

      expect(
        extractFallbackClickUrl(
          JSON.stringify({ url: "/c/relative-token" }),
          "https://claimdepo.com"
        )
      ).toBe("https://claimdepo.com/c/relative-token");
    });

    it("rejects non-http protocols and missing URLs", () => {
      expect(
        extractFallbackClickUrl({ url: "javascript:void(0)" }, "https://a.test")
      ).toBeNull();
      expect(extractFallbackClickUrl({ title: "Hi" })).toBeNull();
      expect(extractFallbackClickUrl(null)).toBeNull();
    });
  });

  describe("isNotificationExpired", () => {
    it("enforces TTL based on maxAgeMin", () => {
      const now = new Date("2026-12-18T15:00:00Z");
      expect(isNotificationExpired("2026-12-18T14:30:00Z", 60, now)).toBe(false);
      expect(isNotificationExpired("2026-12-18T13:59:59Z", 60, now)).toBe(true);
      expect(isNotificationExpired("not-a-date", 60, now)).toBe(true);
    });
  });

  describe("buildWebPushProxyConfig", () => {
    it("keeps hunterProxy credentials and bypasses only Google FCM by default", () => {
      const cfg = buildWebPushProxyConfig({
        server: "http://proxy.internal:8080",
        username: "u",
        password: "p",
      });
      expect(cfg).toEqual({
        server: "http://proxy.internal:8080",
        username: "u",
        password: "p",
        bypass: WEBPUSH_FCM_PROXY_BYPASS,
      });
    });

    it("merges deduplicated extraBypass entries for local E2E testing", () => {
      const cfg = buildWebPushProxyConfig(
        { server: "http://proxy.internal:8080" },
        "127.0.0.1, localhost, mtalk.google.com"
      );
      expect(cfg.bypass).toBe(
        "mtalk.google.com,android.clients.google.com,*.googleapis.com,127.0.0.1,localhost"
      );
    });
  });

  describe("evaluatePushCandidateDetection", () => {
    it("rejects bare Notification.requestPermission on ordinary retail HTML", () => {
      const retailHtml = `
        <html><body>
          <h1>Spring Sale — Shop Now</h1>
          <p>Sign up for deals and order updates.</p>
          <script src="https://cdn.shop.example.com/app.js"></script>
        </body></html>
      `;
      expect(
        evaluatePushCandidateDetection({
          html: retailHtml,
          url: "https://shop.example.com/",
          signals: { notificationPermissionRequested: true, pushSubscribeRequested: false },
        })
      ).toEqual({ isPushTrap: false, reason: null });
    });

    it("prioritizes push-ad SDK detection and accepts pushSubscribeRequested or corroborated permission prompts", () => {
      expect(
        evaluatePushCandidateDetection({
          html: `<script src="https://cdn.dlserve.ai/sdk.js"></script>`,
          url: "https://trap.example.com/offer",
          signals: { notificationPermissionRequested: true },
        })
      ).toEqual({ isPushTrap: true, reason: "html_sdk:dlserve.ai" });

      expect(
        evaluatePushCandidateDetection({
          html: `<html><body>News</body></html>`,
          url: "https://news.example.org/p/1",
          signals: { pushSubscribeRequested: true },
        })
      ).toEqual({ isPushTrap: true, reason: "signal_push_subscribe" });

      expect(
        evaluatePushCandidateDetection({
          html: `<html><body><p>Click Allow to continue</p></body></html>`,
          url: "https://gate.example.net/",
          signals: { notificationPermissionRequested: true },
        })
      ).toEqual({
        isPushTrap: true,
        reason: "signal_notification_permission_lure",
      });

      expect(
        evaluatePushCandidateDetection({
          html: `<script>navigator.serviceWorker.register('/sw.js')</script>`,
          url: "https://push.example.net/",
          signals: { notificationPermissionRequested: true },
        })
      ).toEqual({
        isPushTrap: true,
        reason: "signal_notification_permission_sw",
      });
    });
  });

  describe("extractRefererFromRedirectPath", () => {
    it("picks the most recent upstream hop before finalUrl and falls back safely", () => {
      expect(
        extractRefererFromRedirectPath(
          [
            "https://entry.example.com/",
            "https://hop.example.org/go",
            "https://final.example.net/trap",
          ],
          "https://final.example.net/trap"
        )
      ).toBe("https://hop.example.org/go");

      expect(
        extractRefererFromRedirectPath(
          ["https://final.example.net/trap"],
          "https://final.example.net/trap",
          "https://entry.example.com/"
        )
      ).toBe("https://entry.example.com/");

      expect(
        extractRefererFromRedirectPath(
          ["https://final.example.net/trap"],
          "https://final.example.net/trap",
          "https://final.example.net/trap"
        )
      ).toBeUndefined();
    });
  });

  describe("formatPushFailureError", () => {
    it("formats trace details concisely and truncates overly long traces cleanly", () => {
      expect(
        formatPushFailureError({
          clicked: true,
          replayedSource: false,
          traceEvents: ["requestPermission:perm_before=default", "sw_register:/sw.js"],
        })
      ).toBe(
        "no_fcm_subscription_created (clicked=true, replayed=false, traces=requestPermission:perm_before=default,sw_register:/sw.js)"
      );

      const longMsg = formatPushFailureError({
        clicked: false,
        replayedSource: true,
        traceEvents: Array.from({ length: 12 }, (_, i) => `ev_${i}:${"x".repeat(60)}`),
      });
      expect(longMsg.length).toBeLessThanOrEqual(400);
      expect(longMsg.endsWith("...)")).toBe(true);
    });
  });
});
