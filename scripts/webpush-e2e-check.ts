import "dotenv/config";
import crypto from "crypto";
import fs from "fs/promises";
import http from "http";
import os from "os";
import path from "path";
import { setTimeout as delay } from "timers/promises";
import pool from "../src/dbPool.js";
import { WebPushInboxService } from "../src/services/hunters/webPushInboxService.js";

const b64u = (buf: Buffer | string) => Buffer.from(buf).toString("base64url");

function createVapidKeys() {
  const ecdh = crypto.createECDH("prime256v1");
  ecdh.generateKeys();
  const pubRaw = ecdh.getPublicKey();
  const privKey = crypto.createPrivateKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: b64u(pubRaw.subarray(1, 33)),
      y: b64u(pubRaw.subarray(33, 65)),
      d: b64u(ecdh.getPrivateKey()),
    },
    format: "jwk",
  });
  return { pubRaw, privKey };
}

function makeVapidAuth(
  endpointUrl: string,
  pubRaw: Buffer,
  privKey: crypto.KeyObject
): string {
  const origin = new URL(endpointUrl).origin;
  const header = b64u(JSON.stringify({ typ: "JWT", alg: "ES256" }));
  const payload = b64u(
    JSON.stringify({
      aud: origin,
      exp: Math.floor(Date.now() / 1000) + 3600,
      sub: "mailto:webpush-e2e@example.com",
    })
  );
  const unsigned = `${header}.${payload}`;
  const sig = crypto.sign("sha256", Buffer.from(unsigned), {
    key: privKey,
    dsaEncoding: "ieee-p1363",
  });
  return `vapid t=${unsigned}.${b64u(sig)}, k=${b64u(pubRaw)}`;
}

function encryptWebPush(
  plaintext: string,
  p256dhB64u: string,
  authB64u: string
): Buffer {
  const uaPub = Buffer.from(p256dhB64u, "base64url");
  const authSecret = Buffer.from(authB64u, "base64url");

  const asEcdh = crypto.createECDH("prime256v1");
  asEcdh.generateKeys();
  const asPub = asEcdh.getPublicKey();
  const sharedSecret = asEcdh.computeSecret(uaPub);

  const keyInfo = Buffer.concat([Buffer.from("WebPush: info\0"), uaPub, asPub]);
  const ikm = Buffer.from(
    crypto.hkdfSync("sha256", sharedSecret, authSecret, keyInfo, 32)
  );
  const salt = crypto.randomBytes(16);
  const cek = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: aes128gcm\0"), 16)
  );
  const nonce = Buffer.from(
    crypto.hkdfSync("sha256", ikm, salt, Buffer.from("Content-Encoding: nonce\0"), 12)
  );

  const padded = Buffer.concat([Buffer.from(plaintext, "utf8"), Buffer.from([0x02])]);
  const cipher = crypto.createCipheriv("aes-128-gcm", cek, nonce);
  const ciphertext = Buffer.concat([cipher.update(padded), cipher.final()]);
  const tag = cipher.getAuthTag();

  const rs = Buffer.alloc(4);
  rs.writeUInt32BE(4096, 0);
  const header = Buffer.concat([salt, rs, Buffer.from([asPub.length]), asPub]);
  return Buffer.concat([header, ciphertext, tag]);
}

async function main(): Promise<void> {
  const { pubRaw, privKey } = createVapidKeys();
  const vapidPubB64u = b64u(pubRaw);
  const expectedToken = `e2e-click-${Date.now()}`;
  const state: {
    capturedSub: {
      endpoint: string;
      keys: { p256dh: string; auth: string };
    } | null;
    swAdFetchHeaders: Record<string, string | string[] | undefined> | null;
    swNavInfo: Record<string, unknown> | null;
    expectedClickUrl: string;
  } = {
    capturedSub: null,
    swAdFetchHeaders: null,
    swNavInfo: null,
    expectedClickUrl: "",
  };

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");

    if (req.method === "POST" && reqUrl.pathname === "/collect/subscribe") {
      let body = "";
      req.on("data", (chunk) => {
        body += chunk;
      });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(body) as {
            endpoint: string;
            keys: { p256dh: string; auth: string };
          };
          state.capturedSub = parsed;
        } catch {
          // Ignore
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
      return;
    }

    if (reqUrl.pathname === "/collect/ad") {
      state.swAdFetchHeaders = { ...req.headers };
      try {
        state.swNavInfo = JSON.parse(reqUrl.searchParams.get("nav") || "{}");
      } catch {
        state.swNavInfo = null;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          title: "Security Warning (E2E)",
          body: "Your PC needs immediate attention",
          click_url: state.expectedClickUrl,
        })
      );
      return;
    }

    if (reqUrl.pathname === "/sw.js") {
      res.writeHead(200, { "Content-Type": "application/javascript" });
      res.end(`
        self.addEventListener('install', () => self.skipWaiting());
        self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

        let latestClickUrl = null;

        self.addEventListener('push', (event) => {
          const msg = event.data ? event.data.json() : {};
          const nav = {
            ua: navigator.userAgent,
            platform: navigator.platform,
            uadPlatform: navigator.userAgentData ? navigator.userAgentData.platform : null,
          };
          event.waitUntil(
            fetch('/collect/ad?wake=' + encodeURIComponent(msg.wake_token || '') + '&nav=' + encodeURIComponent(JSON.stringify(nav)))
              .then((r) => r.json())
              .then((ad) => {
                latestClickUrl = ad.click_url;
                return self.registration.showNotification(ad.title, {
                  body: ad.body,
                  tag: 'e2e-pull-tag',
                  data: { wake: msg.wake_token },
                });
              })
          );
        });

        self.addEventListener('notificationclick', (event) => {
          event.notification.close();
          const target = latestClickUrl;
          if (target) {
            event.waitUntil(self.clients.openWindow(target));
          }
        });
      `);
      return;
    }

    // Click-gated trap page mimicking claimdepo.com / dlserve.ai
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<!doctype html>
      <html>
        <head><title>Verification</title></head>
        <body>
          <h1>Click Finish Verification to continue</h1>
          <button id="verifyBtn">Finish Verification</button>
          <script>
            document.getElementById('verifyBtn').addEventListener('click', async () => {
              const perm = await Notification.requestPermission();
              if (perm !== 'granted') return;
              const reg = await navigator.serviceWorker.register('/sw.js');
              await navigator.serviceWorker.ready;
              const vapid = ${JSON.stringify(vapidPubB64u)};
              const bin = atob(vapid.replace(/-/g, '+').replace(/_/g, '/'));
              const key = new Uint8Array(bin.length);
              for (let i = 0; i < bin.length; i++) key[i] = bin.charCodeAt(i);
              const sub = await reg.pushManager.subscribe({
                userVisibleOnly: true,
                applicationServerKey: key,
              });
              const payload = Object.assign({}, sub.toJSON(), {
                channel_id: 'e2e-pull-channel',
                pull: true,
              });
              await fetch('/collect/subscribe', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload),
              });
            });
          </script>
        </body>
      </html>`);
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  if (!address || typeof address === "string") {
    throw new Error("Failed to bind local E2E server");
  }
  const testOrigin = `http://127.0.0.1:${address.port}`;
  state.expectedClickUrl = `${testOrigin}/c/${expectedToken}`;
  const tempProfile = await fs.mkdtemp(path.join(os.tmpdir(), "webpush-e2e-"));

  const inbox = new WebPushInboxService({
    profileDir: tempProfile,
    extraProxyBypass: "127.0.0.1,localhost",
    patientWaitMs: 6_000,
    disableWatchdog: true,
  });

  try {
    console.log(`[e2e] Starting WebPushInboxService against ${testOrigin}...`);
    await inbox.start();

    const enqueued = inbox.enqueueCandidate({
      trapUrl: `${testOrigin}/gate`,
      origin: testOrigin,
      sourceHunter: "e2e_test",
      sourceUrl: `${testOrigin}/gate`,
      detectionReason: "html_sdk:dlserve.ai",
    });
    if (!enqueued) {
      throw new Error("enqueueCandidate returned false");
    }

    // Wait for subscription to reach Postgres as active
    const subDeadline = Date.now() + 45_000;
    let subRow: {
      id: number;
      status: string;
      collector_url: string | null;
      channel_id: string | null;
      fcm_endpoint: string | null;
    } | null = null;

    while (Date.now() < subDeadline) {
      const res = await pool.query<{
        id: number;
        status: string;
        collector_url: string | null;
        channel_id: string | null;
        fcm_endpoint: string | null;
      }>(
        `SELECT id, status, collector_url, channel_id, fcm_endpoint
         FROM webpush_subscriptions
         WHERE origin = $1`,
        [testOrigin]
      );
      if (res.rows[0]?.status === "active" && state.capturedSub) {
        subRow = res.rows[0];
        break;
      }
      await delay(500);
    }

    const sub = state.capturedSub;
    if (!subRow || !sub) {
      throw new Error("Timed out waiting for real FCM subscription");
    }
    console.log("[e2e] Subscription active in Postgres:", {
      id: subRow.id,
      collector: subRow.collector_url,
      channel: subRow.channel_id,
      endpointPrefix: subRow.fcm_endpoint?.slice(0, 60),
    });

    // Wait 2.5s before sending push (FCM returns 410 Gone if pushed immediately)
    await delay(2_500);

    const wakePayload = JSON.stringify({ wake_token: "wake-e2e-999" });
    const encrypted = encryptWebPush(
      wakePayload,
      sub.keys.p256dh,
      sub.keys.auth
    );
    const vapidHeader = makeVapidAuth(sub.endpoint, pubRaw, privKey);

    console.log("[e2e] Sending encrypted RFC 8291 push via real Google FCM...");
    const pushRes = await fetch(sub.endpoint, {
      method: "POST",
      headers: {
        Authorization: vapidHeader,
        TTL: "60",
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream",
      },
      body: new Uint8Array(encrypted),
    });
    console.log(`[e2e] Google FCM response: ${pushRes.status} ${pushRes.statusText}`);
    if (pushRes.status < 200 || pushRes.status >= 300) {
      throw new Error(`FCM push failed with status ${pushRes.status}`);
    }

    // Wait for notification capture + main-world SW openWindow extraction in Postgres
    const notifDeadline = Date.now() + 25_000;
    let notifRow: {
      id: string;
      title: string | null;
      body: string | null;
      click_url: string | null;
      extraction_method: string;
      status: string;
    } | null = null;

    while (Date.now() < notifDeadline) {
      const res = await pool.query<{
        id: string;
        title: string | null;
        body: string | null;
        click_url: string | null;
        extraction_method: string;
        status: string;
      }>(
        `SELECT id, title, body, click_url, extraction_method, status
         FROM webpush_notifications
         WHERE origin = $1
         ORDER BY id DESC
         LIMIT 1`,
        [testOrigin]
      );
      if (res.rows[0]) {
        notifRow = res.rows[0];
        break;
      }
      await delay(500);
    }

    if (!notifRow) {
      throw new Error("Timed out waiting for webpush_notifications row");
    }

    console.log("[e2e] Captured notification row:", notifRow);
    console.log("[e2e] SW /collect/ad request headers:", {
      userAgent: state.swAdFetchHeaders?.["user-agent"],
      secChUaPlatform: state.swAdFetchHeaders?.["sec-ch-ua-platform"],
      swNavInfo: state.swNavInfo,
    });

    if (notifRow.click_url !== state.expectedClickUrl) {
      throw new Error(
        `Click URL mismatch: expected ${state.expectedClickUrl}, got ${notifRow.click_url}`
      );
    }
    if (notifRow.extraction_method !== "open_window") {
      throw new Error(
        `Expected extraction_method='open_window', got '${notifRow.extraction_method}'`
      );
    }
    if (notifRow.status !== "queued") {
      throw new Error(`Expected status='queued', got '${notifRow.status}'`);
    }

    const swUa = String(state.swAdFetchHeaders?.["user-agent"] ?? "");
    const swPlatformHeader = state.swAdFetchHeaders?.["sec-ch-ua-platform"];
    if (!swUa.includes("Windows NT 10.0; Win64; x64")) {
      throw new Error(`SW User-Agent was not spoofed to Windows: ${swUa}`);
    }
    // Chrome omits Sec-CH-UA-Platform on plain http://127.0.0.1 (sent over HTTPS);
    // verify it if present and always verify navigator.userAgentData.platform below.
    if (swPlatformHeader !== undefined && String(swPlatformHeader) !== '"Windows"') {
      throw new Error(
        `SW Sec-CH-UA-Platform was not "Windows": ${String(swPlatformHeader)}`
      );
    }
    if (
      !String(state.swNavInfo?.ua ?? "").includes("Windows NT 10.0; Win64; x64") ||
      state.swNavInfo?.platform !== "Win32" ||
      state.swNavInfo?.uadPlatform !== "Windows"
    ) {
      throw new Error(
        `SW navigator spoof mismatch: ${JSON.stringify(state.swNavInfo)}`
      );
    }

    console.log("✅ Web Push real-FCM E2E check PASSED (Windows SW spoof + pull-on-wake + openWindow extraction)!");
  } finally {
    await inbox.stop().catch(() => {});
    server.close();
    await pool
      .query(`DELETE FROM webpush_notifications WHERE origin = $1`, [testOrigin])
      .catch(() => {});
    await pool
      .query(`DELETE FROM webpush_subscriptions WHERE origin = $1`, [testOrigin])
      .catch(() => {});
    await pool
      .query(
        `DELETE FROM hunter_events WHERE hunter_type = 'webpush' AND details::text LIKE $1`,
        [`%${testOrigin}%`]
      )
      .catch(() => {});
    await fs.rm(tempProfile, { recursive: true, force: true }).catch(() => {});
    await pool.end().catch(() => {});
  }
}

main().catch((err) => {
  console.error("❌ Web Push E2E check FAILED:", err);
  process.exit(1);
});
