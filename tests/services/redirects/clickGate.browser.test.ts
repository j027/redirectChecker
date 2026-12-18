import http from "http";
import type { AddressInfo } from "net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { Browser } from "patchright";
import { BrowserManagerService } from "../../../src/services/browser/browserManagerService.js";
import { followClickGates } from "../../../src/utils/clickGate.js";
import { trackRedirectionPath } from "../../../src/utils/playwrightUtilities.js";
import { hunterService } from "../../../src/services/hunters/hunterService.js";

/**
 * Local real-Chrome fixture mirroring itshappyfinds.com:
 *   1. Gate server (port A) renders a fake age gate that sets an `lpik` cookie
 *      and exposes 4 buttons calling `goToOffer()` -> `/click?lp=1`.
 *   2. `/click?lp=1` verifies both the `lpik` cookie and `Referer` from the gate,
 *      returning HTTP 200 with a 2.5s client-side JS redirect to offer server (port B).
 *   3. Offer server (port B, distinct host `localhost` vs `127.0.0.1`) serves the
 *      final landing page.
 */
describe("Click-gate interstitial browser integration", () => {
  let gateServer: http.Server;
  let offerServer: http.Server;
  let gateBase: string;
  let offerUrl: string;
  let browser: Browser;
  let sawCookie = false;
  let sawReferer = false;

  beforeAll(async () => {
    offerServer = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<!doctype html><html><body><h1>Final Offer Landing</h1></body></html>");
    });
    await new Promise<void>((resolve) =>
      offerServer.listen(0, "127.0.0.1", resolve),
    );
    const offerPort = (offerServer.address() as AddressInfo).port;
    // Use localhost for the offer host so hostname differs from 127.0.0.1 gate host
    offerUrl = `http://localhost:${offerPort}/landers/scam-final/`;

    gateServer = http.createServer((req, res) => {
      const reqUrl = new URL(req.url || "/", "http://127.0.0.1");

      if (reqUrl.pathname === "/click" && reqUrl.searchParams.get("lp") === "1") {
        const cookie = req.headers.cookie || "";
        const referer = req.headers.referer || "";
        sawCookie = cookie.includes("lpik=valid-jwt-token");
        sawReferer = referer.includes("/022a41f3");

        if (!sawCookie || !sawReferer) {
          res.writeHead(403, { "Content-Type": "text/plain" });
          res.end("missing gate cookie or referer");
          return;
        }

        // Return 200 with delayed client-side JS redirect (>2s to prove host-leave wait works)
        res.writeHead(200, { "Content-Type": "text/html" });
        res.end(`<!doctype html><html><body>
          <script>
            setTimeout(function() {
              window.location.href = ${JSON.stringify(offerUrl)};
            }, 2500);
          </script>
        </body></html>`);
        return;
      }

      res.writeHead(200, {
        "Content-Type": "text/html",
        "Set-Cookie": "lpik=valid-jwt-token; Path=/; Max-Age=60",
      });
      res.end(`<!doctype html>
        <html lang="en">
        <head><base href="//127.0.0.1:${(gateServer.address() as AddressInfo).port}/landers/age_gate/"><title>P0rnhub.com</title></head>
        <body>
          <span onclick="goToOffer()">Notice to Users</span>
          <a href="javascript:void(0);" onclick="goToOffer()">Notice to Law Enforcement</a>
          <button onclick="goToOffer()">I am 18 or older - Enter</button>
          <button onclick="goToOffer()">I am under 18 - Exit</button>
          <script>
            function goToOffer() {
              window.location.href = ${JSON.stringify(`${gateBase}/click?lp=1`)};
            }
          </script>
        </body></html>`);
    });

    await new Promise<void>((resolve) =>
      gateServer.listen(0, "127.0.0.1", resolve),
    );
    const gatePort = (gateServer.address() as AddressInfo).port;
    gateBase = `http://127.0.0.1:${gatePort}`;

    browser = await BrowserManagerService.createBrowser(false);
  });

  afterAll(async () => {
    await BrowserManagerService.closeBrowser(browser);
    gateServer?.close();
    offerServer?.close();
  });

  it("follows the age gate with cookies and Referer, survives a 2.5s client-side /click?lp=1 hop, and preserves the gate in redirectPath", async () => {
    const context = await browser.newContext();
    const page = await context.newPage();
    try {
      const gateUrl = `${gateBase}/022a41f3?SiteName=Pornhub`;
      const tracker = await trackRedirectionPath(page, gateUrl);
      await page.goto(gateUrl, { waitUntil: "load" });

      const result = await followClickGates(page, { settleMs: 500 });
      const path = tracker.getPath();

      expect(result.hops).toBe(1);
      expect(result.followedUrls).toEqual([`${gateBase}/click?lp=1`]);
      expect(result.gatedByHumanCheck).toBe(false);
      expect(sawCookie).toBe(true);
      expect(sawReferer).toBe(true);
      expect(page.url()).toBe(offerUrl);

      // Gate entry, /click?lp=1, and final offer are all in redirectionPath
      expect(path).toContain(gateUrl);
      expect(path).toContain(`${gateBase}/click?lp=1`);
      expect(path[path.length - 1]).toBe(offerUrl);

      // findCloakerCandidate walks back over same-host /click?lp=1 to pick the entry gate URL
      expect(hunterService.findCloakerCandidate(path, offerUrl)).toBe(gateUrl);
    } finally {
      await context.close().catch(() => {});
    }
  }, 30_000);
});
