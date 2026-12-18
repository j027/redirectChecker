import { describe, it, expect, vi } from "vitest";
import type { Page } from "patchright";
import {
  extractClickGateTarget,
  followClickGates,
  hasHumanCheck,
} from "../../src/utils/clickGate.js";

// Real fake Pornhub age gate observed on itshappyfinds.com: includes <base href>,
// leaked PHP warnings, four onclick="goToOffer()" controls, and two void(0) links.
const AGE_GATE_HTML = `<!DOCTYPE html>
<html lang="en">
<head><base href="//itshappyfinds.com/landers/pornhub_notification_adult_(8)/pornhub notification/">
  <title>P0rnhub.com</title>
</head>
<body>
  <b>Warning</b>: include(mp.php): Failed to open stream in <b>/app/public/landers/index.php</b>
  <div class="dialog-box">
    <span class="notice-btn" onclick="goToOffer()">Notice to Users</span>
    <a class="orange-link" href="javascript:void(0);" onclick="goToOffer()">Notice to Law Enforcement</a>
    <button class="btn-enter" onclick="goToOffer()">I am 18 or older - Enter</button>
    <button class="btn-exit" onclick="goToOffer()">I am under 18 - Exit</button>
    <a class="orange-link" href="javascript:void(0);">parental controls page</a>
    <a class="orange-link bold" href="javascript:void(0);">Terms of Service</a>
  </div>
<script>
function goToOffer() {
    window.location.href = 'https://itshappyfinds.com/click?lp=1';
}
</script>
</body>
</html>`;

const GATE_URL =
  "https://itshappyfinds.com/022a41f3d33f41eba318d79e2dc22632?SiteName=Pornhub";

describe("extractClickGateTarget", () => {
  it("returns the shared target of the real itshappyfinds.com fake age gate", () => {
    expect(extractClickGateTarget(AGE_GATE_HTML, GATE_URL)).toEqual({
      target: "https://itshappyfinds.com/click?lp=1",
      handlerCount: 4,
    });
  });

  it("handles inline location assignments and relative URLs", () => {
    const html = `
      <button onclick="location.href='/go?x=1&amp;y=2'">Yes</button>
      <a href="javascript:window.location.replace('/go?x=1&amp;y=2')">No</a>`;
    expect(extractClickGateTarget(html, "https://a.example/start")?.target).toBe(
      "https://a.example/go?x=1&y=2",
    );
  });

  it("honors <base href> when resolving relative click-gate URLs", () => {
    const html = `
      <head><base href="//cdn.a.example/landers/kit/"></head>
      <button onclick="go()">Enter</button>
      <button onclick="go()">Exit</button>
      <script>function go() { location.href = 'next.php?lp=1'; }</script>`;
    expect(extractClickGateTarget(html, "https://a.example/start")?.target).toBe(
      "https://cdn.a.example/landers/kit/next.php?lp=1",
    );
  });

  it("follows block-body arrows, expression-body arrows, and window.fn handlers", () => {
    const blockArrow = `
      <button onclick="next()">A</button><button onclick="next()">B</button>
      <script>const next = () => { location.assign("https://b.example/"); };</script>`;
    expect(extractClickGateTarget(blockArrow, "https://a.example/")?.target).toBe(
      "https://b.example/",
    );

    const exprArrow = `
      <button onclick="go()">A</button><button onclick="go()">B</button>
      <script>const go = () => window.location.href = "https://c.example/offer";</script>`;
    expect(extractClickGateTarget(exprArrow, "https://a.example/")?.target).toBe(
      "https://c.example/offer",
    );

    const windowFn = `
      <button onclick="window.jump()">A</button><button onclick="jump()">B</button>
      <script>window.jump = function() { self.location.replace("https://d.example/go"); };</script>`;
    expect(extractClickGateTarget(windowFn, "https://a.example/")?.target).toBe(
      "https://d.example/go",
    );
  });

  it("ignores download links and commented-out or scripted onclick snippets", () => {
    const downloadHtml = `
      <a download href="javascript:location.href='https://b.example/file.exe'">A</a>
      <a download="x.zip" onclick="location.href='https://b.example/file.exe'">B</a>`;
    expect(extractClickGateTarget(downloadHtml, "https://a.example/")).toBeNull();

    const commentAndScriptHtml = `
      <!-- <button onclick="location.href='https://b.example/'">A</button> -->
      <script>const tpl = '<button onclick="location.href=\\'https://b.example/\\'">B</button>';</script>
      <button onclick="location.href='https://b.example/'">Only Real One</button>`;
    expect(
      extractClickGateTarget(commentAndScriptHtml, "https://a.example/"),
    ).toBeNull();
  });

  it("ignores pages whose buttons go to different places", () => {
    const html = `
      <button onclick="location.href='https://one.example/'">One</button>
      <button onclick="location.href='https://two.example/'">Two</button>`;
    expect(extractClickGateTarget(html, "https://a.example/")).toBeNull();
  });

  it("ignores a page with a single handler", () => {
    const html = `<button onclick="location.href='https://one.example/'">Go</button>`;
    expect(extractClickGateTarget(html, "https://a.example/")).toBeNull();
  });

  it("ignores pages with no navigating handlers", () => {
    const html = `<a href="javascript:void(0)">x</a><button onclick="alert(1)">y</button>`;
    expect(extractClickGateTarget(html, "https://a.example/")).toBeNull();
  });

  it("does not return the current page", () => {
    const html = `
      <button onclick="location.href='https://a.example/#top'">A</button>
      <button onclick="location.href='https://a.example/'">B</button>`;
    expect(extractClickGateTarget(html, "https://a.example/")).toBeNull();
  });

  it("refuses gates behind real CAPTCHA / anti-bot widgets", () => {
    for (const widget of [
      `<div class="cf-turnstile" data-sitekey="x"></div>`,
      `<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>`,
      `<script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"></script>`,
      `<div class="g-recaptcha" data-sitekey="y"></div>`,
      `<script src="https://js.hcaptcha.com/1/api.js"></script>`,
      `<altcha-widget challengeurl="/challenge"></altcha-widget>`,
      `<script src="https://client-api.arkoselabs.com/v2/api.js"></script>`,
      `<div id="px-captcha"></div>`,
    ]) {
      const html = `${AGE_GATE_HTML}${widget}`;
      expect(hasHumanCheck(html)).toBe(true);
      expect(extractClickGateTarget(html, GATE_URL)).toBeNull();
    }
  });

  it("does not misclassify fake scam verification text without a real CAPTCHA widget", () => {
    const fakeLure = `
      <h1>Verify you are human — I am not a robot</h1>
      <button onclick="go()">Continue</button>
      <button onclick="go()">Allow</button>
      <script>function go() { location.href = 'https://offer.example/go'; }</script>`;
    expect(hasHumanCheck(fakeLure)).toBe(false);
    expect(extractClickGateTarget(fakeLure, "https://gate.example/")?.target).toBe(
      "https://offer.example/go",
    );
  });
});

describe("followClickGates", () => {
  it("navigates via window.location.href and waits for same-host /click?lp=1 to hop off-host", async () => {
    let currentUrl = GATE_URL;
    let currentHtml = AGE_GATE_HTML;
    const waitForUrlCalls: number[] = [];

    const fakePage = {
      url: () => currentUrl,
      content: vi.fn(async () => currentHtml),
      evaluate: vi.fn(async (_fn: unknown, target: string) => {
        // First lands on same-host tracker /click?lp=1
        currentUrl = target;
      }),
      waitForURL: vi.fn(
        async (predicate: (u: URL) => boolean, opts?: { timeout?: number }) => {
          waitForUrlCalls.push(opts?.timeout ?? 0);
          if (waitForUrlCalls.length === 1) {
            expect(predicate(new URL(currentUrl))).toBe(true);
            return;
          }
          // Second waitForURL waits for /click?lp=1 client-side redirect off gate host
          currentUrl = "https://scam-offer.example/landers/defender/";
          currentHtml = "<html><body><h1>Microsoft Defender</h1></body></html>";
          expect(predicate(new URL(currentUrl))).toBe(true);
        },
      ),
      waitForLoadState: vi.fn().mockResolvedValue(undefined),
      waitForTimeout: vi.fn().mockResolvedValue(undefined),
    } as unknown as Page;

    const result = await followClickGates(fakePage, { settleMs: 10 });

    expect(result).toEqual({
      hops: 1,
      followedUrls: ["https://itshappyfinds.com/click?lp=1"],
      fallbackUrl: null,
      gatedByHumanCheck: false,
    });
    expect(waitForUrlCalls).toHaveLength(2);
    expect(currentUrl).toBe("https://scam-offer.example/landers/defender/");
  });

  it("stops immediately when a real CAPTCHA widget is present", async () => {
    const fakePage = {
      url: () => GATE_URL,
      content: vi.fn(
        async () => `${AGE_GATE_HTML}<div class="cf-turnstile"></div>`,
      ),
      evaluate: vi.fn(),
    } as unknown as Page;

    const result = await followClickGates(fakePage);

    expect(result).toEqual({
      hops: 0,
      followedUrls: [],
      fallbackUrl: null,
      gatedByHumanCheck: true,
    });
    expect(fakePage.evaluate).not.toHaveBeenCalled();
  });

  it("caps following at maxHops and records fallbackUrl on navigation error", async () => {
    const fakePage = {
      url: () => GATE_URL,
      content: vi.fn(async () => AGE_GATE_HTML),
      evaluate: vi.fn().mockRejectedValue(new Error("navigation failed")),
    } as unknown as Page;

    const result = await followClickGates(fakePage);

    expect(result).toEqual({
      hops: 0,
      followedUrls: [],
      fallbackUrl: GATE_URL,
      gatedByHumanCheck: false,
    });
  });
});
