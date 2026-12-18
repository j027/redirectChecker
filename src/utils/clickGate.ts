import type { Page } from "patchright";

/**
 * Click-gate interstitials: pages that never navigate on their own and only
 * move on when the visitor clicks (e.g. a fake "I am 18 or older" age gate
 * where every button calls goToOffer() -> window.location.href = '<offer>').
 *
 * Automated redirect checks and hunters stop on these and record the gate as
 * the destination. These helpers read the gate's target straight out of the
 * page's own HTML so the chain can be followed from inside the page (preserving
 * gate cookies and Referer) without blindly clicking arbitrary UI elements.
 */

// location.href = '...', window.location = "...", document.location.href = `...`
const LOCATION_ASSIGN_RE =
  /(?:window\.|document\.|self\.|top\.)?location(?:\.href)?\s*=\s*(['"`])([^'"`\s]+)\1/g;
// location.assign('...') / location.replace("...")
const LOCATION_CALL_RE =
  /(?:window\.|document\.|self\.|top\.)?location\.(?:assign|replace)\(\s*(['"`])([^'"`\s]+)\1\s*\)/g;
// Opening HTML tag with attributes
const OPENING_TAG_RE = /<([a-z][a-z0-9:-]*)\b([^>]*)>/gi;
// onclick="..." / onclick='...'
const ONCLICK_ATTR_RE = /\bonclick\s*=\s*(["'])([\s\S]*?)\1/i;
// href="javascript:..."
const JS_HREF_RE = /\bhref\s*=\s*(["'])\s*javascript:([\s\S]*?)\1/i;
// download attribute on links/buttons (never follow download triggers)
const DOWNLOAD_ATTR_RE = /(?:^|\s)download(?:\s*=|\s|$|\/)/i;
// <base href="...">
const BASE_HREF_RE = /<base\b[^>]*\bhref\s*=\s*(["'])([^"']+)\1/i;
// fnName(  — first call in a handler (optional window./self. prefix)
const CALLED_FN_RE =
  /^\s*(?:return\s+)?(?:(?:window|self|globalThis)\.)?([A-Za-z_$][\w$]*)\s*\(/;

/**
 * Real CAPTCHA and anti-bot challenge widget SDK markers.
 * Deliberately excludes generic prose like "I am not a robot" or "Verify you
 * are human" because fake scam/push gates imitate that copy without embedding
 * any real verification widget.
 */
const HUMAN_CHECK_MARKERS = [
  "challenges.cloudflare.com",
  "cf-turnstile",
  "/cdn-cgi/challenge-platform",
  "google.com/recaptcha",
  "recaptcha.net/recaptcha",
  "g-recaptcha",
  "hcaptcha.com",
  "h-captcha",
  "altcha-widget",
  "arkoselabs.com",
  "funcaptcha",
  "geo.captcha-delivery.com",
  "px-captcha",
  "geetest.com",
];

export function hasHumanCheck(html: string): boolean {
  const lower = html.toLowerCase();
  return HUMAN_CHECK_MARKERS.some((marker) => lower.includes(marker));
}

function locationTargets(code: string): string[] {
  const out: string[] = [];
  for (const re of [LOCATION_ASSIGN_RE, LOCATION_CALL_RE]) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(code)) != null) {
      out.push(m[2]);
    }
  }
  return out;
}

function extractBraceBalancedBody(scripts: string, openBraceEnd: number): string | null {
  let depth = 1;
  for (let i = openBraceEnd; i < scripts.length; i++) {
    const c = scripts[i];
    if (c === "{") {
      depth++;
    } else if (c === "}") {
      depth--;
      if (depth === 0) {
        return scripts.slice(openBraceEnd, i);
      }
    }
  }
  return null;
}

/**
 * Returns the body of a named function definition inside inline `<script>`
 * blocks, supporting function declarations, const/let/var function/arrow
 * expressions (block or single-expression body), and `window.fn = ...`.
 */
function findFunctionBody(scripts: string, name: string): string | null {
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const blockPatterns = [
    new RegExp(`function\\s+${escaped}\\s*\\([^)]*\\)\\s*\\{`),
    new RegExp(
      `(?:var|let|const)\\s+${escaped}\\s*=\\s*(?:function\\s*\\([^)]*\\)|(?:\\([^)]*\\)|[A-Za-z_$][\\w$]*)\\s*=>)\\s*\\{`,
    ),
    new RegExp(
      `(?:window|self|globalThis)\\.${escaped}\\s*=\\s*(?:function\\s*\\([^)]*\\)|(?:\\([^)]*\\)|[A-Za-z_$][\\w$]*)\\s*=>)\\s*\\{`,
    ),
  ];

  for (const re of blockPatterns) {
    const m = re.exec(scripts);
    if (!m) continue;
    const body = extractBraceBalancedBody(scripts, m.index + m[0].length);
    if (body != null) return body;
  }

  // Single-expression arrow without braces: const next = () => location.href = '...'
  const exprPatterns = [
    new RegExp(
      `(?:var|let|const)\\s+${escaped}\\s*=\\s*(?:\\([^)]*\\)|[A-Za-z_$][\\w$]*)\\s*=>\\s*([^;\\n}]+)`,
    ),
    new RegExp(
      `(?:window|self|globalThis)\\.${escaped}\\s*=\\s*(?:\\([^)]*\\)|[A-Za-z_$][\\w$]*)\\s*=>\\s*([^;\\n}]+)`,
    ),
  ];
  for (const re of exprPatterns) {
    const m = re.exec(scripts);
    if (m?.[1]) return m[1];
  }

  return null;
}

function inlineScripts(html: string): string {
  const parts: string[] = [];
  const re = /<script\b(?![^>]*\bsrc\s*=)[^>]*>([\s\S]*?)<\/script>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) != null) {
    parts.push(m[1]);
  }
  return parts.join("\n");
}

function stripNonMarkupSections(html: string): string {
  return html
    .replace(/<!--[\s\S]*?-->/g, "")
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "");
}

function resolveHttpUrl(raw: string, baseUrl: string): string | null {
  try {
    const u = new URL(raw.replace(/&amp;/g, "&"), baseUrl);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.toString();
  } catch {
    return null;
  }
}

function resolveDocumentBaseUrl(html: string, currentUrl: string): string {
  const baseMatch = BASE_HREF_RE.exec(html);
  if (!baseMatch?.[2]) return currentUrl;
  return resolveHttpUrl(baseMatch[2].trim(), currentUrl) ?? currentUrl;
}

function stripHash(url: string): string {
  try {
    const u = new URL(url);
    u.hash = "";
    return u.toString();
  } catch {
    return url;
  }
}

export interface ClickGateResult {
  target: string;
  /** How many click handlers on the page lead to the target. */
  handlerCount: number;
}

/**
 * Detects a click-gate interstitial page and returns the URL its buttons lead to.
 *
 * It only reports a gate when:
 *  - there is no real human-verification widget on the page,
 *  - at least `minHandlers` non-download click handlers (`onclick` attributes
 *    or `javascript:` links) resolve to a navigation target, and
 *  - every one of those handlers resolves to the same `http(s)` URL, which is
 *    not the current page.
 *
 * A page whose buttons go to different places is not treated as a gate, so a
 * real landing page with its own buttons is left alone.
 */
export function extractClickGateTarget(
  html: string,
  currentUrl: string,
  minHandlers = 2,
): ClickGateResult | null {
  if (!html || hasHumanCheck(html)) return null;

  const scripts = inlineScripts(html);
  const baseUrl = resolveDocumentBaseUrl(html, currentUrl);
  const markup = stripNonMarkupSections(html);

  const handlerCodes: string[] = [];
  OPENING_TAG_RE.lastIndex = 0;
  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = OPENING_TAG_RE.exec(markup)) != null) {
    const attrs = tagMatch[2];
    if (!attrs || DOWNLOAD_ATTR_RE.test(attrs)) continue;

    const onclickMatch = ONCLICK_ATTR_RE.exec(attrs);
    if (onclickMatch?.[2]) {
      handlerCodes.push(onclickMatch[2]);
    }

    const jsHrefMatch = JS_HREF_RE.exec(attrs);
    if (jsHrefMatch?.[2]) {
      handlerCodes.push(jsHrefMatch[2]);
    }
  }

  const targets = new Set<string>();
  let handlerCount = 0;

  for (const code of handlerCodes) {
    let raw = locationTargets(code);
    if (raw.length === 0) {
      const fn = CALLED_FN_RE.exec(code)?.[1];
      const body = fn ? findFunctionBody(scripts, fn) : null;
      if (body) {
        raw = locationTargets(body);
      }
    }

    const resolved = raw
      .map((r) => resolveHttpUrl(r, baseUrl))
      .filter((u): u is string => u != null);
    if (resolved.length === 0) continue; // e.g. javascript:void(0)

    handlerCount++;
    for (const u of resolved) {
      targets.add(stripHash(u));
    }
  }

  if (handlerCount < minHandlers || targets.size !== 1) return null;
  const [target] = targets;
  if (target === stripHash(currentUrl)) return null;
  return { target, handlerCount };
}

export interface FollowClickGatesOptions {
  maxHops?: number;
  shouldStop?: () => boolean;
  navTimeoutMs?: number;
  hostLeaveTimeoutMs?: number;
  settleMs?: number;
}

export interface FollowClickGatesResult {
  hops: number;
  followedUrls: string[];
  fallbackUrl: string | null;
  gatedByHumanCheck: boolean;
}

/**
 * Follows up to `maxHops` click-gate interstitials from inside `page` so gate
 * cookies (e.g. `uclick`, `bcid`, `lpik`) and `Referer` are preserved.
 *
 * When a gate redirects to a same-host tracker endpoint (such as `/click?lp=1`)
 * that returns a 200 HTML page performing a client-side redirect to the offer
 * host, waits up to `hostLeaveTimeoutMs` for that secondary hop to leave the
 * gate host before settling.
 */
export async function followClickGates(
  page: Page,
  options: FollowClickGatesOptions = {},
): Promise<FollowClickGatesResult> {
  const maxHops = options.maxHops ?? 2;
  const navTimeoutMs = options.navTimeoutMs ?? 8_000;
  const hostLeaveTimeoutMs = options.hostLeaveTimeoutMs ?? 8_000;
  const settleMs = options.settleMs ?? 2_000;

  let hops = 0;
  const followedUrls: string[] = [];
  let fallbackUrl: string | null = null;
  let gatedByHumanCheck = false;

  for (let hop = 0; hop < maxHops; hop++) {
    if (options.shouldStop?.()) break;

    const gateUrl = page.url();
    if (!/^https?:/i.test(gateUrl)) break;

    let html: string;
    try {
      html = await page.content();
    } catch {
      break;
    }

    if (hasHumanCheck(html)) {
      console.log(
        `Page is gated by a human check, not following: ${gateUrl}`,
      );
      gatedByHumanCheck = true;
      break;
    }

    const gate = extractClickGateTarget(html, gateUrl);
    if (gate == null) break;

    let gateHost: string | null = null;
    try {
      gateHost = new URL(gateUrl).hostname.toLowerCase();
    } catch {}

    console.log(
      `Click-gate interstitial on ${gateUrl} (${gate.handlerCount} handlers) — following ${gate.target}`,
    );

    try {
      // Navigate from inside the page, just as the gate's own button would,
      // keeping short-lived gate cookies and the exact Referer header.
      await page.evaluate((target) => {
        window.location.href = target;
      }, gate.target);

      await page.waitForURL((u) => u.toString() !== gateUrl, {
        timeout: navTimeoutMs,
      });
      await page
        .waitForLoadState("domcontentloaded", { timeout: 6_000 })
        .catch(() => {});

      // If the gate's target was a same-host tracker hop (e.g. /click?lp=1)
      // that performs a client-side JS redirect to the real landing host, give
      // it time to leave the gate host rather than stopping on /click?lp=1.
      if (!options.shouldStop?.() && gateHost != null) {
        let currentHost: string | null = null;
        try {
          currentHost = new URL(page.url()).hostname.toLowerCase();
        } catch {}
        if (currentHost === gateHost) {
          await page
            .waitForURL(
              (u) =>
                (u.protocol === "http:" || u.protocol === "https:") &&
                u.hostname.toLowerCase() !== gateHost,
              { timeout: hostLeaveTimeoutMs },
            )
            .catch(() => {});
        }
      }

      if (!options.shouldStop?.()) {
        await page.waitForTimeout(settleMs).catch(() => {});
      }

      hops++;
      followedUrls.push(gate.target);
    } catch (error) {
      // Navigation failed or the trap detector closed the page; keep whatever
      // we already have and report the gate as fallback if page.url() became non-HTTP.
      console.log(`Following click gate failed: ${error}`);
      fallbackUrl = gateUrl;
      break;
    }
  }

  return {
    hops,
    followedUrls,
    fallbackUrl,
    gatedByHumanCheck,
  };
}
