import { Browser, BrowserContext, Page } from "patchright";
import {
  BrowserManagerService,
  BrowserRenderer,
  getBrowserRenderer,
} from "./browserManagerService.js";
import { spoofWebGL } from "../../utils/playwrightUtilities.js";
import { WebGLConfig } from "../../utils/webglConfigs.js";

const SPOOF_TEST_CONFIG: WebGLConfig = {
  vendor: "Google Inc. (NVIDIA)",
  renderer:
    "ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 (0x00002206) Direct3D11 vs_5_0 ps_5_0, D3D11)",
};

export interface WebGLInfo {
  ok: boolean;
  vendor?: string;
  renderer?: string;
  version?: string;
  maxTextureSize?: number;
  extensionCount?: number;
  error?: string;
}

export interface WebGLHealth {
  status: "ok" | "failed";
  expectedRenderer: BrowserRenderer;
  actualVendor?: string;
  actualRenderer?: string;
  actualVersion?: string;
  maxTextureSize?: number;
  extensionCount?: number;
  spoofedVendor?: string;
  spoofedRenderer?: string;
  rendererMismatch: boolean;
  spoofMismatch: boolean;
  error?: string;
  checkedAt: string;
}

function rendererMatchesExpected(
  renderer: string | undefined,
  expected: BrowserRenderer
): boolean {
  const normalized = (renderer ?? "").toLowerCase();
  if (expected === "mesa") {
    return normalized.includes("llvmpipe") || normalized.includes("mesa");
  }
  return normalized.includes("swiftshader");
}

async function readWebGLInfo(page: Page): Promise<WebGLInfo> {
  // Patchright evaluates page.evaluate() in an isolated world, while
  // spoofWebGL patches the page's main world. Inject a script so the
  // verification sees the same WebGL context the page sees.
  await page.addScriptTag({
    content: `(function () {
      try {
        var canvas = document.createElement("canvas");
        canvas.width = 16;
        canvas.height = 16;

        var gl2 = canvas.getContext("webgl2");
        var gl = gl2 || canvas.getContext("webgl");
        if (gl == null) {
          document.documentElement.dataset.webglHealth = JSON.stringify({
            ok: false,
            error: "WebGL context unavailable"
          });
          return;
        }

        var debugInfo = gl.getExtension("WEBGL_debug_renderer_info");
        var vendor = String(debugInfo
          ? gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL)
          : gl.getParameter(gl.VENDOR));
        var renderer = String(debugInfo
          ? gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL)
          : gl.getParameter(gl.RENDERER));
        var version = String(gl.getParameter(gl.VERSION));
        var maxTextureSize = Number(gl.getParameter(gl.MAX_TEXTURE_SIZE));
        var extensionCount = (gl.getSupportedExtensions() || []).length;

        gl.clearColor(1, 0, 0, 1);
        gl.clear(gl.COLOR_BUFFER_BIT);
        var pixel = new Uint8Array(4);
        gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, pixel);

        var rendered =
          gl.getError() === gl.NO_ERROR &&
          pixel[0] > 200 &&
          pixel[1] < 50 &&
          pixel[2] < 50 &&
          pixel[3] > 200;

        document.documentElement.dataset.webglHealth = JSON.stringify({
          ok: rendered,
          vendor: vendor,
          renderer: renderer,
          version: version,
          maxTextureSize: maxTextureSize,
          extensionCount: extensionCount,
          error: rendered
            ? undefined
            : "readPixels returned " + Array.prototype.join.call(pixel, ",")
        });
      } catch (error) {
        document.documentElement.dataset.webglHealth = JSON.stringify({
          ok: false,
          error: String(error)
        });
      }
    })();`,
  });

  const raw = await page.evaluate(
    () => document.documentElement.dataset.webglHealth ?? null
  );
  if (raw == null) {
    return { ok: false, error: "WebGL check script did not report a result" };
  }

  try {
    return JSON.parse(raw) as WebGLInfo;
  } catch (error) {
    return {
      ok: false,
      error: `Invalid WebGL check result: ${String(error)}`,
    };
  }
}

async function runWebGLCheck(): Promise<WebGLHealth> {
  const expectedRenderer = getBrowserRenderer();
  let browser: Browser | null = null;
  let context: BrowserContext | null = null;

  try {
    browser = await BrowserManagerService.createBrowser(false);
    context = await browser.newContext({ viewport: null });
    const page = await context.newPage();

    await page.goto("data:text/html,<html><body></body></html>");
    const actual = await readWebGLInfo(page);

    await spoofWebGL(page, SPOOF_TEST_CONFIG);
    await page.goto("data:text/html,<html><body></body></html>");
    const spoofed = await readWebGLInfo(page);

    const rendererMismatch = !rendererMatchesExpected(
      actual.renderer,
      expectedRenderer
    );
    const spoofMismatch =
      spoofed.vendor !== SPOOF_TEST_CONFIG.vendor ||
      spoofed.renderer !== SPOOF_TEST_CONFIG.renderer;

    const ok =
      actual.ok &&
      spoofed.ok &&
      !rendererMismatch &&
      !spoofMismatch;

    return {
      status: ok ? "ok" : "failed",
      expectedRenderer,
      actualVendor: actual.vendor,
      actualRenderer: actual.renderer,
      actualVersion: actual.version,
      maxTextureSize: actual.maxTextureSize,
      extensionCount: actual.extensionCount,
      spoofedVendor: spoofed.vendor,
      spoofedRenderer: spoofed.renderer,
      rendererMismatch,
      spoofMismatch,
      error: actual.error ?? spoofed.error,
      checkedAt: new Date().toISOString(),
    };
  } catch (error) {
    return {
      status: "failed",
      expectedRenderer,
      rendererMismatch: false,
      spoofMismatch: false,
      error: error instanceof Error ? error.message : String(error),
      checkedAt: new Date().toISOString(),
    };
  } finally {
    await context?.close().catch(() => {});
    await browser?.close().catch(() => {});
  }
}

/** Verifies WebGL rendering and the fixed WebGL spoof path. */
export async function checkWebGL(): Promise<WebGLHealth> {
  return await runWebGLCheck();
}

const DEFAULT_ALERT_ERROR_LIMIT = 1024;
const LAUNCH_LINE_PATTERN = /^(\s*(?:-\s*)?<launching>\s+\S+).*$/;
const CHROME_STDERR_PREFIX_PATTERN =
  /^(?:\s*-\s*)?(?:\[pid=\d+\](?:\[err\])?\s*)?(?:\[\d+:\d+:\d+\/[\d.]+:(?:WARNING|ERROR|INFO):[^\]]+\]\s*)?/;
const NOISE_LINE_PATTERNS = [
  /ERROR:dbus\/bus\.cc:/,
  /WARNING:chrome\/app\/chrome_main_linux\.cc:/,
  /^(?:\s*-\s*)?(?:\[pid=\d+\]\s*)?<launched>\s+pid=\d+$/,
  /^(?:\s*-\s*)?(?:\[pid=\d+\]\s*)?<gracefully close (?:start|end)>$/,
  /^(?:\s*-\s*)?(?:\[pid=\d+\]\s*)?<kill>$/,
  /^(?:\s*-\s*)?(?:\[pid=\d+\]\s*)?<skipped force kill\b/,
  /^(?:\s*-\s*)?(?:\[pid=\d+\]\s*)?(?:starting|finished) temporary directories cleanup$/,
];

function truncateText(text: string, maxLength: number): string {
  if (text.length <= maxLength) {
    return text;
  }
  if (maxLength <= 3) {
    return text.slice(0, maxLength);
  }
  return text.slice(0, maxLength - 3) + "...";
}

function normalizeLineForDedupe(line: string): string {
  return line.replace(CHROME_STDERR_PREFIX_PATTERN, "").trim();
}

/**
 * Formats a WebGL or Playwright launch error so the root cause stays visible
 * inside Discord's 1024-character embed field limit.
 */
export function formatWebGLErrorForAlert(
  error: string | undefined,
  maxLength: number = DEFAULT_ALERT_ERROR_LIMIT
): string {
  if (error == null || error.trim() === "") {
    return "none";
  }

  const trimmed = error.trim();
  if (trimmed.length <= maxLength) {
    return trimmed;
  }

  const rawLines = trimmed
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((line) => line.trimEnd())
    .filter((line) => line.trim() !== "");

  if (rawLines.length <= 1) {
    return truncateText(trimmed, maxLength);
  }

  const headline = rawLines[0];
  let detailLines = rawLines.slice(1);

  // Playwright repeats Browser logs inside Call log; keep Call log only when
  // Browser logs didn't contain useful lines (or wasn't present).
  const hasBrowserLogs = detailLines.some((line) => line.trim() === "Browser logs:");
  const callLogIndex = detailLines.findIndex((line) => line.trim() === "Call log:");
  if (hasBrowserLogs && callLogIndex !== -1) {
    const beforeCallLog = detailLines.slice(0, callLogIndex);
    const hasUsefulBeforeCallLog = beforeCallLog.some(
      (line) =>
        line.trim() !== "Browser logs:" &&
        !LAUNCH_LINE_PATTERN.test(line) &&
        !NOISE_LINE_PATTERNS.some((pattern) => pattern.test(line))
    );
    if (hasUsefulBeforeCallLog) {
      detailLines = beforeCallLog;
    }
  }

  const cleaned: string[] = [];
  const seen = new Set<string>();

  for (const line of detailLines) {
    const trimmedLine = line.trim();
    if (trimmedLine === "Browser logs:" || trimmedLine === "Call log:") {
      continue;
    }

    const launchMatch = line.match(LAUNCH_LINE_PATTERN);
    if (launchMatch) {
      const compactLaunch = `${launchMatch[1]} (args omitted)`;
      if (!seen.has(compactLaunch)) {
        seen.add(compactLaunch);
        cleaned.push(compactLaunch);
      }
      continue;
    }

    if (NOISE_LINE_PATTERNS.some((pattern) => pattern.test(line))) {
      continue;
    }

    const dedupeKey = normalizeLineForDedupe(line);
    if (dedupeKey && seen.has(dedupeKey)) {
      continue;
    }
    if (dedupeKey) {
      seen.add(dedupeKey);
    }
    cleaned.push(line);
  }

  const candidates = cleaned.length > 0 ? cleaned : rawLines.slice(1);
  const headlineBudget = Math.min(headline.length, Math.floor(maxLength / 2));
  const safeHeadline = truncateText(headline, headlineBudget);

  // Keep the trailing lines since Chrome/Playwright stderr puts the fatal
  // failure reason near the end.
  const selectedTail: string[] = [];
  let usedLength = safeHeadline.length;

  for (let i = candidates.length - 1; i >= 0; i--) {
    const line = candidates[i];
    const additionLength = 1 + line.length;
    if (usedLength + additionLength <= maxLength) {
      selectedTail.unshift(line);
      usedLength += additionLength;
    } else if (selectedTail.length === 0) {
      const remaining = maxLength - usedLength - 1;
      if (remaining > 10) {
        selectedTail.unshift(truncateText(line, remaining));
      }
      break;
    } else {
      break;
    }
  }

  return selectedTail.length > 0
    ? `${safeHeadline}\n${selectedTail.join("\n")}`
    : truncateText(trimmed, maxLength);
}
