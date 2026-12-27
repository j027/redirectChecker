import { execFile } from "child_process";
import { promises as fs } from "fs";
import os from "os";
import path from "path";
import { setTimeout as delay } from "timers/promises";
import { promisify } from "util";
import { BrowserContext, Page, chromium } from "patchright";
import {
  readConfig,
  resolveChromeUnsafeSiteReportConfig,
  type ResolvedChromeUnsafeSiteReportConfig,
} from "../../config.js";
import { getBrowserLaunchArgs } from "../browser/browserManagerService.js";
import {
  blockMailtoLinks,
  parseProxy,
  spoofWindowsChrome,
} from "../../utils/playwrightUtilities.js";
import { hasStrictRedirectToken } from "../../utils/urlUtils.js";
import {
  ReportContext,
  abandonStaleReports,
  finishReport,
  logSkippedReport,
  markReportStarted,
  reportInput,
  startReport,
  updateReportProgress,
} from "./reportLogService.js";

const execFileAsync = promisify(execFile);

const SAFE_BROWSING_DEBUG_URL = "chrome://safe-browsing/#tab-reporting";
const REPORT_UNSAFE_SITE_DIALOG_PREFIX = "chrome://feedback/report-unsafe-site";
const SAFE_BROWSING_SCREENSHOT_DIR = path.join(
  process.cwd(),
  "data",
  "safebrowsing"
);

const MAX_ATTEMPTS = 2;
const RETRY_DELAY_MS = 30_000;
const IDLE_CLOSE_MS = 30_000;
const REPORT_HARD_TIMEOUT_MS = 90_000;
const NAVIGATION_TIMEOUT_MS = 25_000;
const POST_LOAD_SETTLE_MS = 1_500;
const POST_CLICK_SETTLE_MS = 5_000;
const DIALOG_READY_TIMEOUT_MS = 8_000;
const DIALOG_SCREENSHOT_WAIT_MS = 4_000;
const DIALOG_SEND_CLOSE_TIMEOUT_MS = 35_000;
const CSD_PING_WAIT_TIMEOUT_MS = 5_000;
const AT_SPI_MENU_ATTEMPTS = 2;

const STALE_PROFILE_FILES = [
  "SingletonLock",
  "SingletonSocket",
  "SingletonCookie",
  "DevToolsActivePort",
];

/**
 * Chrome's internal browser-process network services (`SystemNetworkContext`:
 * Optimization Guide CSD model downloads, Safe Browsing list updates, and
 * `ClientSideDetectionService` pings) do not receive Patchright's per-context
 * proxy authentication (`HTTP 407` -> `net::ERR_HTTP_RESPONSE_CODE_FAILURE`).
 * Bypassing Google's Safe Browsing & Optimization Guide endpoints lets those
 * system requests succeed directly while scam pages still load through `hunterProxy`.
 */
export const SAFE_BROWSING_GOOGLE_PROXY_BYPASS = [
  "*.googleapis.com",
  "safebrowsing.google.com",
  "sb-ssl.google.com",
  "clients2.google.com",
  "*.gvt1.com",
] as const;

export interface ChromeUnsafeSiteLaunchConfig {
  proxy?: {
    server: string;
    username?: string;
    password?: string;
    bypass?: string;
  };
  args: string[];
}

/**
 * Builds the full Chrome command-line argument list for `ignoreDefaultArgs: true`.
 *
 * Patchright's default Chromium args include `--disable-features=...,OptimizationHints,...`,
 * `--disable-background-networking`, and `--disable-field-trial-config`. When
 * `OptimizationHints` is disabled, Chromium's `ClientSideDetectionServiceFactory`
 * returns `nullptr`, causing "Report an unsafe site" to silently no-op while still
 * showing a "Report sent" toast. Passing an explicit clean arg list keeps
 * `OptimizationHints` and Safe Browsing model downloads enabled.
 */
export function buildChromeUnsafeSiteLaunchConfig(
  profileDir: string,
  proxy?: { server: string; username?: string; password?: string } | null
): ChromeUnsafeSiteLaunchConfig {
  const args: string[] = [
    ...getBrowserLaunchArgs(undefined, { allowInsecureHttp: true }),
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-dev-shm-usage",
    "--password-store=basic",
    "--use-mock-keychain",
    "--disable-search-engine-choice-screen",
    "--disable-session-crashed-bubble",
    "--disable-blink-features=AutomationControlled",
    "--force-renderer-accessibility",
    "--enable-features=ReportUnsafeSite,CDPScreenshotNewSurface,OptimizationTargetPrediction:fetch_startup_delay_ms/1000/fetch_random_min_delay_secs/1/fetch_random_max_delay_secs/2",
  ];

  let resolvedProxy: ChromeUnsafeSiteLaunchConfig["proxy"] | undefined;
  if (proxy?.server) {
    const cleanServer = proxy.server.replace(/\/+$/, "");
    args.push(
      `--proxy-server=${cleanServer}`,
      `--proxy-bypass-list=${SAFE_BROWSING_GOOGLE_PROXY_BYPASS.join(";")}`
    );
    resolvedProxy = {
      ...proxy,
      server: cleanServer,
      bypass: SAFE_BROWSING_GOOGLE_PROXY_BYPASS.join(","),
    };
  }

  args.push(
    "--remote-debugging-port=0",
    `--user-data-dir=${profileDir}`,
    "--remote-debugging-pipe",
    "about:blank"
  );

  return {
    ...(resolvedProxy ? { proxy: resolvedProxy } : {}),
    args,
  };
}

const SAFE_BROWSING_INTERSTITIAL_PATTERNS = [
  /deceptive site ahead/i,
  /dangerous site/i,
  /the site ahead contains harmful programs/i,
  /the site ahead contains malware/i,
  /attackers on .+ may trick you/i,
  /chrome safe browsing/i,
];

interface CdpMessage {
  id?: number;
  sessionId?: string;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { code?: number; message?: string };
}

interface CdpTargetInfo {
  targetId: string;
  type: string;
  title?: string;
  url: string;
}

export interface ParsedCsdRequest {
  url: string | null;
  clientSideDetectionType: string | number | null;
  isUserReport: boolean;
  hasScreenshot: boolean;
  clientScore: number | null;
  raw: Record<string, unknown>;
}

export interface ParsedCsdResponse {
  phishy: boolean | null;
  raw: Record<string, unknown>;
}

export interface SafeBrowsingCsdSnapshot {
  requests: ParsedCsdRequest[];
  responses: ParsedCsdResponse[];
}

export interface MatchedCsdPing {
  request: ParsedCsdRequest;
  response: ParsedCsdResponse | null;
}

export interface ReportUnsafeSiteDialogState {
  found: boolean;
  pageUrl: string;
  includeScreenshot: boolean;
  screenshotLen: number;
  sendDisabled: boolean;
  cancelText: string | null;
  sendText: string | null;
}

export type ChromeUnsafeSiteRunStatus = "success" | "skipped" | "error";

export interface ChromeUnsafeSiteRunResult {
  status: ChromeUnsafeSiteRunStatus;
  reason?: string;
  responseSnippet?: string;
  errorMessage?: string;
  metadata?: Record<string, unknown>;
}

interface ChromeUnsafeSiteTask {
  url: string;
  attempts: number;
  submissionId: number | null;
}

export interface ChromeUnsafeSiteRunnerOptions {
  dryRun?: boolean;
  proxyOverride?: { server: string; username?: string; password?: string } | null;
  profileDirOverride?: string;
}

/**
 * Extracts one or more top-level JSON object literals from raw text (such as
 * concatenated pretty-printed JSON payloads rendered in `chrome://safe-browsing`).
 */
export function extractJsonObjects(raw: string): Record<string, unknown>[] {
  if (!raw || typeof raw !== "string") {
    return [];
  }

  const trimmed = raw.trim();
  if (trimmed === "") {
    return [];
  }

  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return [parsed as Record<string, unknown>];
    }
    if (Array.isArray(parsed)) {
      return parsed.filter(
        (item): item is Record<string, unknown> =>
          item !== null && typeof item === "object" && !Array.isArray(item)
      );
    }
  } catch {
    // Fall through to incremental balanced-brace scan.
  }

  const results: Record<string, unknown>[] = [];
  let depth = 0;
  let start = -1;
  let inString = false;
  let escaped = false;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      continue;
    }

    if (ch === "{") {
      if (depth === 0) {
        start = i;
      }
      depth++;
    } else if (ch === "}") {
      if (depth > 0) {
        depth--;
        if (depth === 0 && start !== -1) {
          const slice = raw.slice(start, i + 1);
          try {
            const parsed: unknown = JSON.parse(slice);
            if (
              parsed !== null &&
              typeof parsed === "object" &&
              !Array.isArray(parsed)
            ) {
              results.push(parsed as Record<string, unknown>);
            }
          } catch {
            // Ignore malformed JSON chunks.
          }
          start = -1;
        }
      }
    }
  }

  return results;
}

function objectContainsKey(obj: unknown, keyName: string): boolean {
  if (obj === null || typeof obj !== "object") {
    return false;
  }
  if (Array.isArray(obj)) {
    return obj.some((item) => objectContainsKey(item, keyName));
  }
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (k === keyName && v != null) {
      return true;
    }
    if (objectContainsKey(v, keyName)) {
      return true;
    }
  }
  return false;
}

/**
 * Parses serialized `ClientPhishingRequest` and `ClientPhishingResponse` entries
 * read from `chrome://safe-browsing/#tab-reporting`.
 */
export function parseSafeBrowsingCsdSnapshot(
  requestTexts: string[],
  responseTexts: string[]
): SafeBrowsingCsdSnapshot {
  const requests: ParsedCsdRequest[] = [];
  for (const text of requestTexts) {
    for (const raw of extractJsonObjects(text)) {
      const url = typeof raw.url === "string" ? raw.url : null;
      const rawType = raw.client_side_detection_type;
      const clientSideDetectionType =
        typeof rawType === "string" || typeof rawType === "number"
          ? rawType
          : null;
      const isUserReport =
        clientSideDetectionType === 11 ||
        (typeof clientSideDetectionType === "string" &&
          clientSideDetectionType.toUpperCase().includes("USER_REPORT"));
      const hasScreenshot =
        objectContainsKey(raw, "high_res_screenshot") ||
        objectContainsKey(raw, "screenshot_digest");
      const clientScore =
        typeof raw.client_score === "number" && Number.isFinite(raw.client_score)
          ? raw.client_score
          : null;

      requests.push({
        url,
        clientSideDetectionType,
        isUserReport,
        hasScreenshot,
        clientScore,
        raw,
      });
    }
  }

  const responses: ParsedCsdResponse[] = [];
  for (const text of responseTexts) {
    for (const raw of extractJsonObjects(text)) {
      responses.push({
        phishy: typeof raw.phishy === "boolean" ? raw.phishy : null,
        raw,
      });
    }
  }

  return { requests, responses };
}

function normalizeHost(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.hostname.toLowerCase().replace(/^www\./, "");
  } catch {
    return null;
  }
}

export function urlsShareSite(a: string, b: string): boolean {
  if (!a || !b) {
    return false;
  }
  if (a === b) {
    return true;
  }
  const hostA = normalizeHost(a);
  const hostB = normalizeHost(b);
  if (!hostA || !hostB) {
    return false;
  }
  return hostA === hostB;
}

/**
 * Matches a newly sent `USER_REPORT` CSD ping logged between `before` and
 * `after` snapshots on `chrome://safe-browsing/#tab-reporting`.
 */
export function findMatchingUserReportPing(
  before: SafeBrowsingCsdSnapshot,
  after: SafeBrowsingCsdSnapshot,
  reportedUrl: string,
  dialogPageUrl?: string | null
): MatchedCsdPing | null {
  const startIdx = Math.min(before.requests.length, after.requests.length);
  const addedRequests = after.requests.slice(startIdx);
  if (addedRequests.length === 0) {
    return null;
  }

  const targets = [dialogPageUrl, reportedUrl].filter(
    (value): value is string => typeof value === "string" && value.length > 0
  );

  const matchesTarget = (req: ParsedCsdRequest): boolean => {
    if (!req.url) {
      return false;
    }
    return targets.some((target) => urlsShareSite(target, req.url!));
  };

  let matchedIndex = -1;
  // Prefer an exact USER_REPORT matching our target URL/host.
  for (let i = addedRequests.length - 1; i >= 0; i--) {
    if (addedRequests[i].isUserReport && matchesTarget(addedRequests[i])) {
      matchedIndex = i;
      break;
    }
  }

  // Fallback: any newly added USER_REPORT (e.g. if a final redirect changed host).
  if (matchedIndex === -1) {
    for (let i = addedRequests.length - 1; i >= 0; i--) {
      if (addedRequests[i].isUserReport) {
        matchedIndex = i;
        break;
      }
    }
  }

  if (matchedIndex === -1) {
    return null;
  }

  const addedResponses = after.responses.slice(
    Math.min(before.responses.length, after.responses.length)
  );
  const response =
    addedResponses[matchedIndex] ??
    addedResponses[addedResponses.length - 1] ??
    null;

  return {
    request: addedRequests[matchedIndex],
    response,
  };
}

/**
 * Formats a concise human-readable summary of a verified `USER_REPORT` CSD
 * ping for `report_submissions.response_snippet` (displayed in Discord
 * `/report_log`).
 */
export function formatCsdResponseSnippet(matchedPing: MatchedCsdPing): string {
  const rawType = matchedPing.request.clientSideDetectionType;
  const detectionType =
    rawType === 11 ||
    (typeof rawType === "string" &&
      rawType.toUpperCase().includes("USER_REPORT"))
      ? "USER_REPORT"
      : String(rawType ?? "USER_REPORT");

  const details: string[] = [
    `screenshot: ${matchedPing.request.hasScreenshot ? "yes" : "no"}`,
  ];
  if (matchedPing.request.clientScore !== null) {
    details.push(`score: ${matchedPing.request.clientScore}`);
  }
  if (matchedPing.response?.phishy != null) {
    details.push(`phishy: ${matchedPing.response.phishy}`);
  }

  return `CSD ${detectionType} verified (${details.join(", ")})`;
}

/**
 * Builds a script that triggers a button click inside `report-unsafe-site-app`
 * on the next macrotask (`setTimeout(..., 0)`). Chrome's Cancel handler calls
 * `closeDialog()` synchronously, which destroys the WebUI target before
 * `Runtime.evaluate` can return its CDP response unless the click is deferred.
 */
export function buildDeferredDialogButtonClickExpression(
  selector: string
): string {
  const quoted = JSON.stringify(selector);
  return `(() => {
    const btn = document.querySelector('report-unsafe-site-app')?.shadowRoot?.querySelector(${quoted});
    if (!btn || btn.disabled) return false;
    setTimeout(() => { btn.click(); }, 0);
    return true;
  })()`;
}

/**
 * Neutralizes fullscreen, pointer-lock, and keyboard-lock traps while keeping
 * `document.fullscreenEnabled === true` so click-to-reveal tech support scams
 * still execute their reveal logic on click without hiding Chrome's
 * toolbar/menu or locking keyboard shortcuts.
 */
export function buildReporterTrapNeutralizerScript(): string {
  return `(function () {
    var noopPromise = function () { return Promise.resolve(); };
    try {
      if (typeof Element !== 'undefined' && Element.prototype) {
        Element.prototype.requestFullscreen = noopPromise;
        Element.prototype.webkitRequestFullscreen = noopPromise;
        Element.prototype.webkitRequestFullScreen = noopPromise;
        Element.prototype.requestPointerLock = function () {};
      }
      if (
        typeof navigator !== 'undefined' &&
        navigator.keyboard &&
        typeof navigator.keyboard.lock === 'function'
      ) {
        navigator.keyboard.lock = noopPromise;
      }
    } catch (e) {}
  })();`;
}

/**
 * Detects whether Chrome already blocked the page with a Safe Browsing red
 * interstitial rather than rendering the target site.
 */
export function isSafeBrowsingInterstitial(
  pageUrl: string,
  pageTitle: string,
  bodyText: string
): boolean {
  const combined = `${pageTitle}\n${bodyText}`;
  if (
    SAFE_BROWSING_INTERSTITIAL_PATTERNS.some((pattern) =>
      pattern.test(combined)
    )
  ) {
    return true;
  }

  if (
    pageUrl.startsWith("chrome-error://") &&
    /safe browsing|phishing|malware|deceptive|dangerous/i.test(combined)
  ) {
    return true;
  }

  return false;
}

async function readJsonObjectOrEmpty(
  filePath: string
): Promise<Record<string, unknown>> {
  try {
    const raw = await fs.readFile(filePath, "utf8");
    const parsed: unknown = JSON.parse(raw);
    if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Missing or unreadable file — start fresh.
  }
  return {};
}

/**
 * Seeds the persistent Chrome reporter profile before launch:
 * - `Local State`: sets `internal_only_uis_enabled: true` so
 *   `chrome://safe-browsing/#tab-reporting` opens directly for CSD ping verification.
 * - `Default/Preferences`: sets `safebrowsing.enabled: true` and
 *   `safebrowsing.enhanced: true` (Enhanced Safe Browsing by default), overriding
 *   the container's recommended default (`SafeBrowsingEnabled: false`) without
 *   clobbering existing profile preferences.
 */
export async function seedChromeUnsafeSiteProfile(
  profileDir: string,
  options: { enhancedProtection?: boolean } = {}
): Promise<void> {
  const defaultDir = path.join(profileDir, "Default");
  await fs.mkdir(defaultDir, { recursive: true });

  const localStatePath = path.join(profileDir, "Local State");
  const localState = await readJsonObjectOrEmpty(localStatePath);
  localState.internal_only_uis_enabled = true;
  await fs.writeFile(localStatePath, JSON.stringify(localState), "utf8");

  const preferencesPath = path.join(defaultDir, "Preferences");
  const preferences = await readJsonObjectOrEmpty(preferencesPath);
  const existingSafeBrowsing =
    preferences.safebrowsing !== null &&
    typeof preferences.safebrowsing === "object" &&
    !Array.isArray(preferences.safebrowsing)
      ? (preferences.safebrowsing as Record<string, unknown>)
      : {};

  preferences.safebrowsing = {
    ...existingSafeBrowsing,
    enabled: true,
    enhanced: options.enhancedProtection ?? true,
  };

  const existingProfile =
    preferences.profile !== null &&
    typeof preferences.profile === "object" &&
    !Array.isArray(preferences.profile)
      ? (preferences.profile as Record<string, unknown>)
      : {};
  preferences.profile = {
    ...existingProfile,
    exit_type: "Normal",
    exited_cleanly: true,
  };

  await fs.writeFile(preferencesPath, JSON.stringify(preferences), "utf8");
}

async function cleanStaleProfileLocks(profileDir: string): Promise<void> {
  for (const name of STALE_PROFILE_FILES) {
    await fs.rm(path.join(profileDir, name), { force: true }).catch(() => {});
  }
}

/**
 * Lightweight browser-level CDP WebSocket client connected via Chrome's
 * loopback `DevToolsActivePort` (`--remote-debugging-port=0`). Required because
 * Patchright's page `CDPSession` cannot pass a child `sessionId` to evaluate JS
 * inside an attached `chrome://feedback/report-unsafe-site` dialog target.
 */
export class LoopbackCdpClient {
  private ws: WebSocket | null = null;
  private nextId = 1;
  private pending = new Map<
    number,
    {
      resolve: (value: Record<string, unknown>) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
      sessionId?: string;
    }
  >();
  private listeners = new Map<
    string,
    Array<(params: Record<string, unknown>, sessionId?: string) => void>
  >();

  handleIncomingMessage(msg: CdpMessage): void {
    if (msg.id != null && this.pending.has(msg.id)) {
      const entry = this.pending.get(msg.id)!;
      this.pending.delete(msg.id);
      clearTimeout(entry.timer);
      if (msg.error) {
        entry.reject(new Error(msg.error.message || "CDP error"));
      } else {
        entry.resolve(msg.result ?? {});
      }
      return;
    }

    if (msg.method === "Target.detachedFromTarget") {
      const detachedSessionId =
        typeof msg.params?.sessionId === "string"
          ? msg.params.sessionId
          : null;
      if (detachedSessionId) {
        for (const [id, entry] of this.pending.entries()) {
          if (entry.sessionId === detachedSessionId) {
            clearTimeout(entry.timer);
            entry.reject(new Error("CDP target session detached"));
            this.pending.delete(id);
          }
        }
      }
    }

    if (msg.method && this.listeners.has(msg.method)) {
      const callbacks = this.listeners.get(msg.method)!;
      for (const fn of callbacks) {
        try {
          fn(msg.params ?? {}, msg.sessionId);
        } catch (err) {
          console.error(
            `[chrome-unsafe-site] CDP listener error (${msg.method}):`,
            err
          );
        }
      }
    }
  }

  async connect(wsUrl: string, timeoutMs: number = 10_000): Promise<void> {
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(wsUrl);
      this.ws = ws;
      const timer = setTimeout(() => {
        ws.close();
        reject(new Error(`Timed out connecting to DevTools WebSocket (${wsUrl})`));
      }, timeoutMs);

      ws.onopen = () => {
        clearTimeout(timer);
        resolve();
      };
      ws.onerror = () => {
        clearTimeout(timer);
        reject(new Error(`WebSocket connection failed (${wsUrl})`));
      };
      ws.onmessage = (event) => {
        try {
          const raw =
            typeof event.data === "string" ? event.data : String(event.data);
          const msg = JSON.parse(raw) as CdpMessage;
          this.handleIncomingMessage(msg);
        } catch {
          // Ignore malformed frames
        }
      };
      ws.onclose = () => {
        for (const [id, entry] of this.pending.entries()) {
          clearTimeout(entry.timer);
          entry.reject(new Error("DevTools WebSocket closed"));
          this.pending.delete(id);
        }
      };
    });
  }

  on(
    method: string,
    handler: (params: Record<string, unknown>, sessionId?: string) => void
  ): () => void {
    const existing = this.listeners.get(method) ?? [];
    existing.push(handler);
    this.listeners.set(method, existing);
    return () => {
      const current = this.listeners.get(method);
      if (!current) return;
      const idx = current.indexOf(handler);
      if (idx !== -1) current.splice(idx, 1);
    };
  }

  isOpen(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  async send(
    method: string,
    params: Record<string, unknown> = {},
    sessionId?: string,
    timeoutMs: number = 15_000
  ): Promise<Record<string, unknown>> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error("DevTools WebSocket is not open");
    }

    const id = this.nextId++;
    return await new Promise<Record<string, unknown>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);

      this.pending.set(id, { resolve, reject, timer, sessionId });
      const payload = sessionId
        ? { id, sessionId, method, params }
        : { id, method, params };
      this.ws!.send(JSON.stringify(payload));
    });
  }

  close(): void {
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // Ignore close errors
      }
      this.ws = null;
    }
    for (const [id, entry] of this.pending.entries()) {
      clearTimeout(entry.timer);
      entry.reject(new Error("DevTools client closed"));
      this.pending.delete(id);
    }
    this.listeners.clear();
  }
}

/**
 * Builds the isolated X11 + AT-SPI environment for the Chrome unsafe-site
 * reporter browser and its AT-SPI helper. Defaults to the container's private
 * `:99` display so concurrent hunter browsers on `:0` cannot steal focus, and
 * keeps `ACCESSIBILITY_ENABLED=1` scoped exclusively to this reporter browser.
 */
export function buildChromeUnsafeSiteEnv(
  baseEnv: NodeJS.ProcessEnv = process.env,
  homeDir: string = os.homedir()
): NodeJS.ProcessEnv {
  const display =
    baseEnv.CHROME_UNSAFE_SITE_DISPLAY?.trim() || ":99";
  const displayNum = display.replace(/^:/, "").split(".")[0] || "99";
  const atSpiBusAddress =
    baseEnv.AT_SPI_BUS_ADDRESS?.trim() ||
    `unix:path=${path.join(homeDir, ".cache", "at-spi", `bus_${displayNum}`)}`;

  return {
    ...baseEnv,
    DISPLAY: display,
    ACCESSIBILITY_ENABLED: "1",
    AT_SPI_BUS_ADDRESS: atSpiBusAddress,
  };
}

/**
 * Python AT-SPI helper that locates our exact Chrome browser instance by PID
 * in the Linux accessibility tree and activates:
 *   Chrome (Overflow menu) -> Help -> Report an unsafe site…
 * by accessible name — avoiding brittle arrow-key counts, pixel coordinates,
 * and webpage `onkeydown` traps.
 */
export const AT_SPI_OPEN_MENU_SCRIPT = `
import sys
import time
import pyatspi

target_pid = int(sys.argv[1])
desktop = pyatspi.Registry.getDesktop(0)

def find_app():
    for i in range(desktop.childCount):
        app = desktop.getChildAtIndex(i)
        if not app:
            continue
        try:
            if app.get_process_id() == target_pid:
                return app
        except Exception:
            continue
    return None

def find_node(root, predicate, max_depth=14, reverse_children=False):
    stack = [(root, 0)]
    while stack:
        node, depth = stack.pop()
        if node is None or depth > max_depth:
            continue
        try:
            if predicate(node):
                return node
            role = node.getRoleName()
            # Skip webpage DOM / scrollable content subtrees so traversal stays
            # fast and confined to Chrome's native toolbar & menu Views.
            if role in ("document web", "document frame", "scroll pane"):
                continue
            indices = range(node.childCount) if reverse_children else range(node.childCount - 1, -1, -1)
            for i in indices:
                stack.append((node.getChildAtIndex(i), depth + 1))
        except Exception:
            continue
    return None

def invoke_node(node):
    action = node.queryAction()
    names = [action.getName(i) for i in range(action.nActions)]
    lower = [n.lower() for n in names]
    # Standard Views menu buttons/items expose 'open' or 'select' which work
    # directly via AT-SPI. In Chrome's redesigned footer menu, 'Help' is a
    # compact button exposing only 'press', which needs a real mouse click at
    # its AT-SPI bounding box center to open the submenu.
    for preferred in ("open", "select"):
        if preferred in lower:
            action.doAction(lower.index(preferred))
            return preferred
    try:
        ext = node.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)
        if ext.width > 0 and ext.height > 0:
            cx = ext.x + ext.width // 2
            cy = ext.y + ext.height // 2
            pyatspi.Registry.generateMouseEvent(cx, cy, "abs")
            time.sleep(0.05)
            pyatspi.Registry.generateMouseEvent(cx, cy, "b1c")
            return f"click({cx},{cy})"
    except Exception:
        pass
    if action.nActions > 0:
        action.doAction(0)
        return names[0]
    raise RuntimeError(f"No AT-SPI action available on {node.getRoleName()} '{node.name}'")

app = None
for _ in range(30):
    app = find_app()
    if app is not None:
        break
    time.sleep(0.1)

if app is None:
    raise SystemExit(f"Chrome PID {target_pid} not found in AT-SPI desktop registry")

menu_btn = None
for _ in range(25):
    menu_btn = find_node(
        app,
        lambda n: n.getRoleName() in ("push button", "menu button", "toggle button")
        and (n.name == "Chrome" or "customize and control" in (n.name or "").lower()),
    )
    if menu_btn is not None:
        break
    time.sleep(0.1)

if menu_btn is None:
    raise SystemExit("Chrome overflow menu button not found in AT-SPI tree")

invoke_node(menu_btn)
time.sleep(0.2)

help_item = None
for _ in range(25):
    # Popup menus appear at the end of app's children; scan newest-first.
    help_item = find_node(
        app,
        lambda n: n.getRoleName() in ("menu", "menu item")
        and (n.name or "").strip().lower() == "help",
        reverse_children=True,
    )
    if help_item is not None:
        break
    time.sleep(0.1)

if help_item is None:
    raise SystemExit("Help menu item not found in Chrome overflow menu")

invoke_node(help_item)
time.sleep(0.2)

report_item = None
for _ in range(25):
    report_item = find_node(
        app,
        lambda n: n.getRoleName() in ("menu item", "menu")
        and "report an unsafe site" in (n.name or "").lower(),
        reverse_children=True,
    )
    if report_item is not None:
        break
    time.sleep(0.1)

if report_item is None:
    raise SystemExit("Report an unsafe site menu item not found in Help submenu")

invoke_node(report_item)
print("OK")
`;

export interface AtSpiMenuDriver {
  findMainBrowserPid(profileDir: string): Promise<number | null>;
  openReportUnsafeSiteMenu(pid: number, env: NodeJS.ProcessEnv): Promise<void>;
}

const defaultAtSpiMenuDriver: AtSpiMenuDriver = {
  async findMainBrowserPid(profileDir: string): Promise<number | null> {
    const { stdout } = await execFileAsync("ps", ["-eo", "pid,args"], {
      encoding: "utf8",
    });
    const marker = `--user-data-dir=${profileDir}`;
    for (const line of stdout.split("\n")) {
      if (line.includes(marker) && !line.includes("--type=")) {
        const pid = Number(line.trim().split(/\s+/)[0]);
        if (Number.isInteger(pid) && pid > 0) {
          return pid;
        }
      }
    }
    return null;
  },

  async openReportUnsafeSiteMenu(
    pid: number,
    env: NodeJS.ProcessEnv
  ): Promise<void> {
    try {
      await execFileAsync(
        "python3",
        ["-c", AT_SPI_OPEN_MENU_SCRIPT, String(pid)],
        {
          encoding: "utf8",
          env,
          timeout: 25_000,
        }
      );
    } catch (error) {
      const err = error as { stderr?: string; killed?: boolean; message?: string };
      const detail =
        err.stderr?.trim() ||
        (err.killed ? "AT-SPI helper timed out after 25000ms" : err.message) ||
        String(error);
      throw new Error(detail);
    }
  },
};

export interface ChromeUnsafeSiteServiceDeps {
  readConfigFn?: typeof readConfig;
  menuDriver?: AtSpiMenuDriver;
  sleepFn?: (ms: number) => Promise<void>;
  runSingleReportFn?: (
    url: string,
    options?: ChromeUnsafeSiteRunnerOptions
  ) => Promise<ChromeUnsafeSiteRunResult>;
  idleCloseMs?: number;
  retryDelayMs?: number;
  dialogOpenPollTimeoutMs?: number;
}

export class ChromeUnsafeSiteReportService {
  private context: BrowserContext | null = null;
  private cdp: LoopbackCdpClient | null = null;
  private safeBrowsingPage: Page | null = null;
  private activeProfileDir: string | null = null;
  private browserPid: number | null = null;
  private browserEnv: NodeJS.ProcessEnv | null = null;
  private launchPromise: Promise<BrowserContext> | null = null;
  private activeOps = 0;
  private idleCloseTimer: NodeJS.Timeout | null = null;
  public idleCloseMs: number;
  private retryDelayMs: number;
  private dialogOpenPollTimeoutMs: number;

  private queue: ChromeUnsafeSiteTask[] = [];
  private pendingUrls = new Set<string>();
  private processing = false;
  private inFlight: Promise<void> | null = null;
  private activeTask: ChromeUnsafeSiteTask | null = null;
  private stopped = false;
  private paused = false;
  private counters = {
    submitted: 0,
    skipped: 0,
    gaveUp: 0,
  };

  private readonly readConfigFn: typeof readConfig;
  private readonly menuDriver: AtSpiMenuDriver;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly runSingleReportOverride?: (
    url: string,
    options?: ChromeUnsafeSiteRunnerOptions
  ) => Promise<ChromeUnsafeSiteRunResult>;

  constructor(deps: ChromeUnsafeSiteServiceDeps = {}) {
    this.readConfigFn = deps.readConfigFn ?? readConfig;
    this.menuDriver = deps.menuDriver ?? defaultAtSpiMenuDriver;
    this.sleepFn = deps.sleepFn ?? ((ms) => delay(ms));
    this.runSingleReportOverride = deps.runSingleReportFn;
    this.idleCloseMs = deps.idleCloseMs ?? IDLE_CLOSE_MS;
    this.retryDelayMs = deps.retryDelayMs ?? RETRY_DELAY_MS;
    this.dialogOpenPollTimeoutMs = deps.dialogOpenPollTimeoutMs ?? 3_000;
  }

  async init(): Promise<void> {
    // Persistent Chrome profile is launched lazily on the first report and
    // closed after idleCloseMs so idle RAM usage stays at 0 MB.
  }

  async reconcileQueuedReports(): Promise<void> {
    const abandoned = await abandonStaleReports(15, "safe_browsing_chrome");
    if (abandoned > 0) {
      console.log(
        `[chrome-unsafe-site] marked ${abandoned} stale queued report(s) abandoned`
      );
    }
  }

  /**
   * Waits for any in-flight Chrome report to finish before `hunterProxy` rotates
   * IP so active submissions are not severed mid-flight.
   */
  async pauseForRotation(timeoutMs: number = 60_000): Promise<void> {
    this.paused = true;
    const inFlight = this.inFlight;
    if (inFlight != null) {
      await Promise.race([inFlight, this.sleepFn(timeoutMs)]).catch(() => {});
    }
  }

  resume(): void {
    this.paused = false;
  }

  private async waitWhilePaused(): Promise<void> {
    while (this.paused && !this.stopped) {
      await this.sleepFn(500);
    }
  }

  private clearIdleCloseTimer(): void {
    if (this.idleCloseTimer != null) {
      globalThis.clearTimeout(this.idleCloseTimer);
      this.idleCloseTimer = null;
    }
  }

  private scheduleIdleClose(): void {
    this.clearIdleCloseTimer();
    if (
      this.context == null ||
      this.activeOps > 0 ||
      this.queue.length > 0
    ) {
      return;
    }

    this.idleCloseTimer = globalThis.setTimeout(() => {
      this.idleCloseTimer = null;
      if (this.activeOps > 0 || this.queue.length > 0 || this.context == null) {
        return;
      }
      console.log("[chrome-unsafe-site] Closing idle reporter browser");
      void this.closeBrowserContext();
    }, this.idleCloseMs);
    this.idleCloseTimer.unref?.();
  }

  private async closeBrowserContext(): Promise<void> {
    this.launchPromise = null;
    const cdp = this.cdp;
    const context = this.context;
    this.cdp = null;
    this.context = null;
    this.safeBrowsingPage = null;
    this.browserPid = null;
    this.browserEnv = null;

    if (cdp) {
      cdp.close();
    }
    if (context) {
      await context.close().catch(() => {});
    }
  }

  private async resolveConfig(): Promise<ResolvedChromeUnsafeSiteReportConfig> {
    const config = await this.readConfigFn();
    return resolveChromeUnsafeSiteReportConfig(config.chromeUnsafeSiteReport);
  }

  private async connectLoopbackCdp(profileDir: string): Promise<LoopbackCdpClient> {
    const portFile = path.join(profileDir, "DevToolsActivePort");
    let raw: string | null = null;
    for (let i = 0; i < 50; i++) {
      try {
        raw = await fs.readFile(portFile, "utf8");
        if (raw.trim() !== "") {
          break;
        }
      } catch {
        // Wait for Chrome to write DevToolsActivePort
      }
      await this.sleepFn(100);
    }

    if (!raw || raw.trim() === "") {
      throw new Error(
        `Chrome did not write DevToolsActivePort in ${profileDir}`
      );
    }

    const [port, wsPath] = raw.trim().split(/\r?\n/);
    if (!port || !wsPath) {
      throw new Error(`Malformed DevToolsActivePort content: ${raw.trim()}`);
    }

    const client = new LoopbackCdpClient();
    await client.connect(`ws://127.0.0.1:${port}${wsPath}`);
    await client.send("Target.setDiscoverTargets", { discover: true }).catch(() => {});
    return client;
  }

  private async ensureSafeBrowsingTab(context: BrowserContext): Promise<Page> {
    if (this.safeBrowsingPage && !this.safeBrowsingPage.isClosed()) {
      return this.safeBrowsingPage;
    }

    const existing = context.pages()[0];
    const page = existing ?? (await context.newPage());
    this.safeBrowsingPage = page;

    await page.goto(SAFE_BROWSING_DEBUG_URL, {
      waitUntil: "domcontentloaded",
      timeout: 15_000,
    });
    await this.sleepFn(500);

    // Belt-and-suspenders: if Chrome ignored Local State and gated internal debug pages,
    // click the built-in enable button on chrome://chrome-urls once and return.
    const enableBtn = page.getByRole("button", {
      name: /Enable internal debugging pages/i,
    });
    const gated = await page
      .evaluate(() =>
        (document.body?.innerText || "").includes(
          "Internal debugging pages are currently disabled"
        )
      )
      .catch(() => false);
    if (gated) {
      await page.goto("chrome://chrome-urls", {
        waitUntil: "domcontentloaded",
        timeout: 15_000,
      });
      await this.sleepFn(500);
      if (await enableBtn.isVisible().catch(() => false)) {
        await enableBtn.click();
        await this.sleepFn(500);
      }
      await page.goto(SAFE_BROWSING_DEBUG_URL, {
        waitUntil: "domcontentloaded",
        timeout: 15_000,
      });
      await this.sleepFn(500);
    }

    return page;
  }

  private async acquireBrowserContext(
    options: ChromeUnsafeSiteRunnerOptions = {}
  ): Promise<{
    context: BrowserContext;
    cdp: LoopbackCdpClient;
    safeBrowsingPage: Page;
    profileDir: string;
    pid: number;
    env: NodeJS.ProcessEnv;
  }> {
    this.activeOps++;
    this.clearIdleCloseTimer();

    try {
      const resolved = await this.resolveConfig();
      const targetProfileDir = path.resolve(
        process.cwd(),
        options.profileDirOverride ?? resolved.profileDir
      );

      if (
        this.context != null &&
        this.cdp?.isOpen() &&
        this.activeProfileDir === targetProfileDir &&
        this.browserPid != null &&
        this.browserEnv != null
      ) {
        const safeBrowsingPage = await this.ensureSafeBrowsingTab(this.context);
        return {
          context: this.context,
          cdp: this.cdp,
          safeBrowsingPage,
          profileDir: targetProfileDir,
          pid: this.browserPid,
          env: this.browserEnv,
        };
      }

      if (this.launchPromise == null) {
        this.launchPromise = (async () => {
          await this.closeBrowserContext();
          await cleanStaleProfileLocks(targetProfileDir);
          await seedChromeUnsafeSiteProfile(targetProfileDir, {
            enhancedProtection: resolved.enhancedProtection,
          });

          const proxy =
            options.proxyOverride !== undefined
              ? options.proxyOverride ?? undefined
              : await parseProxy("hunter");
          const launchConfig = buildChromeUnsafeSiteLaunchConfig(
            targetProfileDir,
            proxy
          );
          const launchEnv = buildChromeUnsafeSiteEnv();

          console.log(
            `[chrome-unsafe-site] Launching persistent Chrome reporter (Safe Browsing: ${resolved.enhancedProtection ? "Enhanced" : "Standard"}, display: ${launchEnv.DISPLAY}, profile: ${targetProfileDir})`
          );

          const context = await chromium.launchPersistentContext(
            targetProfileDir,
            {
              headless: false,
              channel: "chrome",
              chromiumSandbox: true,
              ...(launchConfig.proxy ? { proxy: launchConfig.proxy } : {}),
              ignoreDefaultArgs: true,
              args: launchConfig.args,
              env: launchEnv as Record<string, string>,
            }
          );

          const cdp = await this.connectLoopbackCdp(targetProfileDir);
          const pid = await this.menuDriver.findMainBrowserPid(targetProfileDir);
          if (pid == null) {
            cdp.close();
            await context.close().catch(() => {});
            throw new Error(
              `Could not locate main Chrome PID for profile ${targetProfileDir}`
            );
          }

          this.context = context;
          this.cdp = cdp;
          this.activeProfileDir = targetProfileDir;
          this.browserPid = pid;
          this.browserEnv = launchEnv;
          return context;
        })().finally(() => {
          this.launchPromise = null;
        });
      }

      const context = await this.launchPromise;
      const safeBrowsingPage = await this.ensureSafeBrowsingTab(context);
      if (this.cdp == null || this.browserPid == null || this.browserEnv == null) {
        throw new Error("Reporter browser context closed unexpectedly");
      }

      return {
        context,
        cdp: this.cdp,
        safeBrowsingPage,
        profileDir: targetProfileDir,
        pid: this.browserPid,
        env: this.browserEnv,
      };
    } catch (error) {
      this.releaseBrowserContext();
      throw error;
    }
  }

  private releaseBrowserContext(): void {
    this.activeOps = Math.max(0, this.activeOps - 1);
    if (this.activeOps === 0) {
      this.scheduleIdleClose();
    }
  }

  /**
   * Queues a scam URL for reporting via Chrome's built-in
   * Overflow menu (⋮) -> Help -> Report an unsafe site -> Send flow.
   */
  async enqueueReport(
    url: string,
    reportContext?: ReportContext
  ): Promise<void> {
    const input = reportInput(
      "safe_browsing_chrome",
      "threat_intel",
      url,
      reportContext
    );

    if (this.stopped) {
      await logSkippedReport(input, "service_stopped");
      return;
    }

    try {
      const resolved = await this.resolveConfig();
      if (!resolved.enabled) {
        await logSkippedReport(input, "disabled");
        return;
      }
    } catch (error) {
      console.warn(
        `[chrome-unsafe-site] Could not read config before enqueueing (${error}); continuing with defaults`
      );
    }

    if (hasStrictRedirectToken(url)) {
      console.log(
        `[chrome-unsafe-site] skipping ${url} (strict single-use redirect token)`
      );
      await logSkippedReport(input, "strict_redirect_token");
      return;
    }

    if (this.pendingUrls.has(url)) {
      console.log(
        `[chrome-unsafe-site] ${url} is already queued, skipping duplicate`
      );
      await logSkippedReport(input, "already_queued");
      return;
    }

    const submissionId = await startReport(input, { startedAt: null });
    this.pendingUrls.add(url);
    this.queue.push({ url, attempts: 0, submissionId });
    console.log(
      `[chrome-unsafe-site] queued report for ${url} (${this.queue.length} in queue)`
    );
    void this.processQueue();
  }

  private async processQueue(): Promise<void> {
    if (this.processing || this.stopped) {
      return;
    }

    this.processing = true;
    try {
      while (this.queue.length > 0 && !this.stopped) {
        await this.waitWhilePaused();
        if (this.stopped) {
          break;
        }

        const task = this.queue.shift()!;
        task.attempts++;
        this.activeTask = task;
        await markReportStarted(task.submissionId);

        const run = (async () => {
          const result = await this.runWithHardTimeout(task.url);
          await this.handleResult(task, result);
        })();

        this.inFlight = run;
        try {
          await run;
        } finally {
          this.inFlight = null;
          this.activeTask = null;
        }
      }
    } finally {
      this.processing = false;
    }
  }

  private async runWithHardTimeout(
    url: string,
    options?: ChromeUnsafeSiteRunnerOptions
  ): Promise<ChromeUnsafeSiteRunResult> {
    const runner = this.runSingleReportOverride
      ? () => this.runSingleReportOverride!(url, options)
      : () => this.reportUrlViaChromeMenu(url, options);

    let timer: NodeJS.Timeout | undefined;
    try {
      return await Promise.race([
        runner(),
        new Promise<ChromeUnsafeSiteRunResult>((resolve) => {
          timer = globalThis.setTimeout(() => {
            resolve({
              status: "error",
              errorMessage: `Chrome unsafe-site report timed out after ${REPORT_HARD_TIMEOUT_MS}ms`,
              metadata: { timed_out: true },
            });
          }, REPORT_HARD_TIMEOUT_MS);
        }),
      ]);
    } catch (error) {
      return {
        status: "error",
        errorMessage: error instanceof Error ? error.message : String(error),
      };
    } finally {
      if (timer) {
        globalThis.clearTimeout(timer);
      }
    }
  }

  private async handleResult(
    task: ChromeUnsafeSiteTask,
    result: ChromeUnsafeSiteRunResult
  ): Promise<void> {
    if (result.status === "success") {
      this.pendingUrls.delete(task.url);
      this.counters.submitted++;
      await finishReport(task.submissionId, {
        status: "success",
        responseSnippet: result.responseSnippet ?? null,
        metadata: {
          attempts: task.attempts,
          ...(result.metadata ?? {}),
        },
      });
      console.log(
        `[chrome-unsafe-site] report succeeded for ${task.url} (attempt ${task.attempts}/${MAX_ATTEMPTS})`
      );
    } else if (result.status === "skipped") {
      this.pendingUrls.delete(task.url);
      this.counters.skipped++;
      await finishReport(task.submissionId, {
        status: "skipped",
        responseSnippet: result.responseSnippet ?? null,
        metadata: {
          attempts: task.attempts,
          ...(result.reason ? { reason: result.reason } : {}),
          ...(result.metadata ?? {}),
        },
      });
      console.log(
        `[chrome-unsafe-site] skipped ${task.url} (${result.reason ?? "skipped"})`
      );
    } else if (task.attempts < MAX_ATTEMPTS && !this.stopped) {
      console.warn(
        `[chrome-unsafe-site] report failed for ${task.url} (attempt ${task.attempts}/${MAX_ATTEMPTS}): ${result.errorMessage ?? "unknown error"}; retrying in ${this.retryDelayMs / 1000}s`
      );
      await updateReportProgress(task.submissionId, {
        attempts: task.attempts,
        last_status: result.status,
        last_error: result.errorMessage ?? null,
        last_attempt_at: new Date().toISOString(),
      });
      await this.sleepFn(this.retryDelayMs);
      if (this.stopped) {
        this.pendingUrls.delete(task.url);
        await finishReport(task.submissionId, {
          status: "abandoned",
          errorMessage: "service stopped during retry delay",
          metadata: { attempts: task.attempts, reason: "shutdown" },
        });
      } else {
        this.queue.push(task);
      }
    } else {
      this.pendingUrls.delete(task.url);
      this.counters.gaveUp++;
      await finishReport(task.submissionId, {
        status: "error",
        errorMessage:
          result.errorMessage ?? `gave up after ${task.attempts} attempt(s)`,
        metadata: {
          attempts: task.attempts,
          gave_up: true,
          ...(result.metadata ?? {}),
        },
      });
      console.error(
        `[chrome-unsafe-site] gave up on ${task.url} after ${task.attempts} attempt(s): ${result.errorMessage ?? "unknown error"}`
      );
    }

    console.log(
      `[chrome-unsafe-site] lifetime: ${this.counters.submitted} submitted, ${this.counters.skipped} skipped, ${this.counters.gaveUp} gave up`
    );
  }

  private async readCsdSnapshot(
    safeBrowsingPage: Page
  ): Promise<SafeBrowsingCsdSnapshot> {
    const raw = await safeBrowsingPage.evaluate(() => {
      const readContainer = (selector: string): string[] => {
        const container = document.querySelector(selector);
        if (!container) return [];
        const items: string[] = [];
        for (const child of Array.from(container.children)) {
          const text = child.textContent?.trim();
          if (text) items.push(text);
        }
        if (items.length === 0) {
          const fallback = container.textContent?.trim();
          if (fallback) items.push(fallback);
        }
        return items;
      };

      return {
        requests: readContainer("#sent-client-phishing-requests-list"),
        responses: readContainer("#received-client-phishing-response-list"),
      };
    });

    return parseSafeBrowsingCsdSnapshot(raw.requests, raw.responses);
  }

  private async findReportUnsafeSiteTarget(
    cdp: LoopbackCdpClient
  ): Promise<CdpTargetInfo | null> {
    const res = await cdp.send("Target.getTargets");
    const targetInfos = (res.targetInfos ?? []) as CdpTargetInfo[];
    return (
      targetInfos.find((t) =>
        t.url.startsWith(REPORT_UNSAFE_SITE_DIALOG_PREFIX)
      ) ?? null
    );
  }

  private async openReportUnsafeSiteDialog(
    cdp: LoopbackCdpClient,
    pid: number,
    env: NodeJS.ProcessEnv
  ): Promise<CdpTargetInfo> {
    let lastError: unknown = null;

    for (let attempt = 1; attempt <= AT_SPI_MENU_ATTEMPTS; attempt++) {
      try {
        await this.menuDriver.openReportUnsafeSiteMenu(pid, env);
      } catch (error) {
        lastError = error;
        if (attempt < AT_SPI_MENU_ATTEMPTS) {
          await this.sleepFn(300);
          continue;
        }
        throw new Error(
          `AT-SPI menu navigation failed for Chrome PID ${pid}: ${error instanceof Error ? error.message : String(error)}`
        );
      }

      const deadline = Date.now() + this.dialogOpenPollTimeoutMs;
      while (Date.now() < deadline) {
        const target = await this.findReportUnsafeSiteTarget(cdp);
        if (target) {
          return target;
        }
        await this.sleepFn(150);
      }

      if (attempt < AT_SPI_MENU_ATTEMPTS) {
        await this.sleepFn(300);
      }
    }

    throw new Error(
      `Failed to open ${REPORT_UNSAFE_SITE_DIALOG_PREFIX} via AT-SPI Overflow menu -> Help -> Report an unsafe site${lastError ? ` (${lastError instanceof Error ? lastError.message : String(lastError)})` : ""}`
    );
  }

  private async readDialogState(
    cdp: LoopbackCdpClient,
    sessionId: string
  ): Promise<ReportUnsafeSiteDialogState> {
    const evalRes = await cdp.send(
      "Runtime.evaluate",
      {
        expression: `(() => {
          const app = document.querySelector('report-unsafe-site-app');
          if (!app || !app.shadowRoot) {
            return {
              found: false,
              pageUrl: '',
              includeScreenshot: false,
              screenshotLen: 0,
              sendDisabled: true,
              cancelText: null,
              sendText: null
            };
          }
          const sr = app.shadowRoot;
          const sendBtn = sr.querySelector('cr-button.action-button');
          const cancelBtn = sr.querySelector('#cancel-button');
          return {
            found: true,
            pageUrl: String(app.pageUrl_ || ''),
            includeScreenshot: Boolean(app.includeScreenshot_),
            screenshotLen: String(app.screenshotDataUri_ || '').length,
            sendDisabled: Boolean(sendBtn ? sendBtn.disabled : true),
            cancelText: cancelBtn ? (cancelBtn.textContent || '').trim() : null,
            sendText: sendBtn ? (sendBtn.textContent || '').trim() : null
          };
        })()`,
        returnByValue: true,
      },
      sessionId
    );

    const value = (evalRes.result as { value?: ReportUnsafeSiteDialogState } | undefined)
      ?.value;
    if (!value) {
      return {
        found: false,
        pageUrl: "",
        includeScreenshot: false,
        screenshotLen: 0,
        sendDisabled: true,
        cancelText: null,
        sendText: null,
      };
    }
    return value;
  }

  private async waitForTargetDestroyed(
    cdp: LoopbackCdpClient,
    targetId: string,
    timeoutMs: number
  ): Promise<boolean> {
    let destroyed = false;
    const unsubscribe = cdp.on("Target.targetDestroyed", (params) => {
      if (params.targetId === targetId) {
        destroyed = true;
      }
    });

    try {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        if (destroyed) {
          return true;
        }
        const stillOpen = await this.findReportUnsafeSiteTarget(cdp)
          .then((target) => target?.targetId === targetId)
          .catch(() => false);
        if (!stillOpen) {
          return true;
        }
        await this.sleepFn(250);
      }
      return false;
    } finally {
      unsubscribe();
    }
  }

  private async takeFailureScreenshot(
    page: Page | null,
    url: string
  ): Promise<string | null> {
    if (!page || page.isClosed()) {
      return null;
    }
    try {
      await fs.mkdir(SAFE_BROWSING_SCREENSHOT_DIR, { recursive: true });
      const hostname = new URL(url).hostname.replace(/[^a-zA-Z0-9.-]/g, "_");
      const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
      const filePath = path.join(
        SAFE_BROWSING_SCREENSHOT_DIR,
        `chrome_unsafe_site_failure_${hostname}_${timestamp}.png`
      );
      await page.screenshot({ path: filePath, fullPage: false, timeout: 10_000 });
      console.error(`[chrome-unsafe-site] Saved failure screenshot to ${filePath}`);
      return filePath;
    } catch (error) {
      console.error(
        `[chrome-unsafe-site] Failed to save failure screenshot: ${error}`
      );
      return null;
    }
  }

  /**
   * Executes one end-to-end Chrome "Report an unsafe site" submission.
   * When `options.dryRun` is true, opens the dialog, validates URL and
   * screenshot capture, and clicks Cancel without sending anything to Google.
   */
  async reportUrlViaChromeMenu(
    url: string,
    options: ChromeUnsafeSiteRunnerOptions = {}
  ): Promise<ChromeUnsafeSiteRunResult> {
    let sitePage: Page | null = null;
    let dialogSessionId: string | null = null;
    let cdpRef: LoopbackCdpClient | null = null;

    let acquired: Awaited<ReturnType<typeof this.acquireBrowserContext>>;
    try {
      acquired = await this.acquireBrowserContext(options);
    } catch (error) {
      return {
        status: "error",
        errorMessage: `Failed to launch reporter browser: ${error instanceof Error ? error.message : String(error)}`,
      };
    }

    const { context, cdp, safeBrowsingPage, pid, env } = acquired;
    cdpRef = cdp;

    try {
      // Clear cookies between reports so prior scam visits do not pollute state.
      await context.clearCookies().catch(() => {});

      sitePage = await context.newPage();
      sitePage.on("popup", (popup) => {
        void popup.close().catch(() => {});
      });
      sitePage.on("dialog", (dialog) => {
        void dialog.dismiss().catch(() => {});
      });

      await blockMailtoLinks(sitePage);
      await sitePage.addInitScript(buildReporterTrapNeutralizerScript());
      await spoofWindowsChrome(context, sitePage);

      try {
        await sitePage.goto(url, {
          waitUntil: "load",
          timeout: NAVIGATION_TIMEOUT_MS,
        });
      } catch (navError) {
        const currentUrl = sitePage.url();
        const title = await sitePage.title().catch(() => "");
        const bodyText = await sitePage
          .evaluate(() => document.body?.innerText?.slice(0, 1000) ?? "")
          .catch(() => "");

        if (isSafeBrowsingInterstitial(currentUrl, title, bodyText)) {
          return {
            status: "skipped",
            reason: "already_flagged_by_safe_browsing",
            responseSnippet: "Skipped: already flagged by Safe Browsing",
            metadata: { landed_url: currentUrl },
          };
        }

        // Some scam pages intentionally hang `window.onload` while rendering
        // the warning UI. Continue if navigation already landed on http(s).
        const isTimeout =
          navError instanceof Error && /timeout/i.test(navError.message);
        if (
          !isTimeout ||
          (!currentUrl.startsWith("http://") &&
            !currentUrl.startsWith("https://"))
        ) {
          throw navError;
        }
        console.warn(
          `[chrome-unsafe-site] Navigation load timed out for ${url}, continuing with landed page ${currentUrl}`
        );
      }

      await this.sleepFn(POST_LOAD_SETTLE_MS);

      const preClickUrl = sitePage.url();
      const preClickTitle = await sitePage.title().catch(() => "");
      const preClickBody = await sitePage
        .evaluate(() => document.body?.innerText?.slice(0, 1000) ?? "")
        .catch(() => "");

      if (isSafeBrowsingInterstitial(preClickUrl, preClickTitle, preClickBody)) {
        return {
          status: "skipped",
          reason: "already_flagged_by_safe_browsing",
          responseSnippet: "Skipped: already flagged by Safe Browsing",
          metadata: { landed_url: preClickUrl },
        };
      }

      if (
        !preClickUrl.startsWith("http://") &&
        !preClickUrl.startsWith("https://")
      ) {
        throw new Error(
          `Active tab is not on an http(s) page (url: ${preClickUrl})`
        );
      }

      // Click to activate click-to-reveal tech support scams (e.g. decoy
      // dating/adult pages that only reveal the fake Defender warning and
      // phone overlay on click), then allow the reveal animation to paint.
      await sitePage.bringToFront();
      await sitePage.mouse.click(0, 0).catch(() => {});
      await this.sleepFn(POST_CLICK_SETTLE_MS);

      const landedUrl = sitePage.url();
      const pageTitle = await sitePage.title().catch(() => "");
      const bodyText = await sitePage
        .evaluate(() => document.body?.innerText?.slice(0, 1000) ?? "")
        .catch(() => "");

      if (isSafeBrowsingInterstitial(landedUrl, pageTitle, bodyText)) {
        return {
          status: "skipped",
          reason: "already_flagged_by_safe_browsing",
          responseSnippet: "Skipped: already flagged by Safe Browsing",
          metadata: { landed_url: landedUrl },
        };
      }

      if (
        !landedUrl.startsWith("http://") &&
        !landedUrl.startsWith("https://")
      ) {
        throw new Error(
          `Active tab left http(s) after click activation (url: ${landedUrl})`
        );
      }

      // Safety fallback in case fullscreen was entered despite the init script.
      await sitePage
        .evaluate(async () => {
          if (document.fullscreenElement) {
            await document.exitFullscreen().catch(() => {});
          }
        })
        .catch(() => {});

      await sitePage.bringToFront();
      await this.sleepFn(200);

      const dialogTarget = await this.openReportUnsafeSiteDialog(cdp, pid, env);
      const attachRes = await cdp.send("Target.attachToTarget", {
        targetId: dialogTarget.targetId,
        flatten: true,
      });
      dialogSessionId = String(attachRes.sessionId ?? "");
      if (!dialogSessionId) {
        throw new Error("Target.attachToTarget returned empty sessionId");
      }

      // Wait for report-unsafe-site-app to populate URL & screenshot.
      const readyDeadline = Date.now() + DIALOG_READY_TIMEOUT_MS;
      const screenshotDeadline = Date.now() + DIALOG_SCREENSHOT_WAIT_MS;
      let state = await this.readDialogState(cdp, dialogSessionId);
      while (Date.now() < readyDeadline) {
        const hasUrl = state.found && state.pageUrl.length > 0 && !state.sendDisabled;
        const screenshotReady =
          state.screenshotLen > 0 || Date.now() >= screenshotDeadline;
        if (hasUrl && screenshotReady) {
          break;
        }
        await this.sleepFn(200);
        state = await this.readDialogState(cdp, dialogSessionId);
      }

      if (!state.found || !state.pageUrl) {
        throw new Error(
          "report-unsafe-site-app did not populate pageUrl_ before timeout"
        );
      }
      if (
        !state.pageUrl.startsWith("http://") &&
        !state.pageUrl.startsWith("https://")
      ) {
        throw new Error(
          `Refusing to submit non-http(s) dialog pageUrl: ${state.pageUrl}`
        );
      }
      if (!urlsShareSite(landedUrl, state.pageUrl) && !urlsShareSite(url, state.pageUrl)) {
        throw new Error(
          `Dialog pageUrl (${state.pageUrl}) does not match active tab (${landedUrl})`
        );
      }
      if (state.sendDisabled) {
        throw new Error("Send button remained disabled in Report Unsafe Site dialog");
      }

      if (options.dryRun) {
        const cancelRes = await cdp.send(
          "Runtime.evaluate",
          {
            expression:
              buildDeferredDialogButtonClickExpression("#cancel-button"),
            returnByValue: true,
          },
          dialogSessionId
        );
        const cancelClicked = Boolean(
          (cancelRes.result as { value?: boolean } | undefined)?.value
        );
        if (!cancelClicked) {
          throw new Error(
            "Cancel button not found or disabled in Report Unsafe Site dialog"
          );
        }
        const closed = await this.waitForTargetDestroyed(
          cdp,
          dialogTarget.targetId,
          5_000
        );
        if (!closed) {
          throw new Error("Report Unsafe Site dialog did not close after Cancel click");
        }
        dialogSessionId = null;
        return {
          status: "success",
          responseSnippet: "Dry run canceled (dialog & screenshot verified)",
          metadata: {
            dry_run: true,
            dialog_page_url: state.pageUrl,
            include_screenshot: state.includeScreenshot,
            screenshot_data_uri_length: state.screenshotLen,
            cancel_text: state.cancelText,
            send_text: state.sendText,
          },
        };
      }

      const beforeSnapshot = await this.readCsdSnapshot(safeBrowsingPage);

      // Click the Send button inside report-unsafe-site-app's shadow DOM.
      const sendRes = await cdp.send(
        "Runtime.evaluate",
        {
          expression: buildDeferredDialogButtonClickExpression(
            "cr-button.action-button"
          ),
          returnByValue: true,
        },
        dialogSessionId
      );
      const sendClicked = Boolean(
        (sendRes.result as { value?: boolean } | undefined)?.value
      );
      if (!sendClicked) {
        throw new Error(
          "Send button not found or disabled in Report Unsafe Site dialog"
        );
      }

      const dialogClosed = await this.waitForTargetDestroyed(
        cdp,
        dialogTarget.targetId,
        DIALOG_SEND_CLOSE_TIMEOUT_MS
      );
      if (!dialogClosed) {
        // Best-effort close via Cancel so the modal does not stay stuck.
        await cdp
          .send(
            "Runtime.evaluate",
            {
              expression:
                buildDeferredDialogButtonClickExpression("#cancel-button"),
              returnByValue: true,
            },
            dialogSessionId,
            3_000
          )
          .catch(() => {});
        throw new Error(
          `Report Unsafe Site dialog did not close within ${DIALOG_SEND_CLOSE_TIMEOUT_MS}ms after clicking Send`
        );
      }
      dialogSessionId = null;

      // Verify outgoing USER_REPORT CSD ping in chrome://safe-browsing/#tab-reporting.
      let matchedPing: MatchedCsdPing | null = null;
      const pingDeadline = Date.now() + CSD_PING_WAIT_TIMEOUT_MS;
      while (Date.now() < pingDeadline) {
        const afterSnapshot = await this.readCsdSnapshot(safeBrowsingPage);
        matchedPing = findMatchingUserReportPing(
          beforeSnapshot,
          afterSnapshot,
          url,
          state.pageUrl
        );
        if (matchedPing) {
          break;
        }
        await this.sleepFn(250);
      }

      if (!matchedPing) {
        throw new Error(
          "Dialog closed after Send, but no USER_REPORT ClientPhishingRequest was logged in chrome://safe-browsing/#tab-reporting"
        );
      }

      return {
        status: "success",
        responseSnippet: formatCsdResponseSnippet(matchedPing),
        metadata: {
          dialog_page_url: state.pageUrl,
          landed_url: landedUrl,
          include_screenshot: state.includeScreenshot,
          screenshot_data_uri_length: state.screenshotLen,
          csd_ping_verified: true,
          csd_detection_type: matchedPing.request.clientSideDetectionType,
          csd_has_screenshot: matchedPing.request.hasScreenshot,
          csd_client_score: matchedPing.request.clientScore,
          csd_response_phishy: matchedPing.response?.phishy ?? null,
        },
      };
    } catch (error) {
      // Best-effort cancel if the modal dialog is still open so future reports aren't blocked.
      if (cdpRef && dialogSessionId) {
        await cdpRef
          .send(
            "Runtime.evaluate",
            {
              expression:
                buildDeferredDialogButtonClickExpression("#cancel-button"),
              returnByValue: true,
            },
            dialogSessionId,
            3_000
          )
          .catch(() => {});
      }

      const screenshot = await this.takeFailureScreenshot(sitePage, url);
      return {
        status: "error",
        errorMessage: error instanceof Error ? error.message : String(error),
        metadata: screenshot ? { screenshot_path: screenshot } : {},
      };
    } finally {
      await sitePage?.close({ runBeforeUnload: false }).catch(() => {});
      this.releaseBrowserContext();
    }
  }

  async close(): Promise<void> {
    this.clearIdleCloseTimer();
    this.stopped = true;

    const queuedTasks = this.queue.splice(0);
    for (const task of queuedTasks) {
      await finishReport(task.submissionId, {
        status: "abandoned",
        errorMessage: "service stopped before submission",
        metadata: { attempts: task.attempts, reason: "shutdown" },
      });
    }
    this.pendingUrls.clear();

    if (this.inFlight) {
      await Promise.race([this.inFlight, this.sleepFn(15_000)]).catch(() => {});
      this.inFlight = null;
    }

    if (this.activeTask) {
      await finishReport(this.activeTask.submissionId, {
        status: "abandoned",
        errorMessage: "service stopped while submission was in flight",
        metadata: {
          attempts: this.activeTask.attempts,
          reason: "shutdown",
        },
      });
      this.activeTask = null;
    }

    await this.closeBrowserContext();
  }
}

export const chromeUnsafeSiteReportService = new ChromeUnsafeSiteReportService();
