import fs from "fs/promises";
import path from "path";
import { setTimeout as delay } from "timers/promises";
import { BrowserContext, CDPSession, Page, chromium, type Cookie } from "patchright";
import pool from "../../dbPool.js";
import { readConfig, resolveWebPushConfig, type ResolvedWebPushConfig } from "../../config.js";
import { getBrowserLaunchArgs } from "../browser/browserManagerService.js";
import {
  blockGoogleAnalytics,
  blockMailtoLinks,
  buildWebGLSpoofScript,
  buildWindowsPlatformSpoofScript,
  buildWindowsUserAgentOverride,
  parseProxy,
  simulateRandomMouseMovements,
  type WindowsUserAgentOverride,
} from "../../utils/playwrightUtilities.js";
import { getRandomWebGLConfig } from "../../utils/webglConfigs.js";
import {
  buildWebPushProxyConfig,
  evaluatePushCandidateDetection,
  extractFallbackClickUrl,
  extractOrigin,
  formatPushFailureError,
  parseSubscriptionPost,
} from "../../utils/webPushUtils.js";
import type { DetectedSignals } from "../classification/signalService.js";
import { logHunterEvent } from "../logging/hunterEventLogger.js";

export interface PushCandidate {
  trapUrl: string;
  origin: string;
  sourceHunter: string;
  sourceUrl: string;
  detectionReason: string;
  referer?: string;
  cookies?: Cookie[];
}

export function shouldReplayPushSourceUrl(
  sourceHunter: string,
  sourceUrl: string,
  trapUrl: string
): boolean {
  return (
    sourceHunter === "typosquat" &&
    /^https?:\/\//i.test(sourceUrl) &&
    sourceUrl !== trapUrl
  );
}

export interface WebPushInboxOptions {
  profileDir?: string;
  extraProxyBypass?: string;
  proxyOverride?: { server: string; username?: string; password?: string } | null;
  maxSubscriptions?: number;
  visitTimeoutMs?: number;
  patientWaitMs?: number;
  disableWatchdog?: boolean;
}

interface CdpResponse {
  id?: number;
  sessionId?: string;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { code?: number; message?: string };
}

interface SwExtractionResult {
  openWindowUrls: string[];
  title: string | null;
  body: string | null;
  icon: string | null;
  data: unknown;
  matched: boolean;
  error?: string;
}

const MAX_CANDIDATE_QUEUE = 25;
const FAILED_RETRY_COOLDOWN_DAYS = 7;
const QUIET_PRUNE_AGE_DAYS = 14;
const NOTIFICATION_DEDUPE_TTL_MS = 15_000;
const GRANT_NOTIFICATION_DELAY_MS = 650;

const STALE_PROFILE_FILES = [
  "SingletonLock",
  "SingletonSocket",
  "SingletonCookie",
  "DevToolsActivePort",
];

/**
 * Lightweight raw CDP WebSocket client connected to Chrome's loopback DevTools
 * endpoint (`--remote-debugging-port=0`). Used both for browser-level
 * `Target.setAutoAttach` (applying Windows UA + Client Hints to Service Workers
 * before line 1 executes) and main-world `Runtime.evaluate` inside Service Workers
 * to trigger `NotificationEvent('notificationclick')` and capture `openWindow()`.
 */
class LoopbackCdpClient {
  private ws: WebSocket | null = null;
  private nextId = 1;
  private pending = new Map<
    number,
    {
      resolve: (value: Record<string, unknown>) => void;
      reject: (err: Error) => void;
      timer: NodeJS.Timeout;
    }
  >();
  private listeners = new Map<
    string,
    Array<(params: Record<string, unknown>, sessionId?: string) => void>
  >();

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
          const raw = typeof event.data === "string" ? event.data : String(event.data);
          const msg = JSON.parse(raw) as CdpResponse;
          if (msg.id != null && this.pending.has(msg.id)) {
            const entry = this.pending.get(msg.id)!;
            this.pending.delete(msg.id);
            clearTimeout(entry.timer);
            if (msg.error) {
              entry.reject(new Error(msg.error.message || "CDP error"));
            } else {
              entry.resolve(msg.result ?? {});
            }
          } else if (msg.method && this.listeners.has(msg.method)) {
            const callbacks = this.listeners.get(msg.method)!;
            for (const fn of callbacks) {
              try {
                fn(msg.params ?? {}, msg.sessionId);
              } catch (err) {
                console.error(`[webpush] CDP listener error (${msg.method}):`, err);
              }
            }
          }
        } catch {
          // Ignore malformed DevTools frames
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
  ): void {
    const existing = this.listeners.get(method) ?? [];
    existing.push(handler);
    this.listeners.set(method, existing);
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

      this.pending.set(id, { resolve, reject, timer });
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
 * Builds the main-world JavaScript snippet evaluated inside a Service Worker
 * target to trigger `notificationclick`, capture `clients.openWindow(url)` calls
 * without opening any tab, and close the notification.
 */
export function buildSwClickExtractionExpression(
  expectedTitle?: string | null,
  expectedTag?: string | null
): string {
  return `(async () => {
    const expectedTitle = ${JSON.stringify(expectedTitle ?? null)};
    const expectedTag = ${JSON.stringify(expectedTag ?? null)};
    const captured = [];
    const waitPromises = [];
    const origOpenWindow =
      self.clients && typeof self.clients.openWindow === 'function'
        ? self.clients.openWindow.bind(self.clients)
        : null;

    let chosen = null;
    let title = null;
    let body = null;
    let icon = null;
    let safeData = null;

    try {
      const notifs = await self.registration.getNotifications();
      if (!notifs || notifs.length === 0) {
        return {
          openWindowUrls: [],
          title: null,
          body: null,
          icon: null,
          data: null,
          matched: false,
        };
      }

      if (expectedTag) {
        chosen = notifs.find((n) => n && n.tag === expectedTag) || null;
      }
      if (!chosen && expectedTitle) {
        for (let i = notifs.length - 1; i >= 0; i--) {
          if (notifs[i] && notifs[i].title === expectedTitle) {
            chosen = notifs[i];
            break;
          }
        }
      }
      if (!chosen) {
        chosen = notifs[notifs.length - 1];
      }

      title = typeof chosen.title === 'string' ? chosen.title : null;
      body = typeof chosen.body === 'string' ? chosen.body : null;
      icon = typeof chosen.icon === 'string' ? chosen.icon : null;
      try {
        safeData = chosen.data !== undefined ? JSON.parse(JSON.stringify(chosen.data)) : null;
      } catch {
        safeData = null;
      }

      if (self.clients) {
        self.clients.openWindow = function (url) {
          try {
            captured.push(String(url));
          } catch {}
          return Promise.resolve(null);
        };
      }

      const evt = new NotificationEvent('notificationclick', {
        notification: chosen,
        action: '',
      });
      try {
        Object.defineProperty(evt, 'waitUntil', {
          value: function (p) {
            waitPromises.push(Promise.resolve(p).catch(() => {}));
          },
          configurable: true,
        });
      } catch {}

      self.dispatchEvent(evt);

      if (waitPromises.length > 0) {
        await Promise.race([
          Promise.allSettled(waitPromises),
          new Promise((r) => setTimeout(r, 4000)),
        ]);
      }
      // Allow any microtask/timer-delayed openWindow call to flush
      if (captured.length === 0) {
        await new Promise((r) => setTimeout(r, 1200));
      }

      return {
        openWindowUrls: captured,
        title,
        body,
        icon,
        data: safeData,
        matched: true,
      };
    } catch (err) {
      return {
        openWindowUrls: captured,
        title,
        body,
        icon,
        data: safeData,
        matched: chosen != null,
        error: String(err && err.message ? err.message : err),
      };
    } finally {
      try {
        if (chosen && typeof chosen.close === 'function') {
          chosen.close();
        }
      } catch {}
      try {
        if (self.clients && origOpenWindow) {
          self.clients.openWindow = origOpenWindow;
        }
      } catch {}
    }
  })()`;
}

/**
 * Injected into pages and frames visited by the persistent inbox browser so
 * permission prompts appear as realistic user-triggered grants (~650ms pause,
 * genuine default -> granted transition via CDP `context.grantPermissions`)
 * rather than pre-granted permissions. Uses `context.exposeBinding` rather than
 * `fetch()` so strict CSP `connect-src` rules and active Service Worker fetch
 * handlers cannot block grants or traces.
 */
function buildOnDemandPermissionHookScript(): string {
  return `(function () {
    var trace = function (ev, detail) {
      try {
        if (typeof window.__pwPushTrace === 'function') {
          window.__pwPushTrace(ev, String(detail || '').slice(0, 300)).catch(function () {});
        }
      } catch (e) {}
    };
    var ensureGranted = function () {
      try {
        if (typeof window.__pwGrantNotif === 'function') {
          return window.__pwGrantNotif().catch(function () {});
        }
      } catch (e) {}
      return Promise.resolve();
    };

    if (typeof Notification !== 'undefined' && Notification.requestPermission) {
      var origReq = Notification.requestPermission.bind(Notification);
      Notification.requestPermission = function (cb) {
        trace('requestPermission', 'perm_before=' + Notification.permission);
        return ensureGranted()
          .then(function () {
            return origReq();
          })
          .then(function (res) {
            trace('requestPermission_result', res);
            if (typeof cb === 'function') {
              try {
                cb(res);
              } catch (e) {}
            }
            return res;
          });
      };
    }

    if (navigator.serviceWorker && navigator.serviceWorker.register) {
      var origReg = navigator.serviceWorker.register.bind(navigator.serviceWorker);
      navigator.serviceWorker.register = function (scriptURL, opts) {
        trace('sw_register', String(scriptURL));
        return origReg(scriptURL, opts).then(
          function (reg) {
            trace('sw_register_ok', reg && reg.scope ? reg.scope : 'ok');
            return reg;
          },
          function (err) {
            trace('sw_register_err', String(err));
            throw err;
          }
        );
      };
    }

    if (
      typeof PushManager !== 'undefined' &&
      PushManager.prototype &&
      PushManager.prototype.subscribe
    ) {
      var origSub = PushManager.prototype.subscribe;
      PushManager.prototype.subscribe = function (opts) {
        var selfPm = this;
        trace(
          'push_subscribe',
          'perm=' + (typeof Notification !== 'undefined' ? Notification.permission : 'n/a')
        );
        var ready =
          typeof Notification !== 'undefined' && Notification.permission === 'default'
            ? ensureGranted()
            : Promise.resolve();
        return ready
          .then(function () {
            return origSub.call(selfPm, opts);
          })
          .then(
            function (sub) {
              trace(
                'push_subscribe_ok',
                sub && sub.endpoint ? sub.endpoint.slice(0, 200) : 'ok'
              );
              return sub;
            },
            function (err) {
              trace('push_subscribe_err', String(err));
              throw err;
            }
          );
      };
    }
  })();`;
}

export class WebPushInboxService {
  private readonly options: WebPushInboxOptions;
  private resolvedConfig: ResolvedWebPushConfig | null = null;
  private context: BrowserContext | null = null;
  private observerPage: Page | null = null;
  private bgCdp: CDPSession | null = null;
  private rawCdp: LoopbackCdpClient | null = null;
  private uaOverride: WindowsUserAgentOverride | null = null;

  private started = false;
  private stopping = false;
  private paused = false;
  private sessionStartedAtMs = 0;

  private candidateQueue: PushCandidate[] = [];
  private queuedOrigins = new Set<string>();
  private workerRunning = false;
  private activeVisitPromise: Promise<void> | null = null;
  private activeVisitOrigin: string | null = null;
  private activeVisitState: {
    lastPushActivityAt: number;
    swUrl: string | null;
    collectorUrl: string | null;
    channelId: string | null;
    fcmEndpoint: string | null;
    grantedOrigins: Set<string>;
    traceEvents: string[];
  } | null = null;

  private recentNotifications = new Map<string, number>();
  private watchdogTimer: NodeJS.Timeout | null = null;
  private watchdogAttempt = 0;
  private startPromise: Promise<void> | null = null;

  constructor(options: WebPushInboxOptions = {}) {
    this.options = options;
  }

  public isRunning(): boolean {
    return this.started && !this.stopping && this.context != null;
  }

  public getQueueLength(): number {
    return this.candidateQueue.length;
  }

  public async start(): Promise<void> {
    if (this.isRunning()) {
      return;
    }
    if (this.startPromise) {
      return await this.startPromise;
    }

    this.stopping = false;
    this.startPromise = this.launchInbox().finally(() => {
      this.startPromise = null;
    });
    return await this.startPromise;
  }

  private async launchInbox(): Promise<void> {
    const config = await readConfig();
    const resolved = resolveWebPushConfig(config.webpush);
    this.resolvedConfig = {
      ...resolved,
      profileDir: this.options.profileDir ?? resolved.profileDir,
      maxSubscriptions: this.options.maxSubscriptions ?? resolved.maxSubscriptions,
    };

    const absProfileDir = path.isAbsolute(this.resolvedConfig.profileDir)
      ? this.resolvedConfig.profileDir
      : path.join(process.cwd(), this.resolvedConfig.profileDir);

    await fs.mkdir(absProfileDir, { recursive: true });
    for (const staleFile of STALE_PROFILE_FILES) {
      await fs.rm(path.join(absProfileDir, staleFile), { force: true }).catch(() => {});
    }

    let proxyConfig:
      | { server: string; username?: string; password?: string; bypass: string }
      | undefined;
    if (this.options.proxyOverride !== undefined) {
      proxyConfig =
        this.options.proxyOverride != null
          ? buildWebPushProxyConfig(
              this.options.proxyOverride,
              this.options.extraProxyBypass
            )
          : undefined;
    } else {
      const hunterProxy = await parseProxy("hunter");
      proxyConfig = buildWebPushProxyConfig(
        hunterProxy,
        this.options.extraProxyBypass
      );
    }

    console.log(
      `[webpush] Launching persistent FCM inbox (profile=${absProfileDir}, ` +
        `proxy=${proxyConfig ? `${proxyConfig.server} bypass=${proxyConfig.bypass}` : "direct"})`
    );

    const context = await chromium.launchPersistentContext(absProfileDir, {
      channel: "chrome",
      headless: false,
      chromiumSandbox: true,
      viewport: null,
      ...(proxyConfig ? { proxy: proxyConfig } : {}),
      args: [...getBrowserLaunchArgs(), "--remote-debugging-port=0"],
      ignoreDefaultArgs: [
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-sync",
      ],
    });

    this.context = context;
    this.sessionStartedAtMs = Date.now();

    try {
      const observerPage = context.pages()[0] ?? (await context.newPage());
      this.observerPage = observerPage;
      await observerPage.goto("about:blank");

      const rawUa = await observerPage.evaluate(() => navigator.userAgent);
      const browserVersion = context.browser()?.version();
      this.uaOverride = buildWindowsUserAgentOverride(rawUa, browserVersion);

      // Context-level Windows platform + WebGL + on-demand permission hooks
      const webGLConfig = getRandomWebGLConfig();
      await context.addInitScript(buildWindowsPlatformSpoofScript());
      await context.addInitScript(buildWebGLSpoofScript(webGLConfig));
      await context.addInitScript(buildOnDemandPermissionHookScript());

      await this.attachContextRoutesAndListeners(context);
      await this.attachLoopbackCdp(absProfileDir);
      await this.attachBackgroundServiceObserver(context, observerPage);

      this.started = true;
      this.watchdogAttempt = 0;

      context.on("close", () => {
        if (!this.stopping) {
          console.warn("[webpush] Persistent inbox context closed unexpectedly");
          this.handleUnexpectedDisconnect();
        }
      });

      console.log(
        `[webpush] Persistent FCM inbox ready (UA=${this.uaOverride.userAgent})`
      );
      await logHunterEvent("webpush", "cycle_start", "WebPush inbox started", {
        profile_dir: this.resolvedConfig.profileDir,
        max_subscriptions: this.resolvedConfig.maxSubscriptions,
      });

      if (this.candidateQueue.length > 0) {
        void this.drainCandidateQueue();
      }
    } catch (error) {
      await this.teardownResources();
      throw error;
    }
  }

  private async attachContextRoutesAndListeners(
    context: BrowserContext
  ): Promise<void> {
    await context.exposeBinding("__pwGrantNotif", async (source) => {
      const origin = extractOrigin(source.frame?.url?.() ?? "");
      if (this.activeVisitState) {
        this.activeVisitState.lastPushActivityAt = Date.now();
      }
      if (origin && this.activeVisitState) {
        await delay(GRANT_NOTIFICATION_DELAY_MS);
        if (!this.activeVisitState.grantedOrigins.has(origin)) {
          this.activeVisitState.grantedOrigins.add(origin);
          await context
            .grantPermissions(["notifications"], { origin })
            .catch((err) => {
              console.warn(`[webpush] grantPermissions failed for ${origin}:`, err);
            });
        }
        this.activeVisitState.lastPushActivityAt = Date.now();
      }
      return "ok";
    });

    await context.exposeBinding(
      "__pwPushTrace",
      async (source, rawEv: unknown, rawDetail: unknown) => {
        try {
          const ev = typeof rawEv === "string" ? rawEv : "";
          const detail = typeof rawDetail === "string" ? rawDetail : "";
          const frameOrigin = extractOrigin(source.frame?.url?.() ?? "");
          if (this.activeVisitState) {
            this.activeVisitState.lastPushActivityAt = Date.now();
            if (ev) {
              this.activeVisitState.traceEvents.push(
                detail ? `${ev}:${detail.slice(0, 80)}` : ev
              );
            }
            if (ev === "push_subscribe_ok" && detail && detail.startsWith("http")) {
              this.activeVisitState.fcmEndpoint = detail;
            }
            if (ev === "sw_register" && detail && !this.activeVisitState.swUrl) {
              try {
                this.activeVisitState.swUrl = frameOrigin
                  ? new URL(detail, frameOrigin).toString()
                  : detail;
              } catch {
                this.activeVisitState.swUrl = detail;
              }
            }
          }
        } catch {
          // Ignore malformed trace arguments
        }
      }
    );

    context.on("request", (req) => {
      try {
        const state = this.activeVisitState;
        if (!state) return;

        const url = req.url();
        if (req.method() === "POST") {
          const postData = req.postData();
          if (postData) {
            const parsed = parseSubscriptionPost(url, postData);
            if (parsed) {
              state.lastPushActivityAt = Date.now();
              state.collectorUrl = parsed.collectorUrl;
              if (parsed.channelId) state.channelId = parsed.channelId;
              if (parsed.fcmEndpoint) state.fcmEndpoint = parsed.fcmEndpoint;
            }
          }
        }
        if (
          /\bsw\.js\b|service[-_]?worker|firebase-messaging-sw|onesignal|push.*worker/i.test(
            url
          )
        ) {
          state.swUrl = state.swUrl ?? url;
        }
      } catch {
        // Ignore non-fatal request inspection errors
      }
    });

    context.on("serviceworker", (worker) => {
      const url = worker.url();
      if (url.startsWith("chrome-extension://")) return;
      if (this.activeVisitState) {
        this.activeVisitState.lastPushActivityAt = Date.now();
        this.activeVisitState.swUrl = url;
      }
    });
  }

  private async readDevToolsWebSocketUrl(
    absProfileDir: string,
    timeoutMs: number = 8_000
  ): Promise<string> {
    const portFile = path.join(absProfileDir, "DevToolsActivePort");
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const content = (await fs.readFile(portFile, "utf8")).trim();
        const [portLine, wsPath] = content.split(/\r?\n/);
        if (portLine && wsPath) {
          return `ws://127.0.0.1:${portLine.trim()}${wsPath.trim()}`;
        }
      } catch {
        // File not yet flushed by Chrome
      }
      await delay(150);
    }
    throw new Error(`DevToolsActivePort did not appear in ${absProfileDir}`);
  }

  private async attachLoopbackCdp(absProfileDir: string): Promise<void> {
    const wsUrl = await this.readDevToolsWebSocketUrl(absProfileDir);
    const client = new LoopbackCdpClient();
    await client.connect(wsUrl);
    this.rawCdp = client;

    client.on("Target.attachedToTarget", (params) => {
      const sessionId = typeof params.sessionId === "string" ? params.sessionId : undefined;
      const targetInfo = (params.targetInfo ?? {}) as { type?: string; url?: string };
      const waitingForDebugger = Boolean(params.waitingForDebugger);

      if (!sessionId) return;

      void (async () => {
        try {
          if (
            targetInfo.type === "service_worker" &&
            typeof targetInfo.url === "string" &&
            !targetInfo.url.startsWith("chrome-extension://") &&
            this.uaOverride != null
          ) {
            await client.send("Network.enable", {}, sessionId);
            await client.send(
              "Network.setUserAgentOverride",
              this.uaOverride as unknown as Record<string, unknown>,
              sessionId
            );
            // Also align WorkerNavigator JS properties (`navigator.userAgent` /
            // `navigator.platform`) before line 1 of sw.js runs, since Chrome's
            // Network.setUserAgentOverride on SW targets updates HTTP headers and
            // userAgentData while leaving WorkerNavigator.platform as Linux.
            await client
              .send(
                "Runtime.evaluate",
                {
                  expression: `(() => {
                    try {
                      const proto = typeof WorkerNavigator !== 'undefined' ? WorkerNavigator.prototype : Object.getPrototypeOf(navigator);
                      if (proto) {
                        Object.defineProperty(proto, 'userAgent', { get: () => ${JSON.stringify(this.uaOverride.userAgent)}, configurable: true });
                        Object.defineProperty(proto, 'platform', { get: () => 'Win32', configurable: true });
                      }
                    } catch {}
                  })()`,
                },
                sessionId
              )
              .catch(() => {});
          }
        } catch (err) {
          console.warn(
            `[webpush] Failed to apply SW UA override on ${targetInfo.url ?? "unknown"}:`,
            err
          );
        } finally {
          if (waitingForDebugger) {
            await client
              .send("Runtime.runIfWaitingForDebugger", {}, sessionId)
              .catch(() => {});
          }
        }
      })();
    });

    await client.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
      filter: [{ type: "service_worker", exclude: false }],
    });
  }

  private async attachBackgroundServiceObserver(
    context: BrowserContext,
    observerPage: Page
  ): Promise<void> {
    const bgCdp = await context.newCDPSession(observerPage);
    this.bgCdp = bgCdp;

    for (const service of ["pushMessaging", "notifications"] as const) {
      await bgCdp.send("BackgroundService.setRecording", {
        shouldRecord: true,
        service,
      });
      await bgCdp.send("BackgroundService.startObserving", { service });
    }

    bgCdp.on(
      "BackgroundService.backgroundServiceEventReceived",
      (payload: {
        backgroundServiceEvent?: {
          timestamp?: number;
          origin?: string;
          service?: string;
          eventName?: string;
          instanceId?: string;
          eventMetadata?: Array<{ key: string; value: string }>;
        };
      }) => {
        const ev = payload.backgroundServiceEvent;
        if (!ev || !ev.origin) return;

        // Ignore historical replayed events recorded before this session started
        if (
          typeof ev.timestamp === "number" &&
          ev.timestamp * 1000 < this.sessionStartedAtMs - 5_000
        ) {
          return;
        }

        const origin = extractOrigin(ev.origin);
        if (!origin) return;

        const meta: Record<string, string> = {};
        for (const item of ev.eventMetadata ?? []) {
          meta[item.key] = item.value;
        }

        if (
          ev.service === "notifications" &&
          typeof ev.eventName === "string" &&
          /display|show/i.test(ev.eventName)
        ) {
          void this.handleDisplayedNotification(origin, meta, ev.instanceId);
        }
      }
    );
  }

  private pruneRecentNotificationCache(nowMs: number): void {
    for (const [key, ts] of this.recentNotifications.entries()) {
      if (nowMs - ts > NOTIFICATION_DEDUPE_TTL_MS) {
        this.recentNotifications.delete(key);
      }
    }
  }

  private async handleDisplayedNotification(
    origin: string,
    meta: Record<string, string>,
    instanceId?: string
  ): Promise<void> {
    const nowMs = Date.now();
    this.pruneRecentNotificationCache(nowMs);

    const metaTitle = meta.Title ?? meta.title ?? null;
    const metaBody = meta.Body ?? meta.body ?? null;
    const metaTag = meta.Tag ?? meta.tag ?? null;
    const dedupeKey = `${origin}|${instanceId ?? ""}|${metaTitle ?? ""}|${metaBody ?? ""}`;
    if (this.recentNotifications.has(dedupeKey)) {
      return;
    }
    this.recentNotifications.set(dedupeKey, nowMs);

    let extracted: SwExtractionResult | null = null;
    try {
      extracted = await this.extractClickUrlFromServiceWorker(
        origin,
        metaTitle,
        metaTag
      );
    } catch (err) {
      console.warn(`[webpush] SW click extraction error for ${origin}:`, err);
    }

    const title = extracted?.title ?? metaTitle;
    const body = extracted?.body ?? metaBody;
    const iconUrl = extracted?.icon ?? meta.Icon ?? meta.icon ?? null;
    const rawData = extracted?.data ?? null;

    let clickUrl: string | null = null;
    let extractionMethod: "open_window" | "data_field" | "none" = "none";

    if (extracted?.openWindowUrls && extracted.openWindowUrls.length > 0) {
      for (const candidateUrl of extracted.openWindowUrls) {
        try {
          const resolved = new URL(candidateUrl, origin);
          if (resolved.protocol === "http:" || resolved.protocol === "https:") {
            clickUrl = resolved.toString();
            extractionMethod = "open_window";
            break;
          }
        } catch {
          // Try next captured URL
        }
      }
    }

    if (!clickUrl && rawData != null) {
      const fallback = extractFallbackClickUrl(rawData, origin);
      if (fallback) {
        clickUrl = fallback;
        extractionMethod = "data_field";
      }
    }

    const rawPayload = {
      meta,
      data: rawData,
      openWindowUrls: extracted?.openWindowUrls ?? [],
      swError: extracted?.error ?? null,
    };

    try {
      const subRes = await pool.query<{ id: number }>(
        `SELECT id FROM webpush_subscriptions WHERE origin = $1 LIMIT 1`,
        [origin]
      );
      const subscriptionId = subRes.rows[0]?.id ?? null;

      await pool.query(
        `INSERT INTO webpush_notifications
           (subscription_id, origin, title, body, icon_url, click_url, extraction_method, raw_payload, status)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
        [
          subscriptionId,
          origin,
          title,
          body,
          iconUrl,
          clickUrl,
          extractionMethod,
          JSON.stringify(rawPayload),
          clickUrl ? "queued" : "skipped",
        ]
      );

      if (subscriptionId != null) {
        await pool.query(
          `UPDATE webpush_subscriptions
           SET push_count = push_count + 1,
               click_extracted_count = click_extracted_count + $2,
               last_push_at = CURRENT_TIMESTAMP,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = $1`,
          [subscriptionId, clickUrl ? 1 : 0]
        );
      }

      console.log(
        `[webpush] Captured notification from ${origin}: ` +
          `title=${JSON.stringify((title ?? "").slice(0, 60))} ` +
          `method=${extractionMethod} clickUrl=${clickUrl ?? "none"}`
      );
    } catch (dbErr) {
      console.error(`[webpush] Failed to persist notification from ${origin}:`, dbErr);
    }
  }

  private async extractClickUrlFromServiceWorker(
    origin: string,
    expectedTitle?: string | null,
    expectedTag?: string | null
  ): Promise<SwExtractionResult | null> {
    const client = this.rawCdp;
    if (!client) return null;

    let targetId: string | null = null;
    for (let attempt = 0; attempt < 4 && !targetId; attempt++) {
      const res = await client.send("Target.getTargets");
      const infos = (res.targetInfos ?? []) as Array<{
        targetId: string;
        type: string;
        url: string;
      }>;
      const match = infos.find(
        (t) =>
          t.type === "service_worker" &&
          extractOrigin(t.url) === origin
      );
      if (match) {
        targetId = match.targetId;
      } else if (attempt < 3) {
        await delay(400);
      }
    }

    if (!targetId) {
      return null;
    }

    const attached = await client.send("Target.attachToTarget", {
      targetId,
      flatten: true,
    });
    const sessionId =
      typeof attached.sessionId === "string" ? attached.sessionId : null;
    if (!sessionId) {
      return null;
    }

    try {
      // Ensure Windows UA override is active on this SW session as well
      if (this.uaOverride) {
        await client.send("Network.enable", {}, sessionId).catch(() => {});
        await client
          .send(
            "Network.setUserAgentOverride",
            this.uaOverride as unknown as Record<string, unknown>,
            sessionId
          )
          .catch(() => {});
      }

      const evalRes = await client.send(
        "Runtime.evaluate",
        {
          expression: buildSwClickExtractionExpression(expectedTitle, expectedTag),
          awaitPromise: true,
          returnByValue: true,
        },
        sessionId,
        10_000
      );

      const remoteObj = evalRes.result as { value?: SwExtractionResult } | undefined;
      return remoteObj?.value ?? null;
    } finally {
      await client
        .send("Target.detachFromTarget", { sessionId })
        .catch(() => {});
    }
  }

  /**
   * Pauses new candidate subscription visits and waits for any in-flight visit
   * to finish so `rotateHunterProxyIp()` does not sever a subscription mid-flight.
   * FCM remains connected throughout via the Google-only proxy bypass.
   */
  public async pauseForRotation(timeoutMs: number = 60_000): Promise<void> {
    this.paused = true;
    const inFlight = this.activeVisitPromise;
    if (inFlight != null) {
      await Promise.race([inFlight, delay(timeoutMs)]).catch(() => {});
    }
  }

  public resume(): void {
    this.paused = false;
    if (this.isRunning() && this.candidateQueue.length > 0) {
      void this.drainCandidateQueue();
    }
  }

  /**
   * Queues an organically discovered push-trap candidate for subscription.
   * Bounded and deduplicated by origin; safe to fire-and-forget from hunters.
   */
  public enqueueCandidate(candidate: PushCandidate): boolean {
    if (!this.isRunning()) {
      return false;
    }
    const origin = extractOrigin(candidate.origin || candidate.trapUrl);
    if (!origin) {
      return false;
    }
    if (this.queuedOrigins.has(origin) || this.activeVisitOrigin === origin) {
      return false;
    }
    if (this.candidateQueue.length >= MAX_CANDIDATE_QUEUE) {
      return false;
    }

    this.queuedOrigins.add(origin);
    this.candidateQueue.push({ ...candidate, origin });
    void this.drainCandidateQueue();
    return true;
  }

  private async drainCandidateQueue(): Promise<void> {
    if (this.workerRunning) {
      return;
    }
    this.workerRunning = true;

    try {
      while (!this.stopping && this.isRunning() && this.candidateQueue.length > 0) {
        if (this.paused) {
          await delay(500);
          continue;
        }

        const candidate = this.candidateQueue.shift()!;
        this.queuedOrigins.delete(candidate.origin);

        const visitTask = this.processCandidate(candidate).catch((err) => {
          console.error(
            `[webpush] Candidate subscription error (${candidate.origin}):`,
            err
          );
        });
        this.activeVisitPromise = visitTask;
        this.activeVisitOrigin = candidate.origin;
        try {
          await visitTask;
        } finally {
          this.activeVisitPromise = null;
          this.activeVisitOrigin = null;
          this.activeVisitState = null;
        }
      }
    } finally {
      this.workerRunning = false;
    }
  }

  private async pruneQuietSubscriptionsIfNeeded(
    maxSubscriptions: number
  ): Promise<boolean> {
    const countRes = await pool.query<{ active_count: string }>(
      `SELECT COUNT(*)::text AS active_count FROM webpush_subscriptions WHERE status = 'active'`
    );
    const activeCount = parseInt(countRes.rows[0]?.active_count ?? "0", 10);
    if (activeCount < maxSubscriptions) {
      return true;
    }

    // Prune quiet origins that received 0 pushes in 14+ days
    const quietRes = await pool.query<{ id: number; origin: string }>(
      `UPDATE webpush_subscriptions
       SET status = 'pruned',
           last_error = 'pruned_quiet_14d',
           updated_at = CURRENT_TIMESTAMP
       WHERE id IN (
         SELECT id
         FROM webpush_subscriptions
         WHERE status = 'active'
           AND push_count = 0
           AND COALESCE(subscribed_at, created_at) < NOW() - INTERVAL '${QUIET_PRUNE_AGE_DAYS} days'
         ORDER BY COALESCE(subscribed_at, created_at) ASC
         LIMIT 5
       )
       RETURNING id, origin`
    );

    if (quietRes.rowCount && quietRes.rowCount > 0) {
      console.log(
        `[webpush] Pruned ${quietRes.rowCount} quiet subscription(s) to make room`
      );
      return true;
    }

    return false;
  }

  private async applyWindowsSpoofToPage(
    context: BrowserContext,
    page: Page
  ): Promise<void> {
    if (!this.uaOverride) return;
    try {
      const cdpSession = await context.newCDPSession(page);
      await cdpSession.send("Network.setUserAgentOverride", this.uaOverride);
      await cdpSession.detach().catch(() => {});
    } catch {
      // Ignore transient target-closed errors on short-lived popups
    }
  }

  private async processCandidate(candidate: PushCandidate): Promise<void> {
    const context = this.context;
    const cfg = this.resolvedConfig;
    if (!context || !cfg) return;

    // 1. Check DB dedup / 7-day failed retry cooldown
    const existingRes = await pool.query<{
      id: number;
      status: string;
      updated_at: Date;
    }>(
      `SELECT id, status, updated_at
       FROM webpush_subscriptions
       WHERE origin = $1
       LIMIT 1`,
      [candidate.origin]
    );

    if (existingRes.rows.length > 0) {
      const existing = existingRes.rows[0];
      if (existing.status === "active" || existing.status === "unsubscribed") {
        return;
      }
      if (existing.status === "failed") {
        const ageMs = Date.now() - new Date(existing.updated_at).getTime();
        if (ageMs < FAILED_RETRY_COOLDOWN_DAYS * 24 * 60 * 60 * 1000) {
          return;
        }
      }
    }

    // 2. Enforce maxSubscriptions cap (with 14-day quiet pruning)
    const hasCapacity = await this.pruneQuietSubscriptionsIfNeeded(
      cfg.maxSubscriptions
    );
    if (!hasCapacity) {
      console.log(
        `[webpush] Skipping ${candidate.origin}: active subscription cap (${cfg.maxSubscriptions}) reached`
      );
      return;
    }

    // 3. Upsert pending subscription row
    const upsertRes = await pool.query<{ id: number }>(
      `INSERT INTO webpush_subscriptions
         (origin, source_hunter, source_url, trap_url, detection_reason, status, attempts, updated_at)
       VALUES ($1, $2, $3, $4, $5, 'pending', 1, CURRENT_TIMESTAMP)
       ON CONFLICT (origin) DO UPDATE SET
         source_hunter = EXCLUDED.source_hunter,
         source_url = EXCLUDED.source_url,
         trap_url = EXCLUDED.trap_url,
         detection_reason = EXCLUDED.detection_reason,
         status = 'pending',
         attempts = webpush_subscriptions.attempts + 1,
         last_error = NULL,
         updated_at = CURRENT_TIMESTAMP
       RETURNING id`,
      [
        candidate.origin,
        candidate.sourceHunter,
        candidate.sourceUrl,
        candidate.trapUrl,
        candidate.detectionReason,
      ]
    );
    const subId = upsertRes.rows[0].id;

    console.log(
      `[webpush] Subscribing to organic push candidate: ${candidate.origin} ` +
        `(source=${candidate.sourceHunter}, reason=${candidate.detectionReason})`
    );

    const visitState = {
      lastPushActivityAt: 0,
      swUrl: null as string | null,
      collectorUrl: null as string | null,
      channelId: null as string | null,
      fcmEndpoint: null as string | null,
      grantedOrigins: new Set<string>(),
      traceEvents: [] as string[],
    };
    this.activeVisitState = visitState;

    const visitTimeoutMs = this.options.visitTimeoutMs ?? 45_000;
    const patientWaitMs = this.options.patientWaitMs ?? 20_000;

    const page = await context.newPage();
    const popups: Page[] = [];
    page.on("popup", (popup) => {
      popups.push(popup);
      void this.applyWindowsSpoofToPage(context, popup);
      void blockGoogleAnalytics(popup).catch(() => {});
      void blockMailtoLinks(popup).catch(() => {});
    });

    try {
      await this.applyWindowsSpoofToPage(context, page);
      await blockGoogleAnalytics(page).catch(() => {});
      await blockMailtoLinks(page).catch(() => {});

      if (candidate.cookies && candidate.cookies.length > 0) {
        await context.addCookies(candidate.cookies).catch(() => {});
      }

      const ctaRegex =
        /finish verification|click allow|allow notifications|i am not a robot|not a robot|i am human|verify now|continue|allow/i;
      const softPromptButtonRegex =
        /^\s*(?:yes|allow|subscribe|enable|accept|ok|notify me|get alerts|turn on|yes,?\s*allow)\s*$/i;

      const interactWithVisitUrl = async (
        targetUrl: string,
        referer?: string
      ): Promise<boolean> => {
        const stepActivityBefore = visitState.lastPushActivityAt;
        await page.goto(targetUrl, {
          waitUntil: "commit",
          timeout: visitTimeoutMs,
          ...(referer ? { referer } : {}),
        });
        await page
          .waitForLoadState("domcontentloaded", { timeout: 20_000 })
          .catch(() => {});
        await simulateRandomMouseMovements(page).catch(() => {});
        await page.waitForTimeout(5_000);

        // Click common push-trap Allow / Verify / Continue CTAs, then fall back
        // to short two-step soft-prompt buttons (e.g. "Yes" / "Subscribe").
        let stepClicked = false;
        try {
          const interactiveCta = page
            .locator("button, [role='button'], a, input[type='button'], input[type='submit']")
            .filter({ hasText: ctaRegex })
            .first();
          if (await interactiveCta.isVisible({ timeout: 1_500 }).catch(() => false)) {
            await interactiveCta.click({ timeout: 5_000 }).catch(() => {});
            stepClicked = true;
          } else {
            const softButton = page
              .locator("button, [role='button'], input[type='button'], input[type='submit']")
              .filter({ hasText: softPromptButtonRegex })
              .first();
            if (await softButton.isVisible({ timeout: 1_500 }).catch(() => false)) {
              await softButton.click({ timeout: 5_000 }).catch(() => {});
              stepClicked = true;
            } else {
              const fallbackCta = page.getByText(ctaRegex).last();
              if (await fallbackCta.isVisible({ timeout: 1_500 }).catch(() => false)) {
                await fallbackCta.click({ timeout: 5_000 }).catch(() => {});
                stepClicked = true;
              }
            }
          }
        } catch {
          // Ignore CTA lookup errors
        }
        if (!stepClicked && visitState.lastPushActivityAt === stepActivityBefore) {
          await page.mouse.click(683, 384).catch(() => {});
        }

        await page.waitForTimeout(6_000);

        // Patient post-activity settle window so SW registration + FCM subscribe +
        // collector POST finish cleanly over residential proxy before tab close
        if (visitState.lastPushActivityAt > stepActivityBefore) {
          const maxWaitUntil = Date.now() + patientWaitMs + 10_000;
          while (
            !this.stopping &&
            Date.now() < maxWaitUntil &&
            Date.now() - visitState.lastPushActivityAt < patientWaitMs
          ) {
            await delay(1_000);
          }
        }

        return stepClicked;
      };

      const activityBefore = visitState.lastPushActivityAt;
      let clicked = await interactWithVisitUrl(
        candidate.trapUrl,
        candidate.referer
      );
      let replayedSource = false;

      // If a tokenized trap URL from a reusable entry source (typosquat) had zero
      // push activity, replay the entry URL once so this persistent browser mints
      // its own fresh redirect token.
      if (
        !this.stopping &&
        visitState.lastPushActivityAt === activityBefore &&
        shouldReplayPushSourceUrl(
          candidate.sourceHunter,
          candidate.sourceUrl,
          candidate.trapUrl
        )
      ) {
        replayedSource = true;
        console.log(
          `[webpush] Zero push activity on ${candidate.origin}; replaying reusable source URL ${candidate.sourceUrl}`
        );
        try {
          const replayClicked = await interactWithVisitUrl(candidate.sourceUrl);
          clicked = clicked || replayClicked;
        } catch (replayErr) {
          console.warn(
            `[webpush] Source URL replay failed for ${candidate.sourceUrl}:`,
            replayErr
          );
        }
      }

      // Inspect Service Worker registrations & active PushSubscription across
      // all non-detached frames of the page and any popups
      const pagesToInspect = [page, ...popups.filter((p) => !p.isClosed())];
      let subscribedOrigin: string | null = null;
      let swUrl = visitState.swUrl;
      let fcmEndpoint = visitState.fcmEndpoint;

      for (const p of pagesToInspect) {
        for (const frame of p.frames()) {
          if (frame.isDetached()) continue;
          const inspected = await frame
            .evaluate(async () => {
              const out: {
                origin: string;
                regs: Array<{ script: string | null; endpoint: string | null }>;
              } = { origin: location.origin, regs: [] };
              try {
                const regs = await navigator.serviceWorker.getRegistrations();
                for (const r of regs) {
                  const sub = await r.pushManager.getSubscription().catch(() => null);
                  out.regs.push({
                    script:
                      r.active?.scriptURL ??
                      r.installing?.scriptURL ??
                      r.waiting?.scriptURL ??
                      null,
                    endpoint: sub?.endpoint ?? null,
                  });
                }
              } catch {
                // Ignore frames where SW API is unavailable
              }
              return out;
            })
            .catch(() => null);

          if (!inspected) continue;
          for (const reg of inspected.regs) {
            if (reg.script && !swUrl) swUrl = reg.script;
            if (reg.endpoint) {
              fcmEndpoint = reg.endpoint;
              subscribedOrigin = extractOrigin(inspected.origin) ?? candidate.origin;
            }
          }
        }
      }

      if (!fcmEndpoint) {
        const failureError = formatPushFailureError({
          clicked,
          replayedSource,
          traceEvents: visitState.traceEvents,
        });
        await pool.query(
          `UPDATE webpush_subscriptions
           SET status = 'failed',
               sw_url = COALESCE($2, sw_url),
               collector_url = COALESCE($3, collector_url),
               channel_id = COALESCE($4, channel_id),
               last_error = $5,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = $1`,
          [subId, swUrl, visitState.collectorUrl, visitState.channelId, failureError]
        );
        console.log(
          `[webpush] No FCM subscription created on ${candidate.origin}: ${failureError}`
        );
        return;
      }

      // Deduplicate by (collector_url, channel_id): keep max 1 active subscription per push channel
      if (visitState.collectorUrl && visitState.channelId) {
        const dupRes = await pool.query<{ id: number; origin: string }>(
          `SELECT id, origin
           FROM webpush_subscriptions
           WHERE status = 'active'
             AND collector_url = $1
             AND channel_id = $2
             AND id <> $3
           LIMIT 1`,
          [visitState.collectorUrl, visitState.channelId, subId]
        );

        if (dupRes.rows.length > 0) {
          for (const p of pagesToInspect) {
            await p
              .evaluate(async () => {
                const regs = await navigator.serviceWorker.getRegistrations();
                for (const r of regs) {
                  const sub = await r.pushManager.getSubscription().catch(() => null);
                  if (sub) await sub.unsubscribe().catch(() => {});
                }
              })
              .catch(() => {});
          }

          await pool.query(
            `UPDATE webpush_subscriptions
             SET status = 'unsubscribed',
                 sw_url = $2,
                 collector_url = $3,
                 channel_id = $4,
                 fcm_endpoint = $5,
                 last_error = $6,
                 updated_at = CURRENT_TIMESTAMP
             WHERE id = $1`,
            [
              subId,
              swUrl,
              visitState.collectorUrl,
              visitState.channelId,
              fcmEndpoint,
              `duplicate_channel:${dupRes.rows[0].origin}`,
            ]
          );
          console.log(
            `[webpush] Unsubscribed duplicate channel ${visitState.collectorUrl} ` +
              `(channel=${visitState.channelId}, already active on ${dupRes.rows[0].origin})`
          );
          return;
        }
      }

      // If trap redirected to a different origin before subscribing, record the
      // actual subscribed origin (updating or merging cleanly).
      const finalOrigin = subscribedOrigin ?? candidate.origin;
      if (finalOrigin !== candidate.origin) {
        await pool.query(
          `INSERT INTO webpush_subscriptions
             (origin, source_hunter, source_url, trap_url, detection_reason,
              sw_url, collector_url, channel_id, fcm_endpoint, status, attempts, subscribed_at, updated_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'active', 1, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
           ON CONFLICT (origin) DO UPDATE SET
             sw_url = COALESCE(EXCLUDED.sw_url, webpush_subscriptions.sw_url),
             collector_url = COALESCE(EXCLUDED.collector_url, webpush_subscriptions.collector_url),
             channel_id = COALESCE(EXCLUDED.channel_id, webpush_subscriptions.channel_id),
             fcm_endpoint = EXCLUDED.fcm_endpoint,
             status = 'active',
             subscribed_at = COALESCE(webpush_subscriptions.subscribed_at, CURRENT_TIMESTAMP),
             last_error = NULL,
             updated_at = CURRENT_TIMESTAMP`,
          [
            finalOrigin,
            candidate.sourceHunter,
            candidate.sourceUrl,
            candidate.trapUrl,
            candidate.detectionReason,
            swUrl,
            visitState.collectorUrl,
            visitState.channelId,
            fcmEndpoint,
          ]
        );
        await pool.query(
          `UPDATE webpush_subscriptions
           SET status = 'failed', last_error = $2, updated_at = CURRENT_TIMESTAMP
           WHERE id = $1`,
          [subId, `redirected_to:${finalOrigin}`]
        );
      } else {
        await pool.query(
          `UPDATE webpush_subscriptions
           SET status = 'active',
               sw_url = $2,
               collector_url = $3,
               channel_id = $4,
               fcm_endpoint = $5,
               subscribed_at = CURRENT_TIMESTAMP,
               last_error = NULL,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = $1`,
          [
            subId,
            swUrl,
            visitState.collectorUrl,
            visitState.channelId,
            fcmEndpoint,
          ]
        );
      }

      console.log(
        `[webpush] Active subscription registered on ${finalOrigin} ` +
          `(collector=${visitState.collectorUrl ?? "unknown"}, channel=${visitState.channelId ?? "unknown"})`
      );
      await logHunterEvent("webpush", "ad_processed", `Subscribed to push origin: ${finalOrigin}`, {
        origin: finalOrigin,
        source_hunter: candidate.sourceHunter,
        detection_reason: candidate.detectionReason,
        collector_url: visitState.collectorUrl,
        channel_id: visitState.channelId,
      });
    } catch (error) {
      const errMsg = error instanceof Error ? error.message : String(error);
      await pool
        .query(
          `UPDATE webpush_subscriptions
           SET status = 'failed',
               last_error = $2,
               updated_at = CURRENT_TIMESTAMP
           WHERE id = $1`,
          [subId, errMsg.slice(0, 500)]
        )
        .catch(() => {});
      console.warn(`[webpush] Subscription visit failed for ${candidate.origin}: ${errMsg}`);
    } finally {
      for (const p of popups) {
        await p.close().catch(() => {});
      }
      await page.close().catch(() => {});
    }
  }

  private handleUnexpectedDisconnect(): void {
    void this.teardownResources();
    if (this.options.disableWatchdog || this.stopping) {
      return;
    }
    if (this.watchdogTimer) {
      return;
    }

    const backoffMs = Math.min(60_000, 10_000 * Math.pow(2, this.watchdogAttempt));
    this.watchdogAttempt = Math.min(this.watchdogAttempt + 1, 5);
    console.warn(`[webpush] Scheduling inbox watchdog restart in ${backoffMs / 1000}s`);
    this.watchdogTimer = setTimeout(() => {
      this.watchdogTimer = null;
      if (this.stopping) return;
      this.start().catch((err) => {
        console.error("[webpush] Watchdog restart failed:", err);
        this.handleUnexpectedDisconnect();
      });
    }, backoffMs);
  }

  private async teardownResources(): Promise<void> {
    this.started = false;
    if (this.bgCdp) {
      await this.bgCdp.detach().catch(() => {});
      this.bgCdp = null;
    }
    if (this.rawCdp) {
      this.rawCdp.close();
      this.rawCdp = null;
    }
    const ctx = this.context;
    this.context = null;
    this.observerPage = null;
    if (ctx) {
      await ctx.close().catch(() => {});
    }
  }

  public async stop(): Promise<void> {
    this.stopping = true;
    this.paused = false;
    if (this.watchdogTimer) {
      clearTimeout(this.watchdogTimer);
      this.watchdogTimer = null;
    }
    this.candidateQueue = [];
    this.queuedOrigins.clear();

    if (this.activeVisitPromise) {
      await Promise.race([this.activeVisitPromise, delay(10_000)]).catch(() => {});
    }
    await this.teardownResources();
    console.log("[webpush] Persistent FCM inbox stopped");
  }
}

export const webPushInboxService = new WebPushInboxService();

/**
 * Evaluates a non-scam ad landing page from any hunter and enqueues it for
 * organic Web Push subscription if it triggered push APIs or matched click-gated
 * push-trap HTML patterns. No-op when `webPushInboxService` is not running.
 */
export function maybeEnqueuePushCandidate(params: {
  finalUrl: string;
  initialUrl: string;
  html: string;
  signals: DetectedSignals;
  sourceHunter: string;
  isScam: boolean;
  referer?: string;
  cookies?: Cookie[];
}): boolean {
  if (params.isScam || !webPushInboxService.isRunning()) {
    return false;
  }

  const origin = extractOrigin(params.finalUrl);
  if (!origin) {
    return false;
  }

  const detection = evaluatePushCandidateDetection({
    html: params.html,
    url: params.finalUrl,
    signals: params.signals,
  });

  if (!detection.isPushTrap || !detection.reason) {
    return false;
  }

  return webPushInboxService.enqueueCandidate({
    trapUrl: params.finalUrl,
    origin,
    sourceHunter: params.sourceHunter,
    sourceUrl: params.initialUrl,
    detectionReason: detection.reason,
    referer: params.referer,
    cookies: params.cookies,
  });
}
