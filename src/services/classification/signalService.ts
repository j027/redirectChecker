import { Page, BrowserContext } from "patchright";
import { parse as parseTldts } from "tldts";
import { isIP } from "net";
import crypto from "crypto";
import { dispatchMainWorldEvent } from "../../utils/playwrightUtilities.js";

/**
 * Signals detected during page analysis
 * These are suspicious behaviors commonly used by scam sites
 */
export interface DetectedSignals {
  fullscreenRequested: boolean;
  keyboardLockRequested: boolean;
  pointerLockRequested: boolean;
  isThirdPartyHosting: boolean;
  isIpAddress: boolean;
  pageLoadFrozen: boolean;      // Advisory: page took too long to load
  workerBombDetected: boolean;  // Many web workers spawned rapidly (scam tactic to freeze browser)
  notificationPermissionRequested?: boolean; // Strictly advisory: page called Notification.requestPermission()
  pushSubscribeRequested?: boolean;          // Strictly advisory: page called PushManager.subscribe()
}

/**
 * Creates a default signals object with all flags set to false
 */
export function createEmptySignals(): DetectedSignals {
  return {
    fullscreenRequested: false,
    keyboardLockRequested: false,
    pointerLockRequested: false,
    isThirdPartyHosting: false,
    isIpAddress: false,
    pageLoadFrozen: false,
    workerBombDetected: false,
    notificationPermissionRequested: false,
    pushSubscribeRequested: false,
  };
}

/**
 * Checks if a signals object has any weighted (non-advisory) signal triggered.
 * Used for scam decision: classifier + confidence + hasWeightedSignal
 * Note: pageLoadFrozen is advisory only and NOT included
 */
export function hasWeightedSignal(signals: DetectedSignals): boolean {
  return (
    signals.fullscreenRequested ||
    signals.keyboardLockRequested ||
    signals.pointerLockRequested ||
    signals.isThirdPartyHosting ||
    signals.isIpAddress ||
    signals.workerBombDetected
  );
}

/**
 * Additional third-party hosting domains not in the PSL private list
 * These are checked in addition to the PSL isPrivate check
 */
const ADDITIONAL_THIRD_PARTY_HOSTING = [
  "web.core.windows.net",
  "surge.sh",
  "glitch.me",
  "b-cdn.net",
  "azurecontainerapps.io",
];

/**
 * Checks if a hostname is hosted on a third-party/shared platform using the
 * PSL private suffix list plus additional known hosting domains not in PSL.
 */
export function isThirdPartyHostingHostname(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!normalized || isIP(normalized) !== 0) {
    return false;
  }

  const parsed = parseTldts(normalized, { allowPrivateDomains: true });
  if (parsed.isPrivate === true) {
    return true;
  }

  for (const domain of ADDITIONAL_THIRD_PARTY_HOSTING) {
    if (normalized === domain || normalized.endsWith(`.${domain}`)) {
      return true;
    }
  }

  return false;
}

export class SignalService {
  private signals: DetectedSignals = createEmptySignals();
  private apiCallListenerAttached: boolean = false;
  private bindingName: string = '';

  /**
   * Generates a random binding name to reduce fingerprinting
   */
  private generateBindingName(): string {
    const randomHex = crypto.randomBytes(16).toString('hex');
    return `__sb_${randomHex}`;
  }

  /**
   * Resets all signals to their default (false) state
   */
  public reset(): void {
    this.signals = createEmptySignals();
    this.apiCallListenerAttached = false;
    this.bindingName = '';
  }

  /**
   * Gets the current state of all detected signals
   */
  public getSignals(): DetectedSignals {
    return { ...this.signals };
  }

  /**
   * Checks if at least one weighted signal (non-advisory) has been triggered
   * Used for scam decision: classifier + confidence + hasWeightedSignal
   * Note: pageLoadFrozen is advisory only and NOT included
   */
  public hasWeightedSignal(): boolean {
    return hasWeightedSignal(this.signals);
  }

  /**
   * Checks if at least one signal (including advisory) has been triggered
   * Used for logging purposes only
   */
  public hasAnySignal(): boolean {
    return (
      this.signals.fullscreenRequested ||
      this.signals.keyboardLockRequested ||
      this.signals.pointerLockRequested ||
      this.signals.isThirdPartyHosting ||
      this.signals.isIpAddress ||
      this.signals.pageLoadFrozen ||
      this.signals.workerBombDetected
    );
  }

  /**
   * Attaches listeners to detect suspicious API calls on a page.
   * Uses a hidden DOM element to store signal state, which is then
   * read by collectApiSignals. This approach works reliably with
   * addInitScript since DOM manipulation works from init scripts.
   * Should be called before navigating to the target URL.
   */
  public async attachApiListeners(page: Page): Promise<void> {
    if (this.apiCallListenerAttached) {
      return;
    }

    // Generate a random element ID to reduce fingerprinting
    this.bindingName = this.generateBindingName();

    // Inject the hooks that store signals in a hidden DOM element
    await page.addInitScript((elementId: string) => {
      // Create hidden element to store signals (created on first signal)
      const getOrCreateSignalElement = () => {
        let el = document.getElementById(elementId);
        if (!el) {
          el = document.createElement('div');
          el.id = elementId;
          el.style.display = 'none';
          el.setAttribute('data-fullscreen', 'false');
          el.setAttribute('data-keyboard', 'false');
          el.setAttribute('data-pointer', 'false');
          el.setAttribute('data-worker-bomb', 'false');
          el.setAttribute('data-worker-count', '0');
          el.setAttribute('data-page-frozen', 'false');
          el.setAttribute('data-notif-permission', 'false');
          el.setAttribute('data-push-subscribe', 'false');
          // Append to documentElement to work before body exists
          (document.documentElement || document.body || document).appendChild(el);
        }
        return el;
      };

      // Helper to set a signal
      const setSignal = (
        type:
          | 'fullscreen'
          | 'keyboard'
          | 'pointer'
          | 'worker-bomb'
          | 'page-frozen'
          | 'notif-permission'
          | 'push-subscribe'
      ) => {
        try {
          const el = getOrCreateSignalElement();
          el.setAttribute(`data-${type}`, 'true');
        } catch {
          // Ignore errors
        }
      };

      // Timer drift detection for page freeze/lag
      // Detects when JavaScript execution is blocked (busy loops, etc.)
      const DRIFT_CHECK_INTERVAL = 200;  // Check every 200ms
      const DRIFT_THRESHOLD = 1000;       // 1 second of drift indicates freeze
      let lastCheckTime = Date.now();
      
      try {
        setInterval(() => {
          const now = Date.now();
          const expectedElapsed = DRIFT_CHECK_INTERVAL;
          const actualElapsed = now - lastCheckTime;
          const drift = actualElapsed - expectedElapsed;
          
          if (drift > DRIFT_THRESHOLD) {
            setSignal('page-frozen');
          }
          
          lastCheckTime = now;
        }, DRIFT_CHECK_INTERVAL);
      } catch {
        // Ignore errors
      }

      // Worker bomb detection and disarm.
      // Scam pages spawn workers in tight loops, often inside beforeunload/unload handlers,
      // and each worker self-replicates. We track count + rate (detection) and hand back an
      // inert stub once past the hard cap (disarm) so a forking page cannot run the payload.
      // Stubbing rather than throwing keeps the page unaware that anything was blocked.
      const WORKER_BOMB_THRESHOLD = 20;        // Total workers needed to flag outside the guarded window
      const WORKER_BOMB_RATE_LIMIT = 20;       // Workers within the rate window to flag
      const WORKER_BOMB_RATE_WINDOW_MS = 1000; // 1 second window for rate detection
      const DEFAULT_MAX_REAL_WORKERS = 12;     // Hard cap: beyond this, construct inert stubs

      // The cap can be lowered at runtime (e.g. to 0 while a page is being
      // probed for leave-triggered bombs), which makes every construction a
      // stub so no real worker target ever exists to execute or resume.
      const getMaxRealWorkers = () => {
        try {
          const configured = (window as any).__sbMaxRealWorkers;
          if (typeof configured === 'number' && configured >= 0) {
            return configured;
          }
        } catch {
          // Ignore errors
        }
        return DEFAULT_MAX_REAL_WORKERS;
      };

      const createInertWorker = () => {
        const noop = () => {};
        return {
          postMessage: noop,
          terminate: noop,
          addEventListener: noop,
          removeEventListener: noop,
          dispatchEvent: () => false,
          start: noop,
          close: noop,
          port: {
            postMessage: noop,
            start: noop,
            close: noop,
            addEventListener: noop,
            removeEventListener: noop,
          },
          onmessage: null,
          onmessageerror: null,
          onerror: null,
        };
      };

      const hookWorkerConstructors = (global: any, name: 'Worker' | 'SharedWorker') => {
        try {
          const Original = global[name];
          if (typeof Original !== 'function') {
            return;
          }

          const workerTimestamps: number[] = [];

          global[name] = new Proxy(Original, {
            construct(target, args, newTarget) {
              let overCap = false;
              try {
                const el = getOrCreateSignalElement();
                const currentCount = parseInt(el.getAttribute('data-worker-count') || '0', 10);
                const newCount = currentCount + 1;
                el.setAttribute('data-worker-count', String(newCount));

                // Rate-based detection: check how many workers were created recently
                const now = Date.now();
                workerTimestamps.push(now);
                // Trim old timestamps outside the rate window
                while (workerTimestamps.length > 0 && (now - workerTimestamps[0]) > WORKER_BOMB_RATE_WINDOW_MS) {
                  workerTimestamps.shift();
                }

                // Flag if total threshold exceeded OR burst rate exceeded
                if (newCount >= WORKER_BOMB_THRESHOLD || workerTimestamps.length >= WORKER_BOMB_RATE_LIMIT) {
                  setSignal('worker-bomb');
                }

                overCap = newCount > getMaxRealWorkers();
                if (overCap) {
                  setSignal('worker-bomb');
                }
              } catch {
                // Ignore errors
              }

              if (overCap) {
                const inert = createInertWorker();
                try {
                  Object.setPrototypeOf(inert, target.prototype);
                } catch {
                  // Ignore errors
                }
                return inert;
              }

              return Reflect.construct(target, args, newTarget);
            }
          });
        } catch {
          // API not available
        }
      };

      hookWorkerConstructors(window, 'Worker');
      hookWorkerConstructors(window, 'SharedWorker');

      // Hook addEventListener to detect beforeunload/unload handlers that spawn workers.
      // Scam pages register these to bomb the browser when the user tries to leave.
      // We store the fact that such handlers exist so we can trigger them during detection.
      try {
        const originalAddEventListener = EventTarget.prototype.addEventListener;
        EventTarget.prototype.addEventListener = new Proxy(originalAddEventListener, {
          apply(target, ctx, args) {
            const [eventType] = args;
            if (ctx === window && (eventType === 'beforeunload' || eventType === 'unload')) {
              try {
                const el = getOrCreateSignalElement();
                el.setAttribute('data-has-unload-handler', 'true');
              } catch {
                // Ignore errors
              }
            }
            return Reflect.apply(target, ctx, args);
          }
        });
      } catch {
        // API not available
      }

      // Hook requestFullscreen
      try {
        const originalFullscreen = Element.prototype.requestFullscreen;
        Element.prototype.requestFullscreen = new Proxy(originalFullscreen, {
          apply(target, ctx, args) {
            setSignal('fullscreen');
            return Reflect.apply(target, ctx, args);
          }
        });
      } catch {
        // API not available
      }

      // Hook webkitRequestFullscreen (prefixed version)
      try {
        const proto = Element.prototype as any;
        if (typeof proto.webkitRequestFullscreen === 'function') {
          const originalWebkitFullscreen = proto.webkitRequestFullscreen;
          proto.webkitRequestFullscreen = new Proxy(originalWebkitFullscreen, {
            apply(target, ctx, args) {
              setSignal('fullscreen');
              return Reflect.apply(target, ctx, args);
            }
          });
        }
      } catch {
        // API not available
      }

      // Hook navigator.keyboard.lock
      try {
        const nav = navigator as any;
        if (nav.keyboard && typeof nav.keyboard.lock === 'function') {
          const originalLock = nav.keyboard.lock.bind(nav.keyboard);
          nav.keyboard.lock = new Proxy(originalLock, {
            apply(target, ctx, args) {
              setSignal('keyboard');
              return Reflect.apply(target, ctx, args);
            }
          });
        }
      } catch {
        // API not available
      }

      // Hook requestPointerLock
      try {
        const originalPointerLock = Element.prototype.requestPointerLock;
        Element.prototype.requestPointerLock = new Proxy(originalPointerLock, {
          apply(target, ctx, args) {
            setSignal('pointer');
            return Reflect.apply(target, ctx, args);
          }
        });
      } catch {
        // API not available
      }

      // Advisory hooks for organic Web Push trap discovery (never grants permission
      // and never influences scam classification decisions).
      try {
        if (typeof Notification !== 'undefined' && typeof Notification.requestPermission === 'function') {
          const originalRequestPermission = Notification.requestPermission;
          Notification.requestPermission = new Proxy(originalRequestPermission, {
            apply(target, ctx, args) {
              setSignal('notif-permission');
              return Reflect.apply(target, ctx, args);
            }
          });
        }
      } catch {
        // API not available
      }

      try {
        if (typeof PushManager !== 'undefined' && PushManager.prototype && typeof PushManager.prototype.subscribe === 'function') {
          const originalSubscribe = PushManager.prototype.subscribe;
          PushManager.prototype.subscribe = new Proxy(originalSubscribe, {
            apply(target, ctx, args) {
              setSignal('push-subscribe');
              return Reflect.apply(target, ctx, args);
            }
          });
        }
      } catch {
        // API not available
      }
    }, this.bindingName);

    this.apiCallListenerAttached = true;
  }

  /**
   * Returns how many workers the page has attempted to construct so far, as
   * counted by the injected hook. Null when the count cannot be read (frozen
   * page / missing element).
   */
  public async getWorkerAttemptCount(page: Page): Promise<number | null> {
    const elementId = this.bindingName;
    if (!elementId) {
      return null;
    }

    try {
      return await page.evaluate((id: string) => {
        const el = document.getElementById(id);
        if (!el) {
          return 0;
        }
        return parseInt(el.getAttribute('data-worker-count') || '0', 10);
      }, elementId);
    } catch {
      return null;
    }
  }

  /**
   * Collects the API call signals from the hidden DOM element.
   * Call this after the page has loaded and APIs may have been called.
   */
  public async collectApiSignals(page: Page): Promise<void> {
    const elementId = this.bindingName;
    if (!elementId) {
      return;
    }

    try {
      const signals = await page.evaluate((id: string) => {
        const el = document.getElementById(id);
        if (!el) {
          return {
            fullscreen: false,
            keyboard: false,
            pointer: false,
            workerBomb: false,
            pageFrozen: false,
            hasUnloadHandler: false,
            notifPermission: false,
            pushSubscribe: false,
          };
        }
        return {
          fullscreen: el.getAttribute('data-fullscreen') === 'true',
          keyboard: el.getAttribute('data-keyboard') === 'true',
          pointer: el.getAttribute('data-pointer') === 'true',
          workerBomb: el.getAttribute('data-worker-bomb') === 'true',
          pageFrozen: el.getAttribute('data-page-frozen') === 'true',
          hasUnloadHandler: el.getAttribute('data-has-unload-handler') === 'true',
          notifPermission: el.getAttribute('data-notif-permission') === 'true',
          pushSubscribe: el.getAttribute('data-push-subscribe') === 'true',
        };
      }, elementId);

      this.signals.fullscreenRequested = signals.fullscreen;
      this.signals.keyboardLockRequested = signals.keyboard;
      this.signals.pointerLockRequested = signals.pointer;
      this.signals.workerBombDetected = signals.workerBomb;
      this.signals.pageLoadFrozen = signals.pageFrozen;
      this.signals.notificationPermissionRequested = signals.notifPermission;
      this.signals.pushSubscribeRequested = signals.pushSubscribe;
    } catch {
      // Ignore errors - element may not exist yet
    }
  }

  /**
   * Triggers beforeunload/unload events to flush out worker bombs hidden in navigation handlers.
   * Scam pages commonly spawn worker bombs only when the user tries to leave.
   * Call this after collectApiSignals if the page registered unload handlers.
   * Uses a short timeout to avoid getting stuck if the bomb freezes the page.
   */
  public async triggerNavigationSignals(page: Page): Promise<void> {
    try {
      // Always dispatch beforeunload to flush out hidden worker bombs.
      // We can't reliably detect onbeforeunload property assignment from page.evaluate
      // due to Patchright's execution context isolation, so we just trigger the event
      // unconditionally. The Worker proxy will count any workers spawned by the handler.
      await Promise.race([
        dispatchMainWorldEvent(page, 'beforeunload'),
        new Promise(resolve => setTimeout(resolve, 3000)),
      ]);

      // Brief pause for workers to be spawned
      await new Promise(resolve => setTimeout(resolve, 200));

      // Re-collect signals to pick up any workers spawned by the unload handlers
      await this.collectApiSignals(page);
    } catch {
      // Page may have crashed or become unresponsive — that itself is suspicious
      // but we don't flag it here since it could be a normal timeout
    }
  }

  /**
   * Analyzes a URL to detect hosting-related signals
   */
  public analyzeUrl(url: string): void {
    try {
      const parsedUrl = new URL(url);
      const hostname = parsedUrl.hostname;

      // Check if it's an IP address
      this.signals.isIpAddress = this.checkIsIpAddress(hostname);

      // Check for third-party hosting
      if (!this.signals.isIpAddress) {
        this.signals.isThirdPartyHosting = this.checkIsThirdPartyHosting(hostname);
      }
    } catch (error) {
      console.error(`Error analyzing URL ${url}:`, error);
    }
  }

  /**
   * Checks if the hostname is an IP address
   */
  public checkIsIpAddress(hostname: string): boolean {
    // isIP returns 0 for invalid, 4 for IPv4, 6 for IPv6
    return isIP(hostname) !== 0;
  }

  /**
   * Checks if the hostname is using third-party hosting
   * Uses tldts to check if the domain uses a private suffix from the PSL
   * Also checks against a small list of known hosts not in the PSL
   */
  public checkIsThirdPartyHosting(hostname: string): boolean {
    return isThirdPartyHostingHostname(hostname);
  }

  /**
   * Monitors page load and sets the frozen signal if it takes too long
   * @param page The page to monitor
   * @param timeoutMs Timeout in milliseconds (default 30 seconds)
   */
  public async monitorPageLoad(page: Page, timeoutMs: number = 30000): Promise<void> {
    const startTime = Date.now();
    
    try {
      await page.waitForLoadState("load", { timeout: timeoutMs });
    } catch (error) {
      // If we timeout, the page might be frozen or intentionally slow
      const elapsed = Date.now() - startTime;
      if (elapsed >= timeoutMs) {
        this.signals.pageLoadFrozen = true;
        console.log(`[SIGNAL] Page load frozen - took longer than ${timeoutMs}ms`);
      }
    }
  }

  /**
   * Performs full signal detection on a page.
   * Collects API signals from DOM and analyzes the URL.
   */
  public async detectAllSignals(page: Page, url: string): Promise<DetectedSignals> {
    // Analyze the URL for hosting signals
    this.analyzeUrl(url);

    // Collect API signals from the hidden DOM element
    await this.collectApiSignals(page);

    // If the page registered unload handlers, trigger them to detect hidden worker bombs
    if (!this.signals.workerBombDetected) {
      await this.triggerNavigationSignals(page);
    }

    return this.getSignals();
  }

  /**
   * Collects signals that can be read without triggering navigation handlers.
   * Used when the unload trigger is driven separately (e.g. with bomb disarming),
   * so that a frozen page does not need another evaluate after the trigger.
   */
  public async detectStaticSignals(page: Page, url: string): Promise<DetectedSignals> {
    this.analyzeUrl(url);
    await this.collectApiSignals(page);
    return this.getSignals();
  }
}

/**
 * Factory function to create a new SignalService instance
 * Each page/context should have its own instance
 */
export function createSignalService(): SignalService {
  return new SignalService();
}
