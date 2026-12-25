export const WEBPUSH_FCM_PROXY_BYPASS =
  "mtalk.google.com,android.clients.google.com,*.googleapis.com";

export interface PushTrapDetectionResult {
  isPushTrap: boolean;
  reason: string | null;
}

export interface ParsedSubscriptionPost {
  collectorUrl: string;
  channelId: string | null;
  fcmEndpoint: string | null;
}

export interface WebPushProxyConfig {
  server: string;
  username?: string;
  password?: string;
  bypass: string;
}

/**
 * Known push-notification ad networks and SDK script hosts commonly deployed
 * on typosquat / popunder push-trap landing pages.
 */
const KNOWN_PUSH_AD_SDK_PATTERNS: Array<{ label: string; pattern: RegExp }> = [
  { label: "dlserve.ai", pattern: /\bdlserve\.ai\b/i },
  { label: "pushub.net", pattern: /\bpushub\.net\b/i },
  { label: "buysellpush", pattern: /\bbuysellpush\.(?:com|net)\b/i },
  { label: "notix", pattern: /\bnotix\.(?:io|site)\b/i },
  { label: "rollerads", pattern: /\brollerads\.(?:com|net)\b/i },
  { label: "pushame", pattern: /\bpushame\.com\b/i },
  { label: "pushwelcome", pattern: /\bpushwelcome\.com\b/i },
  { label: "pushprofit", pattern: /\bpushprofit\.(?:net|ru|com)\b/i },
  { label: "push.house", pattern: /\bpush\.house\b/i },
  { label: "pushground", pattern: /\bpushground\.com\b/i },
  { label: "richpush", pattern: /\brichpush\.(?:co|com)\b/i },
  { label: "izooto", pattern: /\bizooto\.com\b/i },
  { label: "gravitec", pattern: /\bgravitec\.net\b/i },
  { label: "pushsdk", pattern: /["'/`](?:https?:\/\/[^"'`\s]+)?(?:push[-_]?sdk|webpush[-_]?sdk)[^"'`\s]*\.js/i },
];

const PUSH_API_PATTERN =
  /Notification\s*\.\s*requestPermission\s*\(|pushManager\s*\.\s*subscribe\s*\(/i;

const SERVICE_WORKER_REGISTER_PATTERN =
  /serviceWorker\s*\.\s*register\s*\(|\b['"`]\/?sw\.js(?:\?[^'"`]*)?['"`]/i;

const PUSH_TRAP_LURE_PATTERN =
  /\b(?:click\s+allow|press\s+allow|tap\s+allow|allow\s+notifications?|finish\s+verification|confirm\s+you\s+are\s+(?:not\s+a\s+robot|human)|i(?:'m|\s+am)\s+not\s+a\s+robot|verify\s+to\s+continue|allow\s+to\s+continue|enable\s+notifications?\s+to\s+continue)\b/i;

const MAX_FAILURE_ERROR_LENGTH = 400;

/**
 * Validates an HTTP(S) URL and returns its normalized origin (scheme + host + port),
 * or null if invalid or non-HTTP(S).
 */
export function extractOrigin(url: string): string | null {
  if (typeof url !== "string" || url.trim() === "") {
    return null;
  }

  try {
    const parsed = new URL(url.trim());
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Passively inspects non-scam landing page HTML to detect click-gated push traps
 * (e.g. "Click Allow to continue" / `dlserve.ai` / `pushub.net` pages that wait
 * for a button click before invoking `Notification.requestPermission()`).
 */
export function detectPushTrapInHtml(
  html: string,
  url: string
): PushTrapDetectionResult {
  if (typeof html !== "string" || html.length === 0) {
    return { isPushTrap: false, reason: null };
  }

  const origin = extractOrigin(url);
  if (!origin) {
    return { isPushTrap: false, reason: null };
  }

  // Cap scan size so pathological multi-MB pages cannot stall regex matching
  const sample = html.length > 512_000 ? html.slice(0, 512_000) : html;

  for (const sdk of KNOWN_PUSH_AD_SDK_PATTERNS) {
    if (sdk.pattern.test(sample)) {
      return {
        isPushTrap: true,
        reason: `html_sdk:${sdk.label}`,
      };
    }
  }

  const hasPushApi = PUSH_API_PATTERN.test(sample);
  const hasSwRegister = SERVICE_WORKER_REGISTER_PATTERN.test(sample);
  const hasTrapLure = PUSH_TRAP_LURE_PATTERN.test(sample);

  if (hasPushApi && hasTrapLure) {
    return { isPushTrap: true, reason: "html_push_api_lure" };
  }

  if (hasPushApi && hasSwRegister) {
    return { isPushTrap: true, reason: "html_push_api_sw" };
  }

  if (hasSwRegister && hasTrapLure) {
    return { isPushTrap: true, reason: "html_sw_lure" };
  }

  return { isPushTrap: false, reason: null };
}

/**
 * Decides whether a non-scam ad landing page should be enqueued for organic
 * Web Push subscription. Prioritizes HTML push-ad SDK / lure detection, accepts
 * unsolicited `pushManager.subscribe()` calls, and requires `Notification.requestPermission()`
 * to be corroborated by push-trap HTML signals (lure or SW registration) so
 * ordinary retail promo prompts are skipped.
 */
export function evaluatePushCandidateDetection(params: {
  html: string;
  url: string;
  signals: {
    notificationPermissionRequested?: boolean;
    pushSubscribeRequested?: boolean;
  };
}): PushTrapDetectionResult {
  const htmlCheck = detectPushTrapInHtml(params.html, params.url);
  if (htmlCheck.isPushTrap) {
    return htmlCheck;
  }

  if (params.signals.pushSubscribeRequested) {
    return { isPushTrap: true, reason: "signal_push_subscribe" };
  }

  if (params.signals.notificationPermissionRequested) {
    const sample =
      typeof params.html === "string" && params.html.length > 512_000
        ? params.html.slice(0, 512_000)
        : params.html || "";
    if (PUSH_TRAP_LURE_PATTERN.test(sample)) {
      return {
        isPushTrap: true,
        reason: "signal_notification_permission_lure",
      };
    }
    if (SERVICE_WORKER_REGISTER_PATTERN.test(sample)) {
      return {
        isPushTrap: true,
        reason: "signal_notification_permission_sw",
      };
    }
  }

  return { isPushTrap: false, reason: null };
}

/**
 * Extracts the most recent upstream HTTP(S) hop before `finalUrl` to pass as a
 * `Referer` header during Web Push subscription replay.
 */
export function extractRefererFromRedirectPath(
  redirectionPath: string[],
  finalUrl: string,
  fallback?: string
): string | undefined {
  for (let i = redirectionPath.length - 1; i >= 0; i--) {
    const hop = redirectionPath[i];
    if (
      typeof hop === "string" &&
      /^https?:\/\//i.test(hop) &&
      hop !== finalUrl
    ) {
      return hop;
    }
  }
  if (
    typeof fallback === "string" &&
    /^https?:\/\//i.test(fallback) &&
    fallback !== finalUrl
  ) {
    return fallback;
  }
  return undefined;
}

/**
 * Formats a compact diagnostic `last_error` string for failed Web Push
 * subscription attempts, capped to fit comfortably in `webpush_subscriptions.last_error`.
 */
export function formatPushFailureError(details: {
  clicked: boolean;
  replayedSource: boolean;
  traceEvents: string[];
}): string {
  const uniqueTraces = details.traceEvents.slice(0, 10).join(",");
  const full =
    `no_fcm_subscription_created ` +
    `(clicked=${details.clicked}, replayed=${details.replayedSource}, ` +
    `traces=${uniqueTraces || "none"})`;
  if (full.length <= MAX_FAILURE_ERROR_LENGTH) {
    return full;
  }
  return `${full.slice(0, MAX_FAILURE_ERROR_LENGTH - 4)}...)`;
}

function asNonEmptyString(value: unknown): string | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }
  return null;
}

function normalizeCollectorUrl(url: string): string {
  try {
    const parsed = new URL(url);
    return `${parsed.origin.toLowerCase()}${parsed.pathname}`;
  } catch {
    return url;
  }
}

const CHANNEL_FIELD_KEYS = [
  "channel_id",
  "channelId",
  "channel",
  "zone_id",
  "zoneId",
  "zone",
  "site_id",
  "siteId",
  "tag_id",
  "tagId",
  "app_id",
  "appId",
  "source_id",
  "sourceId",
  "wid",
  "pid",
  "cid",
  "sub1",
  "subid",
];

function extractFromRecord(
  obj: Record<string, unknown>,
  depth: number = 0
): { fcmEndpoint: string | null; channelId: string | null } {
  if (depth > 3) {
    return { fcmEndpoint: null, channelId: null };
  }

  let fcmEndpoint: string | null = null;
  let channelId: string | null = null;

  const directEndpoint = asNonEmptyString(obj.endpoint ?? obj.push_endpoint ?? obj.fcm_endpoint);
  if (directEndpoint && /^https?:\/\//i.test(directEndpoint)) {
    fcmEndpoint = directEndpoint;
  }

  for (const key of CHANNEL_FIELD_KEYS) {
    if (channelId != null) break;
    const candidate = asNonEmptyString(obj[key]);
    if (candidate) {
      channelId = candidate;
    }
  }

  for (const nestedKey of ["subscription", "pushSubscription", "data", "payload", "meta", "params"]) {
    const nested = obj[nestedKey];
    if (nested && typeof nested === "object" && !Array.isArray(nested)) {
      const sub = extractFromRecord(nested as Record<string, unknown>, depth + 1);
      if (!fcmEndpoint && sub.fcmEndpoint) fcmEndpoint = sub.fcmEndpoint;
      if (!channelId && sub.channelId) channelId = sub.channelId;
    }
  }

  return { fcmEndpoint, channelId };
}

/**
 * Parses an outgoing push subscription POST request (JSON or form-urlencoded)
 * to extract collector URL, channel/zone ID, and FCM endpoint.
 * Returns null if the request body does not look like a Web Push subscription.
 */
export function parseSubscriptionPost(
  url: string,
  body: string
): ParsedSubscriptionPost | null {
  if (typeof url !== "string" || typeof body !== "string" || body.trim() === "") {
    return null;
  }

  const looksLikePushSub =
    /fcm\.googleapis\.com|push\.services\.mozilla\.com|notify\.windows\.com|"p256dh"|p256dh=|"endpoint"/i.test(
      body
    );
  if (!looksLikePushSub) {
    return null;
  }

  const collectorUrl = normalizeCollectorUrl(url);
  let fcmEndpoint: string | null = null;
  let channelId: string | null = null;

  const trimmed = body.trim();
  if (trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const extracted = extractFromRecord(parsed as Record<string, unknown>);
        fcmEndpoint = extracted.fcmEndpoint;
        channelId = extracted.channelId;
      }
    } catch {
      // Fall through to regex / URL extraction below
    }
  } else if (trimmed.includes("=")) {
    try {
      const params = new URLSearchParams(trimmed);
      const record: Record<string, unknown> = {};
      for (const [k, v] of params.entries()) {
        record[k] = v;
      }
      const extracted = extractFromRecord(record);
      fcmEndpoint = extracted.fcmEndpoint;
      channelId = extracted.channelId;
    } catch {
      // Ignore parse errors
    }
  }

  // Fallback: extract FCM endpoint via regex if buried in nested stringified JSON
  if (!fcmEndpoint) {
    const endpointMatch = trimmed.match(
      /https?:\/\/(?:fcm\.googleapis\.com\/fcm\/send|updates\.push\.services\.mozilla\.com|[^"'\s\\]+\.notify\.windows\.com)[^"'\s\\]*/i
    );
    if (endpointMatch) {
      fcmEndpoint = endpointMatch[0];
    }
  }

  // Fallback: extract channel/zone ID from collector URL query string
  if (!channelId) {
    try {
      const parsedUrl = new URL(url);
      for (const key of CHANNEL_FIELD_KEYS) {
        const val = parsedUrl.searchParams.get(key)?.trim();
        if (val) {
          channelId = val;
          break;
        }
      }
    } catch {
      // Ignore invalid URL
    }
  }

  return {
    collectorUrl,
    channelId,
    fcmEndpoint,
  };
}

const CLICK_URL_FIELD_KEYS = [
  "click_url",
  "clickUrl",
  "url",
  "link",
  "launchURL",
  "launchUrl",
  "target_url",
  "targetUrl",
  "redirect_url",
  "redirectUrl",
  "redirect",
  "openUrl",
  "open_url",
  "action_url",
  "actionUrl",
  "href",
];

function resolveHttpUrl(raw: unknown, origin?: string): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const isAbsoluteHttp = /^https?:\/\//i.test(trimmed);
  const isRootRelative = trimmed.startsWith("/") && !trimmed.startsWith("//");
  if (!isAbsoluteHttp && !(origin && isRootRelative)) {
    return null;
  }

  try {
    const resolved = isAbsoluteHttp ? new URL(trimmed) : new URL(trimmed, origin);
    if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
      return null;
    }
    return resolved.toString();
  } catch {
    return null;
  }
}

/**
 * Fallback click URL extraction when a Service Worker's `notificationclick`
 * handler doesn't call `clients.openWindow()` synchronously/observable.
 * Scans common URL fields inside `notification.data` (including shallow nested objects).
 */
export function extractFallbackClickUrl(
  data: unknown,
  origin?: string,
  depth: number = 0
): string | null {
  if (data == null || depth > 3) {
    return null;
  }

  if (typeof data === "string") {
    const trimmed = data.trim();
    // Some push SDKs store JSON-encoded strings in notification.data
    if (trimmed.startsWith("{")) {
      try {
        return extractFallbackClickUrl(JSON.parse(trimmed), origin, depth + 1);
      } catch {
        return null;
      }
    }
    return resolveHttpUrl(trimmed, origin);
  }

  if (typeof data !== "object" || Array.isArray(data)) {
    return null;
  }

  const record = data as Record<string, unknown>;
  for (const key of CLICK_URL_FIELD_KEYS) {
    const candidate = resolveHttpUrl(record[key], origin);
    if (candidate) {
      return candidate;
    }
  }

  for (const nestedKey of ["data", "custom", "payload", "notification", "options", "a", "u"]) {
    if (nestedKey in record) {
      const found = extractFallbackClickUrl(record[nestedKey], origin, depth + 1);
      if (found) {
        return found;
      }
    }
  }

  return null;
}

/**
 * Returns true when a queued notification has exceeded its click-TTL window.
 */
export function isNotificationExpired(
  receivedAt: Date | string,
  maxAgeMin: number,
  now: Date = new Date()
): boolean {
  const receivedMs =
    receivedAt instanceof Date ? receivedAt.getTime() : new Date(receivedAt).getTime();
  if (!Number.isFinite(receivedMs)) {
    return true;
  }
  const ageMs = now.getTime() - receivedMs;
  return ageMs > maxAgeMin * 60_000;
}

/**
 * Builds the Patchright persistent-context proxy configuration for the Web Push
 * inbox browser. Routes all site/ad-network traffic through `hunterProxy` while
 * bypassing ONLY Google's FCM endpoints so mobile proxy rotations never tear down
 * the persistent push connection.
 */
export function buildWebPushProxyConfig(
  proxy: { server: string; username?: string; password?: string },
  extraBypass?: string
): WebPushProxyConfig {
  const parts = WEBPUSH_FCM_PROXY_BYPASS.split(",")
    .concat(extraBypass ? extraBypass.split(",") : [])
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  const bypass = Array.from(new Set(parts)).join(",");

  return {
    server: proxy.server,
    ...(proxy.username !== undefined ? { username: proxy.username } : {}),
    ...(proxy.password !== undefined ? { password: proxy.password } : {}),
    bypass,
  };
}
