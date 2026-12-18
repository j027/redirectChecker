import { isIP } from "net";

/**
 * Validates whether a string is a well-formed URL.
 */
export function isValidUrl(url: string): boolean {
  try {
    return Boolean(new URL(url));
  } catch {
    return false;
  }
}

/** Tracking parameters stripped from ad destinations so the same landing page
 *  is not treated as a new destination when only tracker params differ. */
const AD_TRACKING_PARAMS = [
  "q",
  "nb",
  "nm",
  "nx",
  "ny",
  "is",
  "_agid",
  "gad_source",
  "rid",
  "gclid",
];

/**
 * Additional rotating click/campaign identifiers used only when building a
 * dedupe key. These are intentionally not part of AD_TRACKING_PARAMS because
 * stripping them from the navigation URL can change where the ad lands.
 */
const AD_DEDUPE_TRACKING_PARAMS = new Set([
  ...AD_TRACKING_PARAMS,
  "extclickid",
  "t1",
  "t2",
  "adposition",
  "adid",
  "matchtype",
  "match_type",
  "campid",
  "target",
  "campaign",
  "adgroup",
  "creative",
  "placement",
  "term",
  "source",
  "network",
  "device",
  "device_type",
  "keyword",
  "adgroupid",
  "campaignid",
  "creativeid",
  "creative_id",
  "adgroup_id",
  "campaign_id",
  "ad_id",
  "keyword_id",
  "cid",
  "gad_campaignid",
  "gbraid",
  "wbraid",
  "dclid",
  "msclkid",
  "fbclid",
  "ttclid",
  "twclid",
  "yclid",
  "srsltid",
  "tblci",
  "gad",
]);

/** Ad-serving utility links that are never the creative's destination. */
const AD_UTILITY_HREF_PATTERN =
  /adssettings\.google|google\.com\/settings\/ads|myadcenter|support\.google|\/privacy/i;

export interface ExtractedAdDestination {
  url: string;
  source: "adurl" | "ds_dest_url" | "maxdest" | "redir" | "raw";
}

export interface ExtractAdDestinationOptions {
  /** Return the href itself when it carries no extractable destination. */
  fallbackToRawHref?: boolean;
  /** Remove known ad tracking parameters from the returned URL. */
  stripTrackingParams?: boolean;
}

function stripAdTrackingParams(url: URL): URL {
  for (const param of AD_TRACKING_PARAMS) {
    url.searchParams.delete(param);
  }
  return url;
}

/**
 * Builds a stable key for deduplicating an ad destination across cycles.
 *
 * Ad click URLs often carry rotating identifiers (`extclickid`, `gclid`,
 * campaign IDs, etc.) that change on every impression even though the landing
 * page is identical. This helper removes those identifiers while preserving
 * path and meaningful query parameters. It must only be used for comparisons;
 * navigating the returned URL could drop parameters the landing page needs.
 */
export function canonicalizeAdDestinationForDedupe(raw: string): string {
  try {
    const url = new URL(raw);
    for (const param of AD_DEDUPE_TRACKING_PARAMS) {
      url.searchParams.delete(param);
    }
    for (const key of Array.from(url.searchParams.keys())) {
      const lower = key.toLowerCase();
      if (
        lower.startsWith("utm_") ||
        lower.startsWith("hsa_") ||
        lower.startsWith("smb_")
      ) {
        url.searchParams.delete(key);
      }
    }
    url.hash = "";
    return url.toString();
  } catch {
    return raw;
  }
}

function resolveDoubleClickDestination(
  url: URL,
  source: "adurl" | "maxdest" | "redir" | "raw"
): ExtractedAdDestination {
  if (
    url.hostname === "ad.doubleclick.net" &&
    url.pathname.startsWith("/searchads/link/click")
  ) {
    const destination = url.searchParams.get("ds_dest_url");
    if (destination != null) {
      return { url: destination, source: "ds_dest_url" };
    }
  }

  return { url: url.toString(), source };
}

/**
 * Parses an embedded destination value. `URLSearchParams` already decodes one
 * layer, but some ad servers double-encode, so try the value as-is first and
 * only fall back to a second decode when the first parse fails.
 */
function parseEmbeddedDestination(value: string): URL | null {
  const candidates = [value];
  try {
    const decoded = decodeURIComponent(value);
    if (decoded !== value) {
      candidates.push(decoded);
    }
  } catch {
    // Keep the raw candidate; malformed percent escapes are not a destination.
  }

  for (const candidate of candidates) {
    try {
      const parsed = new URL(candidate);
      if (parsed.protocol === "http:" || parsed.protocol === "https:") {
        return parsed;
      }
    } catch {
      // Try the next candidate.
    }
  }

  return null;
}

/**
 * Some click servers (notably Criteo) put the landing page in a `maxdest`
 * query parameter. When present, the destination can be read without making
 * a billable click.
 */
function extractMaxdestDestination(
  url: URL,
  stripTrackingParams: boolean
): ExtractedAdDestination | null {
  const maxdest = url.searchParams.get("maxdest");
  if (maxdest == null || maxdest.trim() === "") {
    return null;
  }

  const destination = parseEmbeddedDestination(maxdest);
  if (destination == null) {
    return null;
  }

  if (stripTrackingParams) {
    stripAdTrackingParams(destination);
  }

  return resolveDoubleClickDestination(destination, "maxdest");
}

/**
 * Extracts the destination a search/AdSense ad link points to.
 *
 * Google click URLs carry the landing page in `adurl`; older DoubleClick
 * search links carry it in `ds_dest_url`. Links that expose neither (network
 * trackers) can be returned as-is when `fallbackToRawHref` is enabled, since
 * navigating the tracker reproduces the real redirect chain.
 */
export function extractAdDestinationUrl(
  href: string,
  options: ExtractAdDestinationOptions = {}
): ExtractedAdDestination | null {
  const { fallbackToRawHref = false, stripTrackingParams = false } = options;

  if (typeof href !== "string" || href.trim() === "") {
    return null;
  }

  if (AD_UTILITY_HREF_PATTERN.test(href)) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(href);
  } catch {
    return null;
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }

  const maxdest = extractMaxdestDestination(parsed, stripTrackingParams);
  if (maxdest != null) {
    return maxdest;
  }

  const redir = parsed.searchParams.get("redir");
  if (redir != null && redir.trim() !== "") {
    const destination = parseEmbeddedDestination(redir);
    if (destination != null) {
      if (stripTrackingParams) {
        stripAdTrackingParams(destination);
      }
      return resolveDoubleClickDestination(destination, "redir");
    }
  }

  const adurl = parsed.searchParams.get("adurl");
  if (adurl != null && adurl.trim() !== "") {
    const destination = parseEmbeddedDestination(adurl);
    if (destination == null) {
      return null;
    }

    if (stripTrackingParams) {
      stripAdTrackingParams(destination);
    }

    return resolveDoubleClickDestination(destination, "adurl");
  }

  if (!fallbackToRawHref) {
    return null;
  }

  if (stripTrackingParams) {
    stripAdTrackingParams(parsed);
  }

  return resolveDoubleClickDestination(parsed, "raw");
}

/**
 * Unwraps a Yahoo click wrapper of the form:
 *   https://pn.ybp.yahoo.com/cj/cd/<token>/rurl/<destination>
 *
 * The destination is followed by Yahoo's own query string and fragment. Those
 * are reattached because `?tblci=...` is the Taboola click token, not part of
 * the wrapped URL's path.
 *
 * Returns null when the URL is not a Yahoo /rurl/ wrapper.
 */
export function unwrapYahooClickUrl(raw: string): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }

  if (url.hostname !== "yahoo.com" && !url.hostname.endsWith(".yahoo.com")) {
    return null;
  }

  const marker = "/rurl/";
  const markerIndex = url.pathname.indexOf(marker);
  if (markerIndex === -1) {
    return null;
  }

  let destination = url.pathname.slice(markerIndex + marker.length);
  if (destination.trim() === "") {
    return null;
  }

  if (!/^https?:\/\//i.test(destination)) {
    try {
      destination = decodeURIComponent(destination);
    } catch {
      return null;
    }
  }

  if (url.search) {
    destination += destination.includes("?") ? `&${url.search.slice(1)}` : url.search;
  }
  destination += url.hash;

  try {
    const parsed = new URL(destination);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
  } catch {
    return null;
  }

  return destination;
}

// Matches standard IPv4 addresses (strict octet range 0-255)
const IPV4_REGEX = /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|\d{1,2})\b/g;

// Matches IPv6 addresses including compressed (::1), full, and bracket-wrapped ([::1]) forms.
// Requires at least two colon-separated hex groups to minimise false positives.
const IPV6_REGEX = /\[?(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\]?/g;

/**
 * Redacts IPv4 and IPv6 addresses found in URL query parameter *values*.
 * The hostname is intentionally left unchanged so scam-site destinations
 * remain accurate for external reports.
 * Returns the original string unchanged if the input cannot be parsed as a URL.
 */
export function redactIpFromUrl(url: string): string {
  try {
    const parsed = new URL(url);
    const redactedParams = new URLSearchParams();
    for (const [key, value] of parsed.searchParams) {
      const redacted = value
        .replace(IPV4_REGEX, "[redacted]")
        .replace(IPV6_REGEX, "[redacted]");
      redactedParams.append(key, redacted);
    }
    parsed.search = redactedParams.toString();
    return parsed.toString();
  } catch {
    return url;
  }
}

/** Query parameter names indicating a session/IP-bound landing-page token (e.g. Binom LP Protect). */
const STRICT_REDIRECT_TOKEN_PARAMS = new Set(["lp_key", "lpkey"]);

/** Ephemeral Binom JS-challenge parameters that should not be persisted on saved cloaker entry URLs. */
const EPHEMERAL_CLOAKER_PARAMS = new Set([
  "__bcid",
  "__bjs",
  "__originalreferer",
]);

/**
 * Returns true when the URL carries a session/IP-bound redirect token such as
 * Binom's `lp_key`. Re-opening such a URL on a different proxy/IP fails the
 * landing page's server-side validation and yields a decoy/blank response.
 */
export function hasStrictRedirectToken(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl);
    for (const [key, value] of parsed.searchParams) {
      if (
        STRICT_REDIRECT_TOKEN_PARAMS.has(key.toLowerCase()) &&
        value.trim() !== ""
      ) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * Strips ephemeral tracker JS-challenge parameters (such as Binom's `__bcid`,
 * `__bjs`, and `__originalReferer`) from a cloaker URL while keeping campaign
 * entry parameters (such as `key`) intact.
 */
export function cleanCloakerUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const keysToDelete: string[] = [];
    for (const key of parsed.searchParams.keys()) {
      if (EPHEMERAL_CLOAKER_PARAMS.has(key.toLowerCase())) {
        keysToDelete.push(key);
      }
    }
    if (keysToDelete.length === 0) {
      return rawUrl;
    }
    for (const key of keysToDelete) {
      parsed.searchParams.delete(key);
    }
    return parsed.toString();
  } catch {
    return rawUrl;
  }
}

/**
 * Extracts the click-through URL from a Pornhub `_xa/ads_batch` `full_html`
 * payload. Supports both standard HTML image banners (`<a href="...">`) and
 * VAST 2.0 `video_banner` XML (`<ClickThrough><![CDATA[...]]></ClickThrough>`).
 * Returns null for third-party iframe creatives or unparseable payloads.
 */
export function extractPornhubClickUrl(fullHtml: string): string | null {
  if (typeof fullHtml !== "string" || fullHtml.trim() === "") {
    return null;
  }

  // VAST 2.0 XML (`media_type: "video_banner"`)
  const vastMatch = fullHtml.match(
    /<ClickThrough\b[^>]*>([\s\S]*?)<\/ClickThrough>/i
  );
  if (vastMatch?.[1]) {
    const raw = vastMatch[1]
      .replace(/^\s*<!\[CDATA\[([\s\S]*?)\]\]>\s*$/i, "$1")
      .trim()
      .replace(/&amp;/g, "&");
    if (raw !== "") {
      return raw;
    }
  }

  // Standard HTML banner (`media_type: "image"`)
  const anchorMatch = fullHtml.match(
    /<a\b[^>]*\bhref\s*=\s*["']([^"']+)["']/i
  );
  if (anchorMatch?.[1]) {
    const raw = anchorMatch[1].trim().replace(/&amp;/g, "&");
    if (raw !== "") {
      return raw;
    }
  }

  return null;
}

/**
 * Unwraps the inner `url` query parameter from a Pornhub/TrafficJunky
 * `_xa/deep_click` redirect link, iteratively URI-decoding double-encoded
 * destinations and stripping the `vf` parameter.
 */
export function canonicalizePornhubAdUrl(clickUrl: string): string | null {
  try {
    let adDestination = new URL(clickUrl).searchParams.get("url");
    if (adDestination == null || adDestination.trim() === "") {
      return null;
    }

    // Decode until the string stops changing (some TJ creatives double-encode).
    let prevValue = "";
    const maxIterations = 5;
    for (let i = 0; i < maxIterations && adDestination !== prevValue; i++) {
      prevValue = adDestination;
      try {
        adDestination = decodeURIComponent(adDestination);
      } catch {
        break;
      }
    }

    const adUrl = new URL(adDestination);
    if (adUrl.protocol !== "http:" && adUrl.protocol !== "https:") {
      return null;
    }

    // Remove unique parameter that the click redirect strips anyway.
    adUrl.searchParams.delete("vf");

    return adUrl.toString();
  } catch {
    return null;
  }
}

/** Query parameters that leak proxy/visitor IP or geolocation telemetry. */
const PUBLIC_REPORT_SENSITIVE_PARAMS = new Set([
  "ip",
  "ipv4",
  "ipv6",
  "ip_address",
  "ipaddress",
  "client_ip",
  "user_ip",
  "remote_ip",
  "real_ip",
  "city",
  "isp",
]);

const IPV4_EMBEDDED_RE =
  /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|\d{1,2})\b/;
const IPV6_EMBEDDED_RE =
  /(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}|(?:[0-9a-f]{1,4}:)*::(?:[0-9a-f]{1,4}:)*[0-9a-f]{1,4}/i;

function containsIpAddress(value: string): boolean {
  const trimmed = value.trim().replace(/^\[(.*)\]$/, "$1");
  if (trimmed === "") return false;
  if (isIP(trimmed) !== 0) return true;
  return IPV4_EMBEDDED_RE.test(trimmed) || IPV6_EMBEDDED_RE.test(trimmed);
}

/**
 * Removes IP/city/ISP telemetry query parameters (and any query parameter
 * carrying an IPv4/IPv6 value) before publishing a URL to a public forum such
 * as scammer.info. Internal redirect-monitoring URLs are left untouched.
 */
export function sanitizeUrlForPublicReport(rawUrl: string): string {
  if (typeof rawUrl !== "string" || rawUrl.trim() === "") {
    return rawUrl;
  }

  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return rawUrl;
    }

    const keysToDelete: string[] = [];
    for (const [key, value] of parsed.searchParams.entries()) {
      if (
        PUBLIC_REPORT_SENSITIVE_PARAMS.has(key.toLowerCase()) ||
        containsIpAddress(value)
      ) {
        keysToDelete.push(key);
      }
    }

    if (keysToDelete.length === 0) {
      return rawUrl;
    }

    for (const key of keysToDelete) {
      parsed.searchParams.delete(key);
    }

    return parsed.toString();
  } catch {
    return rawUrl;
  }
}
