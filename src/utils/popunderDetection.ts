import type { PopunderTargetConfig } from "../config.js";

export type PopunderNetwork =
  | "adspyglass"
  | "exoclick"
  | "trafficstars"
  | "clickadilla"
  | "hilltopads";

export interface PopunderTarget {
  name: string;
  url: string;
  videoLinkSelector?: string;
  clickSelector?: string;
  maxClicks: number;
  maxPopups: number;
  triggerOnHomepage?: boolean;
}

export type AdSpyGlassTarget = PopunderTarget;

export const DEFAULT_POPUNDER_MAX_CLICKS = 5;
export const DEFAULT_POPUNDER_MAX_POPUPS = 3;
export const DEFAULT_ADSPYGLASS_MAX_CLICKS = DEFAULT_POPUNDER_MAX_CLICKS;
export const DEFAULT_ADSPYGLASS_MAX_POPUPS = DEFAULT_POPUNDER_MAX_POPUPS;

export const FALLBACK_ADSPYGLASS_TARGETS: PopunderTargetConfig[] = [
  "https://reallifecam.to/",
  "https://camcaps.tv/",
];

export const FALLBACK_EXOCLICK_TARGETS: PopunderTargetConfig[] = [
  "https://wilfmovies.com/",
  "https://toongod.cc/",
];

export const FALLBACK_TRAFFICSTARS_TARGETS: PopunderTargetConfig[] = [
  "https://asmroger.com/",
  "https://kissjav.li/",
];

export const FALLBACK_CLICKADILLA_TARGETS: PopunderTargetConfig[] = [
  { url: "https://www.iranian.sex/", triggerOnHomepage: true },
  { url: "https://balbums.st/", triggerOnHomepage: true },
];

export const FALLBACK_HILLTOPADS_TARGETS: PopunderTargetConfig[] = [
  { url: "https://javdoe.sh/", triggerOnHomepage: true },
  { url: "https://ansuko.net/", triggerOnHomepage: true },
];

export type PopupClassification =
  | { kind: "popunder"; adTarget: "new_page" }
  | { kind: "tabunder"; adTarget: "original_page" }
  | { kind: "internal"; adTarget: null };

function normalizeOrigin(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

function getBaseHost(rawUrl: string): string | null {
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

function isSamePublisher(publisherUrl: string, candidateUrl: string): boolean {
  const pubOrigin = normalizeOrigin(publisherUrl);
  const candOrigin = normalizeOrigin(candidateUrl);
  if (pubOrigin != null && candOrigin != null && pubOrigin === candOrigin) {
    return true;
  }
  const pubHost = getBaseHost(publisherUrl);
  const candHost = getBaseHost(candidateUrl);
  return pubHost != null && candHost != null && pubHost === candHost;
}

function isNavigableHttpUrl(rawUrl: string): boolean {
  return normalizeOrigin(rawUrl) !== null;
}

/**
 * Classifies a popup event after both pages have had a moment to commit their
 * URLs (preventing `about:blank` from being misclassified on tabunders).
 *
 * - popunder: the newly opened tab navigated to an off-publisher http(s) URL
 * - tabunder: the newly opened tab stayed on the publisher while the original
 *   tab navigated to an off-publisher http(s) URL
 * - internal: neither tab left the publisher (e.g. internal link in new tab)
 */
export function classifyPopupTarget(
  publisherUrl: string,
  originalPageUrl: string,
  newPageUrl: string,
): PopupClassification {
  const originalLeftPublisher =
    isNavigableHttpUrl(originalPageUrl) &&
    !isSamePublisher(publisherUrl, originalPageUrl);
  const newLeftPublisher =
    isNavigableHttpUrl(newPageUrl) && !isSamePublisher(publisherUrl, newPageUrl);

  if (newLeftPublisher && !originalLeftPublisher) {
    return { kind: "popunder", adTarget: "new_page" };
  }

  if (originalLeftPublisher && !newLeftPublisher) {
    return { kind: "tabunder", adTarget: "original_page" };
  }

  // If both left the publisher (rare double-redirect), prefer the new tab.
  if (newLeftPublisher && originalLeftPublisher) {
    return { kind: "popunder", adTarget: "new_page" };
  }

  return { kind: "internal", adTarget: null };
}

const ADSPYGLASS_MARKERS: { label: string; pattern: RegExp }[] = [
  { label: "cdn.tapioni.com", pattern: /cdn\.tapioni\.com/i },
  { label: "asg_embed", pattern: /asg_embed(?:\.js)?/i },
  { label: "data-asg-ins", pattern: /\bdata-asg-ins\b/i },
  { label: "data-spots", pattern: /\bdata-spots\s*=/i },
  { label: "adspyglass", pattern: /cdn\.adspyglass\.com|adspyglass\.com/i },
];

const EXOCLICK_MARKERS: { label: string; pattern: RegExp }[] = [
  { label: "a.magsrv.com", pattern: /\ba\.magsrv\.com\b/i },
  { label: "magsrv.com", pattern: /\bmagsrv\.com\b/i },
  { label: "exosrv.com", pattern: /\bexosrv\.com\b/i },
  { label: "realsrv.com", pattern: /\brealsrv\.com\b/i },
  { label: "pemsrv.com", pattern: /\bpemsrv\.com\b/i },
  { label: "exdynsrv.com", pattern: /\bexdynsrv\.com\b/i },
  { label: "popunder1000", pattern: /\bpopunder1000\.js\b/i },
  { label: "adsbyexoclick", pattern: /\badsbyexoclick\b/i },
  { label: "eas6a97888e", pattern: /\beas6a97888e\w*\b/i },
];

const TRAFFICSTARS_MARKERS: { label: string; pattern: RegExp }[] = [
  { label: "cdn.tsyndicate.com", pattern: /\bcdn\.tsyndicate\.com\b/i },
  { label: "a.tsyndicate.com", pattern: /\ba\.tsyndicate\.com\b/i },
  { label: "s.tsyndicate.com", pattern: /\bs\.tsyndicate\.com\b/i },
  { label: "tsyndicate.com", pattern: /\btsyndicate\.com\b/i },
  { label: "sdk/v1/p.js", pattern: /tsyndicate\.com\/sdk\/v1\/p\.js/i },
  { label: "TSPopunder", pattern: /\bTSPopunder\b/ },
];

const CLICKADILLA_MARKERS: { label: string; pattern: RegExp }[] = [
  { label: "js.wpadmngr.com", pattern: /\bjs\.wpadmngr\.com\b/i },
  { label: "wpadmngr.com", pattern: /\bwpadmngr\.com\b/i },
  { label: "adManager.js", pattern: /\/static\/adManager\.js\b/i },
  { label: "data-admpid", pattern: /\bdata-admpid\s*=/i },
  { label: "clladss.com", pattern: /\bclladss\.com\b/i },
  { label: "adclickad.com", pattern: /\badclickad\.com\b/i },
  { label: "pointcontinentrtb.com", pattern: /\bpointcontinentrtb\.com\b/i },
  { label: "clickadilla.com", pattern: /\bclickadilla\.com\b/i },
];

const HILLTOPADS_MARKERS: { label: string; pattern: RegExp }[] = [
  { label: "hilltopads.com", pattern: /\bhilltopads\.com\b/i },
  { label: "hilltopads.net", pattern: /\bhilltopads\.net\b/i },
  {
    label: "hilltopads-site-verification",
    pattern: /\bhilltopads-site-verification\b/i,
  },
  { label: "unlawfuldamage.com", pattern: /\bunlawfuldamage\.com\b/i },
  { label: "juvenileconstant.com", pattern: /\bjuvenileconstant\.com\b/i },
  { label: "unselfish-husband.com", pattern: /\bunselfish-husband\.com\b/i },
  { label: "icky-rough.com", pattern: /\bicky-rough\.com\b/i },
  { label: "bruisedpollution.com", pattern: /\bbruisedpollution\.com\b/i },
  { label: "kindlynet.com", pattern: /\bkindlynet\.com\b/i },
  { label: "rsrc=popscript_popunder", pattern: /rsrc=popscript_popunder/i },
  {
    label: "hilltopads-inline-loader",
    pattern:
      /\.settings\s*=\s*\w+\s*\|\|\s*\{\}[\s\S]{0,400}referrerPolicy\s*=\s*['"]no-referrer-when-downgrade['"]/i,
  },
];

export interface PopunderNetworkDetection {
  networks: PopunderNetwork[];
  matches: Record<PopunderNetwork, string[]>;
}

/**
 * Inspects HTML (or concatenated script URLs) for AdSpyGlass, direct ExoClick,
 * direct TrafficStars, direct ClickAdilla, and direct HilltopAds integration
 * fingerprints.
 */
export function detectPopunderNetworks(html: string): PopunderNetworkDetection {
  const adspyglassMatches = ADSPYGLASS_MARKERS.filter((m) =>
    m.pattern.test(html),
  ).map((m) => m.label);
  const exoclickMatches = EXOCLICK_MARKERS.filter((m) =>
    m.pattern.test(html),
  ).map((m) => m.label);
  const trafficstarsMatches = TRAFFICSTARS_MARKERS.filter((m) =>
    m.pattern.test(html),
  ).map((m) => m.label);
  const clickadillaMatches = CLICKADILLA_MARKERS.filter((m) =>
    m.pattern.test(html),
  ).map((m) => m.label);
  const hilltopadsMatches = HILLTOPADS_MARKERS.filter((m) =>
    m.pattern.test(html),
  ).map((m) => m.label);

  const networks: PopunderNetwork[] = [];
  if (adspyglassMatches.length > 0) networks.push("adspyglass");
  if (exoclickMatches.length > 0) networks.push("exoclick");
  if (trafficstarsMatches.length > 0) networks.push("trafficstars");
  if (clickadillaMatches.length > 0) networks.push("clickadilla");
  if (hilltopadsMatches.length > 0) networks.push("hilltopads");

  return {
    networks,
    matches: {
      adspyglass: adspyglassMatches,
      exoclick: exoclickMatches,
      trafficstars: trafficstarsMatches,
      clickadilla: clickadillaMatches,
      hilltopads: hilltopadsMatches,
    },
  };
}

export function createPopunderTarget(
  entry: PopunderTargetConfig,
): PopunderTarget {
  if (typeof entry === "string") {
    const trimmed = entry.trim();
    const host = new URL(trimmed).hostname.replace(/^www\./i, "").toLowerCase();
    return {
      name: host,
      url: trimmed,
      maxClicks: DEFAULT_POPUNDER_MAX_CLICKS,
      maxPopups: DEFAULT_POPUNDER_MAX_POPUPS,
    };
  }

  const trimmed = entry.url.trim();
  const host = new URL(trimmed).hostname.replace(/^www\./i, "").toLowerCase();
  const target: PopunderTarget = {
    name: entry.name?.trim() || host,
    url: trimmed,
    videoLinkSelector: entry.videoLinkSelector,
    clickSelector: entry.clickSelector,
    maxClicks: entry.maxClicks ?? DEFAULT_POPUNDER_MAX_CLICKS,
    maxPopups: entry.maxPopups ?? DEFAULT_POPUNDER_MAX_POPUPS,
  };
  if (entry.triggerOnHomepage !== undefined) {
    target.triggerOnHomepage = entry.triggerOnHomepage;
  }
  return target;
}

export function resolvePopunderTargets(
  entries?: PopunderTargetConfig[],
  fallbackTargets: PopunderTargetConfig[] = [],
): PopunderTarget[] {
  const source =
    entries && entries.length > 0 ? entries : fallbackTargets;
  const seen = new Set<string>();
  const resolved: PopunderTarget[] = [];

  for (const entry of source) {
    const target = createPopunderTarget(entry);
    const key = target.url.toLowerCase().replace(/\/+$/, "");
    if (seen.has(key)) continue;
    seen.add(key);
    resolved.push(target);
  }

  return resolved;
}

export function createAdSpyGlassTarget(
  entry: PopunderTargetConfig,
): AdSpyGlassTarget {
  return createPopunderTarget(entry);
}

export function resolveAdSpyGlassTargets(
  entries?: PopunderTargetConfig[],
): AdSpyGlassTarget[] {
  return resolvePopunderTargets(entries, FALLBACK_ADSPYGLASS_TARGETS);
}
