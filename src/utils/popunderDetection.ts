import type { AdSpyGlassTargetConfig } from "../config.js";

export type PopunderNetwork = "adspyglass" | "exoclick";

export interface AdSpyGlassTarget {
  name: string;
  url: string;
  videoLinkSelector?: string;
  clickSelector?: string;
  maxClicks: number;
  maxPopups: number;
}

export const DEFAULT_ADSPYGLASS_MAX_CLICKS = 5;
export const DEFAULT_ADSPYGLASS_MAX_POPUPS = 3;

export const FALLBACK_ADSPYGLASS_TARGETS: AdSpyGlassTargetConfig[] = [
  "https://reallifecam.to/",
  "https://camcaps.tv/",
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
  { label: "adsbyexoclick", pattern: /\badsbyexoclick\b/i },
];

export interface PopunderNetworkDetection {
  networks: PopunderNetwork[];
  matches: Record<PopunderNetwork, string[]>;
}

/**
 * Inspects HTML (or concatenated script URLs) for AdSpyGlass and direct
 * ExoClick integration fingerprints.
 */
export function detectPopunderNetworks(html: string): PopunderNetworkDetection {
  const adspyglassMatches = ADSPYGLASS_MARKERS.filter((m) =>
    m.pattern.test(html),
  ).map((m) => m.label);
  const exoclickMatches = EXOCLICK_MARKERS.filter((m) =>
    m.pattern.test(html),
  ).map((m) => m.label);

  const networks: PopunderNetwork[] = [];
  if (adspyglassMatches.length > 0) networks.push("adspyglass");
  if (exoclickMatches.length > 0) networks.push("exoclick");

  return {
    networks,
    matches: {
      adspyglass: adspyglassMatches,
      exoclick: exoclickMatches,
    },
  };
}

export function createAdSpyGlassTarget(
  entry: AdSpyGlassTargetConfig,
): AdSpyGlassTarget {
  if (typeof entry === "string") {
    const trimmed = entry.trim();
    const host = new URL(trimmed).hostname.replace(/^www\./i, "").toLowerCase();
    return {
      name: host,
      url: trimmed,
      maxClicks: DEFAULT_ADSPYGLASS_MAX_CLICKS,
      maxPopups: DEFAULT_ADSPYGLASS_MAX_POPUPS,
    };
  }

  const trimmed = entry.url.trim();
  const host = new URL(trimmed).hostname.replace(/^www\./i, "").toLowerCase();
  return {
    name: entry.name?.trim() || host,
    url: trimmed,
    videoLinkSelector: entry.videoLinkSelector,
    clickSelector: entry.clickSelector,
    maxClicks: entry.maxClicks ?? DEFAULT_ADSPYGLASS_MAX_CLICKS,
    maxPopups: entry.maxPopups ?? DEFAULT_ADSPYGLASS_MAX_POPUPS,
  };
}

export function resolveAdSpyGlassTargets(
  entries?: AdSpyGlassTargetConfig[],
): AdSpyGlassTarget[] {
  const source =
    entries && entries.length > 0 ? entries : FALLBACK_ADSPYGLASS_TARGETS;
  const seen = new Set<string>();
  const resolved: AdSpyGlassTarget[] = [];

  for (const entry of source) {
    const target = createAdSpyGlassTarget(entry);
    const key = target.url.toLowerCase().replace(/\/+$/, "");
    if (seen.has(key)) continue;
    seen.add(key);
    resolved.push(target);
  }

  return resolved;
}
