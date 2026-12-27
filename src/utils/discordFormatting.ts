export const EMOJI = {
  SAFEBROWSING: "<:google_safe_browsing:1347648584727662713>",
  NETCRAFT: "<:netcraft:1347647539616157787>",
  SMARTSCREEN: "<:ms_smartscreen:1347648053045231636>",
  DNS: "🌐",
  HOST_SUSPENDED: "⛔",
  HOST_UNAVAILABLE: "⚠️",
  HOST_GONE: "🛑",
  // Signal emojis (compact icons)
  FULLSCREEN: "📺",
  KEYBOARD_LOCK: "⌨️",
  POINTER_LOCK: "🖱️",
  THIRD_PARTY: "🏠",
  IP_ADDRESS: "🔢",
  PAGE_FROZEN: "🧊",
  WORKER_BOMB: "💣",
};

/**
 * Signal data from database columns
 */
export interface SignalData {
  fullscreen: boolean;
  keyboardLock: boolean;
  pointerLock: boolean;
  thirdPartyHosting: boolean;
  ipAddress: boolean;
  pageFrozen: boolean;
  workerBomb: boolean;
}

/**
 * Formats detected signals into a compact emoji string
 * @param signals The signal data from the database
 * @returns A compact string of signal emojis, or empty string if no signals
 */
export function formatSignals(signals: SignalData): string {
  const signalEmojis: string[] = [];
  
  if (signals.fullscreen) signalEmojis.push(EMOJI.FULLSCREEN);
  if (signals.keyboardLock) signalEmojis.push(EMOJI.KEYBOARD_LOCK);
  if (signals.pointerLock) signalEmojis.push(EMOJI.POINTER_LOCK);
  if (signals.thirdPartyHosting) signalEmojis.push(EMOJI.THIRD_PARTY);
  if (signals.ipAddress) signalEmojis.push(EMOJI.IP_ADDRESS);
  if (signals.pageFrozen) signalEmojis.push(EMOJI.PAGE_FROZEN);
  if (signals.workerBomb) signalEmojis.push(EMOJI.WORKER_BOMB);
  
  return signalEmojis.join('');
}

/**
 * Formats confidence score as a percentage string
 * @param confidence The confidence score (0-1)
 * @returns Formatted percentage string like "95%"
 */
export function formatConfidence(confidence: number | null): string {
  if (confidence === null) return 'N/A';
  return `${Math.round(confidence * 100)}%`;
}

/**
 * Formats a decision-model probability (0-1) as a 1-decimal percentage string
 * like "99.2%". Returns null when missing or invalid.
 */
export function formatDecisionModelPercent(
  probability: number | null | undefined
): string | null {
  if (
    typeof probability !== "number" ||
    !Number.isFinite(probability) ||
    probability < 0 ||
    probability > 1
  ) {
    return null;
  }
  return `${(probability * 100).toFixed(1)}%`;
}

/**
 * Formats a decision-model score for Discord embeds, appending a concise action
 * tag when the decision model actively changed the verdict (rescue / veto /
 * affiliate veto).
 */
export function formatDecisionModelScore(
  probability: number | null | undefined,
  action?: string | null,
  applied?: boolean | null
): string | null {
  const pct = formatDecisionModelPercent(probability);
  if (pct == null) {
    return null;
  }
  if (applied === false) {
    return pct;
  }
  const normalizedAction =
    typeof action === "string" ? action.toLowerCase() : null;
  if (normalizedAction === "rescue") {
    return `${pct} (rescue)`;
  }
  if (normalizedAction === "affiliate_suppression") {
    return `${pct} (affiliate veto)`;
  }
  if (normalizedAction === "veto") {
    return `${pct} (veto)`;
  }
  return pct;
}

export function formatTimeDifference(startDate: Date, endDate: Date): string {
  const diffMs = endDate.getTime() - startDate.getTime();
  const diffSeconds = Math.floor(diffMs / 1000);
  
  const days = Math.floor(diffSeconds / 86400);
  const hours = Math.floor((diffSeconds % 86400) / 3600);
  const minutes = Math.floor((diffSeconds % 3600) / 60);
  
  if (days > 0) {
    return `${days}d ${hours}h`;
  } else if (hours > 0) {
    return `${hours}h ${minutes}m`;
  } else if (minutes > 0) {
    return `${minutes}m`;
  } else {
    return `${diffSeconds}s`;
  }
}

export function formatHostProvider(provider: string | null): string {
  switch (provider) {
    case "forge":
      return "Forge";
    case "bunny":
      return "Bunny CDN";
    case "azurefd":
      return "Azure FD";
    case "azurestaticapps":
      return "Azure Static Web Apps";
    default:
      return provider != null && provider.length > 0 ? provider : "Provider";
  }
}

export function formatHostStatusIndicator(
  kind: string | null,
  provider: string | null
): { emoji: string; label: string } {
  const providerName = formatHostProvider(provider);

  if (kind === "suspended_confirmed") {
    return {
      emoji: EMOJI.HOST_SUSPENDED,
      label: `${providerName} suspended`,
    };
  }

  if (kind === "gone") {
    return {
      emoji: EMOJI.HOST_GONE,
      label: `${providerName} gone`,
    };
  }

  return {
    emoji: EMOJI.HOST_UNAVAILABLE,
    label: `${providerName} unavailable`,
  };
}

export function formatHostStatusReason(
  kind: string | null,
  reason: string | null
): string {
  if (kind !== "gone") {
    return "";
  }

  const label =
    reason === "http_404"
      ? "HTTP 404"
      : reason != null && reason.startsWith("http_")
        ? `HTTP ${reason.slice(5)}`
        : reason ?? "HTTP gone";

  return `${label}, ambiguous`;
}

export function formatUrl(url: string): { display: string, full: string } {
  try {
    const urlObj = new URL(url);
    return {
      display: urlObj.hostname,
      full: url
    };
  } catch {
    // If URL parsing fails, return the original
    return {
      display: url,
      full: url
    };
  }
}

/**
 * Returns a compact legend explaining what each signal emoji means
 */
export function getSignalLegend(): string {
  return [
    `${EMOJI.FULLSCREEN} Fullscreen`,
    `${EMOJI.KEYBOARD_LOCK} Keyboard Lock`,
    `${EMOJI.POINTER_LOCK} Pointer Lock`,
    `${EMOJI.THIRD_PARTY} 3rd Party Host`,
    `${EMOJI.IP_ADDRESS} IP Address`,
    `${EMOJI.PAGE_FROZEN} Page Frozen`,
    `${EMOJI.WORKER_BOMB} Worker Bomb`,
  ].join(' • ');
}