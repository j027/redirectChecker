import { getDomain } from "tldts";

export type TyposquatMutationType =
  | "substitution"
  | "transposition"
  | "omission"
  | "doubling"
  | "tld";

export interface TyposquatCandidate {
  domain: string;
  seed: string;
  mutation: TyposquatMutationType;
}

export type TyposquatDnsTier =
  | "tier1"
  | "tier2"
  | "defensive"
  | "unclassified"
  | "unresolved";

export interface TyposquatDnsClassification {
  tier: TyposquatDnsTier;
  matchReason: string | null;
  nsParents: string[];
  ips: string[];
}

/**
 * Curated US desktop-heavy brand seeds for offline typosquat discovery.
 * Includes both existing core brands (to catch missing variants) and major
 * consumer/enterprise brands not yet well represented in typosquats.json.
 */
export const DEFAULT_TYPOSQUAT_SEEDS: readonly string[] = [
  // Existing core
  "google.com",
  "gmail.com",
  "facebook.com",
  "youtube.com",
  "twitter.com",
  "reddit.com",
  "outlook.com",
  "hotmail.com",
  "amazon.com",
  "ebay.com",
  "paypal.com",
  // High-traffic US desktop portals, retail & utilities
  "yahoo.com",
  "aol.com",
  "msn.com",
  "bing.com",
  "walmart.com",
  "target.com",
  "costco.com",
  "homedepot.com",
  "lowes.com",
  "bestbuy.com",
  "netflix.com",
  "craigslist.org",
  "wikipedia.org",
  "linkedin.com",
  "instagram.com",
  "pinterest.com",
  "zillow.com",
  "indeed.com",
  "weather.com",
  "cnn.com",
  "foxnews.com",
  "nytimes.com",
  "espn.com",
  "usps.com",
  "ups.com",
  "fedex.com",
  "comcast.net",
  "xfinity.com",
  "verizon.com",
  "chase.com",
  "wellsfargo.com",
  "bankofamerica.com",
  "capitalone.com",
  "discover.com",
  "fidelity.com",
  "turbotax.com",
  "webmd.com",
  "mcafee.com",
  "norton.com",
  "microsoft.com",
  "apple.com",
  "icloud.com",
];

/**
 * Proven scam-producing zero-click monetization NS parents (from DB audit:
 * accounted for 116 of 118 historical typosquat scams = 98.3%).
 */
export const PROVEN_MONETIZATION_NS = new Set<string>([
  "torresdns.com",
  "abovedomains.com",
  "parklogic.com",
  "hastydns.com",
  "koaladns.com",
  "dnsowl.com",
  "dnsnuts.com",
  "brainydns.com",
  "domainmx.com",
  "magpiedns.com",
  "dingodns.com",
  "expiereddnsmanager.com",
  "redfoxdns.com",
  "dnsauthority.com",
]);

/**
 * Proven monetization A-record /24 prefixes (catches sister NS domains
 * operated by the same zero-click monetization fleets).
 */
export const PROVEN_MONETIZATION_IP_PREFIXES: readonly string[] = [
  "103.224.182.", // Above.com
  "162.4.84.", // ParkLogic / DNSAuthority
  "78.41.207.", // TorresDNS
  "23.92.212.", // TorresDNS / DomainMX
  "69.162.80.", // HastyDNS
  "208.115.249.", // KoalaDNS / BrainyDNS
  "74.63.219.", // DNSNuts
];

/**
 * Secondary parking/monetization NS parents worth tracking on watchlist
 * without auto-promoting into Tier 1.
 */
export const WATCHLIST_PARKING_NS = new Set<string>([
  "giantpanda.com",
  "parity.domains",
  "parkingcrew.net",
  "bodis.com",
  "voodoo.com",
  "dsredirection.com",
]);

/**
 * Known brand-defensive registrars, corporate DNS, or static non-rotating
 * parking providers that historically produced 0 scams.
 */
export const DEFENSIVE_OR_STATIC_NS = new Set<string>([
  "googledomains.com",
  "markmonitor.com",
  "cscdns.net",
  "cscdns.uk",
  "comlaude.net",
  "safenames.org",
  "cloudflare.com",
  "afternic.com",
  "domaincontrol.com",
  "sedoparking.com",
  "webmasters.com",
  "namebrightdns.com",
  "nsone.net",
  "ultradns.com",
  "ultradns.net",
  "ultradns.org",
  "ultradns.co.uk",
  "akam.net",
  "dynect.net",
  "azure-dns.com",
  "azure-dns.net",
  "azure-dns.org",
  "azure-dns.info",
]);

const QWERTY_ADJACENT: Record<string, string> = {
  a: "qwsz",
  b: "vghn",
  c: "xdfv",
  d: "erfcxs",
  e: "wsdr",
  f: "rtgvcd",
  g: "tyhbvf",
  h: "yujnbg",
  i: "ujko",
  j: "uikmnh",
  k: "iolmj",
  l: "opk",
  m: "njk",
  n: "bhjm",
  o: "iklp",
  p: "ol",
  q: "wa",
  r: "edft",
  s: "wedxza",
  t: "rfgy",
  u: "yhji",
  v: "cfgb",
  w: "qase",
  x: "zsdc",
  y: "tghu",
  z: "asx",
};

const VISUAL_DIGIT_SUBS: Record<string, string> = {
  o: "0",
  e: "3",
  l: "1",
};

export function normalizeSeedDomain(raw: string): string {
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/^www\./, "")
    .replace(/\.+$/, "");
  if (!cleaned) return "";
  return cleaned.includes(".") ? cleaned : `${cleaned}.com`;
}

export function normalizeNsParent(nsHost: string): string | null {
  const cleaned = nsHost.trim().toLowerCase().replace(/\.+$/, "");
  if (!cleaned) return null;
  const parsed = getDomain(cleaned);
  if (parsed) return parsed.toLowerCase();
  const parts = cleaned.split(".");
  return parts.length >= 2 ? parts.slice(-2).join(".") : cleaned;
}

export interface GenerateTyposOptions {
  /** Include visual digit swaps like o->0, e->3, l->1 on labels >= 5 chars. Default true. */
  includeDigitSwaps?: boolean;
  /** Include alternate TLD variants (.cm/.co/.com). Default true. */
  includeTldVariants?: boolean;
}

/**
 * Generates high-probability QWERTY typos for a single seed domain.
 */
export function generateTyposForDomain(
  rawSeed: string,
  options: GenerateTyposOptions = {}
): TyposquatCandidate[] {
  const seed = normalizeSeedDomain(rawSeed);
  if (!seed) return [];

  const dotIdx = seed.indexOf(".");
  if (dotIdx <= 0) return [];
  const label = seed.slice(0, dotIdx);
  const tld = seed.slice(dotIdx + 1);
  if (!/^[a-z0-9-]+$/.test(label) || !tld) return [];

  const includeDigitSwaps = options.includeDigitSwaps ?? true;
  const includeTldVariants = options.includeTldVariants ?? true;

  const seen = new Set<string>([seed]);
  const out: TyposquatCandidate[] = [];

  const push = (candidateLabel: string, candidateTld: string, mutation: TyposquatMutationType) => {
    if (!candidateLabel || candidateLabel.startsWith("-") || candidateLabel.endsWith("-")) {
      return;
    }
    const domain = `${candidateLabel}.${candidateTld}`;
    if (seen.has(domain)) return;
    seen.add(domain);
    out.push({ domain, seed, mutation });
  };

  // 1. Adjacent QWERTY substitutions (and common visual digit swaps on >=5-char labels)
  for (let i = 0; i < label.length; i++) {
    const ch = label[i]!;
    const neighbors = QWERTY_ADJACENT[ch] ?? "";
    for (const rep of neighbors) {
      push(label.slice(0, i) + rep + label.slice(i + 1), tld, "substitution");
    }
    if (includeDigitSwaps && label.length >= 5 && VISUAL_DIGIT_SUBS[ch]) {
      push(
        label.slice(0, i) + VISUAL_DIGIT_SUBS[ch] + label.slice(i + 1),
        tld,
        "substitution"
      );
    }
  }

  // 2. Adjacent character transpositions
  for (let i = 0; i < label.length - 1; i++) {
    if (label[i] === label[i + 1]) continue;
    const swapped =
      label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2);
    push(swapped, tld, "transposition");
  }

  // 3. Single-character omissions (guarded to labels >= 5 chars to avoid short-word collisions)
  if (label.length >= 5) {
    for (let i = 0; i < label.length; i++) {
      push(label.slice(0, i) + label.slice(i + 1), tld, "omission");
    }
  }

  // 4. Single-character doubling (guarded to labels >= 4 chars)
  if (label.length >= 4) {
    for (let i = 0; i < label.length; i++) {
      if (i > 0 && label[i] === label[i - 1]) continue;
      push(label.slice(0, i) + label[i] + label.slice(i), tld, "doubling");
    }
  }

  // 5. Common TLD typos
  if (includeTldVariants) {
    if (tld === "com") {
      push(label, "cm", "tld");
      push(label, "co", "tld");
    } else {
      push(label, "com", "tld");
      push(label, "cm", "tld");
    }
  }

  return out;
}

/**
 * Generates deduplicated typos across a list of seed domains, optionally
 * excluding any domains already present in typosquats.json.
 */
export function generateTyposForSeeds(
  seeds: readonly string[],
  existingDomains: Iterable<string> = [],
  options: GenerateTyposOptions = {}
): TyposquatCandidate[] {
  const excluded = new Set<string>();
  for (const d of existingDomains) {
    const norm = normalizeSeedDomain(d);
    if (norm) excluded.add(norm);
  }
  for (const s of seeds) {
    const norm = normalizeSeedDomain(s);
    if (norm) excluded.add(norm);
  }

  const out: TyposquatCandidate[] = [];
  for (const seed of seeds) {
    for (const candidate of generateTyposForDomain(seed, options)) {
      if (excluded.has(candidate.domain)) continue;
      excluded.add(candidate.domain);
      out.push(candidate);
    }
  }
  return out;
}

function isAwsRoute53Ns(nsParent: string): boolean {
  return /^awsdns-\d+\./.test(nsParent);
}

/**
 * Classifies a candidate domain based on its resolved NS and A records.
 */
export function classifyTyposquatDns(
  nsRecords: readonly string[],
  aRecords: readonly string[]
): TyposquatDnsClassification {
  const nsParents = [
    ...new Set(
      nsRecords
        .map(normalizeNsParent)
        .filter((v): v is string => v !== null)
    ),
  ].sort();
  const ips = [...new Set(aRecords.map((ip) => ip.trim()).filter(Boolean))];

  const defensiveNs = nsParents.find(
    (ns) => DEFENSIVE_OR_STATIC_NS.has(ns) || isAwsRoute53Ns(ns)
  );

  // Domains with no A record cannot serve web redirects/scams.
  if (ips.length === 0) {
    if (defensiveNs) {
      return {
        tier: "defensive",
        matchReason: `ns:${defensiveNs} (no A record)`,
        nsParents,
        ips,
      };
    }
    return {
      tier: "unresolved",
      matchReason: null,
      nsParents,
      ips,
    };
  }

  const tier1Ns = nsParents.find((ns) => PROVEN_MONETIZATION_NS.has(ns));
  if (tier1Ns) {
    return {
      tier: "tier1",
      matchReason: `ns:${tier1Ns}`,
      nsParents,
      ips,
    };
  }

  for (const ip of ips) {
    const prefix = PROVEN_MONETIZATION_IP_PREFIXES.find((p) => ip.startsWith(p));
    if (prefix) {
      return {
        tier: "tier1",
        matchReason: `ip:${prefix}0/24`,
        nsParents,
        ips,
      };
    }
  }

  const tier2Ns = nsParents.find((ns) => WATCHLIST_PARKING_NS.has(ns));
  if (tier2Ns) {
    return {
      tier: "tier2",
      matchReason: `ns:${tier2Ns}`,
      nsParents,
      ips,
    };
  }

  if (defensiveNs) {
    return {
      tier: "defensive",
      matchReason: `ns:${defensiveNs}`,
      nsParents,
      ips,
    };
  }

  return {
    tier: "unclassified",
    matchReason: null,
    nsParents,
    ips,
  };
}
