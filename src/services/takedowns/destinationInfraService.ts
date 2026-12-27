import { Resolver } from "node:dns/promises";
import { isIP } from "node:net";
import { parse as parseTldts } from "tldts";
import { fetch as undiciFetch, ProxyAgent } from "undici";
import { readConfig } from "../../config.js";
import pool from "../../dbPool.js";
import { isThirdPartyHostingHostname } from "../classification/signalService.js";
import { scamCampaignService } from "./scamCampaignService.js";
import { siblingDiscoveryService } from "./siblingDiscoveryService.js";

export type InfraSnapshotKind = "discovery" | "dns_down" | "manual";
export type InfraDnsStatus = "ok" | "nxdomain" | "nodata" | "error";
export type InfraRdapStatus =
  | "ok"
  | "not_found"
  | "skipped_platform"
  | "skipped_ip"
  | "rate_limited"
  | "unsupported_tld"
  | "error";

const IANA_RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json";
const RDAP_FALLBACK_BASE_URL = "https://rdap.org";
const RDAP_USER_AGENT = "redirectChecker/1.0";
const DNS_TIMEOUT_MS = 5_000;
const RDAP_TIMEOUT_MS = 10_000;
const RDAP_DEFAULT_SPACING_MS = 2_000;
const RDAP_MAX_RETRY_AFTER_MS = 15_000;
const IANA_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const CYMRU_CACHE_TTL_MS = 60 * 60 * 1000;
const CYMRU_CACHE_MAX_SIZE = 2_000;

const EDGE_SUFFIX_PROVIDERS: ReadonlyArray<{ suffix: string; provider: string }> = [
  { suffix: "azurefd.net", provider: "azure_front_door" },
  { suffix: "azurestaticapps.net", provider: "azure_static_apps" },
  { suffix: "cloudfront.net", provider: "cloudfront" },
  { suffix: "b-cdn.net", provider: "bunny" },
  { suffix: "on-forge.com", provider: "forge" },
  { suffix: "fastly.net", provider: "fastly" },
  { suffix: "fastlylb.net", provider: "fastly" },
  { suffix: "cdn.cloudflare.net", provider: "cloudflare" },
  { suffix: "cloudflare.net", provider: "cloudflare" },
];

const EDGE_NS_SUFFIX_PROVIDERS: ReadonlyArray<{ suffix: string; provider: string }> = [
  { suffix: "ns.cloudflare.com", provider: "cloudflare" },
];

// Only CDN/WAF-dedicated ASNs belong here so generic cloud VM ASNs (e.g. EC2/Azure)
// are not mislabeled as CDNs.
const CDN_ASN_PROVIDERS: Readonly<Record<number, string>> = {
  13335: "cloudflare",
  54113: "fastly",
  20940: "akamai",
  16625: "akamai",
  200325: "bunny",
  19551: "imperva",
  30148: "sucuri",
  15133: "edgio",
};

export function isCdnAsn(asn: number | null | undefined): boolean {
  return (
    asn != null &&
    Object.prototype.hasOwnProperty.call(CDN_ASN_PROVIDERS, asn)
  );
}

/**
 * Returns true only for globally routable public IPv4 addresses.
 * Rejects RFC 1918 private networks, loopback, link-local / cloud metadata,
 * CGNAT, multicast, reserved, and RFC 5737/2544 documentation/test blocks.
 */
export function isPublicIpv4(ip: string): boolean {
  if (isIP(ip) !== 4) {
    return false;
  }
  const parts = ip.split(".").map(Number);
  if (
    parts.length !== 4 ||
    parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)
  ) {
    return false;
  }
  const [a, b, c] = parts;
  if (a === 0) return false; // 0.0.0.0/8 ("this network")
  if (a === 10) return false; // 10.0.0.0/8 (RFC 1918)
  if (a === 100 && b >= 64 && b <= 127) return false; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return false; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return false; // 169.254.0.0/16 (link-local / metadata)
  if (a === 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12 (RFC 1918)
  if (a === 192 && b === 0 && c === 0) return false; // 192.0.0.0/24 (IETF protocol)
  if (a === 192 && b === 0 && c === 2) return false; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 88 && c === 99) return false; // 192.88.99.0/24 (6to4 relay)
  if (a === 192 && b === 168) return false; // 192.168.0.0/16 (RFC 1918)
  if (a === 198 && (b === 18 || b === 19)) return false; // 198.18.0.0/15 (benchmark)
  if (a === 198 && b === 51 && c === 100) return false; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return false; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  return true;
}

export interface OriginIpDiscoveryInput {
  destinationId: number;
  sourceUrl: string;
  primaryIp: string;
  asn: number | null;
  asOrg: string | null;
}

export interface DnsResolverLike {
  resolve4(hostname: string): Promise<string[]>;
  resolve6(hostname: string): Promise<string[]>;
  resolveCname(hostname: string): Promise<string[]>;
  resolveNs(hostname: string): Promise<string[]>;
  resolveTxt(hostname: string): Promise<string[][]>;
}

export interface DnsSnapshotResult {
  dnsStatus: InfraDnsStatus;
  ipv4s: string[];
  ipv6s: string[];
  cnames: string[];
  nameservers: string[];
  primaryIp: string | null;
  errorMessage: string | null;
}

export interface CymruAsnResult {
  asn: number | null;
  asOrg: string | null;
  countryCode: string | null;
  bgpPrefix: string | null;
}

export interface ParsedRdapInfo {
  registrar: string | null;
  registrarIanaId: string | null;
  domainCreatedAt: Date | null;
  domainUpdatedAt: Date | null;
  domainExpiresAt: Date | null;
  eppStatuses: string[];
  rdapNameservers: string[];
}

export interface RdapSnapshotResult extends ParsedRdapInfo {
  rdapStatus: InfraRdapStatus;
  rdapHttpStatus: number | null;
  rdapServer: string | null;
  errorMessage: string | null;
}

export interface DestinationInfraSnapshot extends DnsSnapshotResult, CymruAsnResult, RdapSnapshotResult {
  hostname: string;
  registrableDomain: string | null;
  isSharedPlatform: boolean;
  edgeProvider: string | null;
}

export type FetchLike = (
  input: string | URL,
  init?: RequestInit & { dispatcher?: unknown }
) => Promise<{
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  json(): Promise<unknown>;
  text(): Promise<string>;
}>;

export type QueryLike = (
  sql: string,
  params?: unknown[]
) => Promise<{ rows: Record<string, unknown>[]; rowCount?: number | null }>;

export interface DestinationInfraDeps {
  dnsResolver?: DnsResolverLike;
  fetchFn?: FetchLike;
  queryFn?: QueryLike;
  readConfigFn?: () => Promise<{ classifierProxy?: string }>;
  sleepFn?: (ms: number) => Promise<void>;
  nowFn?: () => number;
  rdapSpacingMs?: number;
  onOriginIpDiscoveredFn?: (input: OriginIpDiscoveryInput) => Promise<unknown>;
}

function defaultDnsResolver(): DnsResolverLike {
  const resolver = new Resolver();
  return {
    resolve4: (h) => resolver.resolve4(h),
    resolve6: (h) => resolver.resolve6(h),
    resolveCname: (h) => resolver.resolveCname(h),
    resolveNs: (h) => resolver.resolveNs(h),
    resolveTxt: (h) => resolver.resolveTxt(h),
  };
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<T>((_, reject) => {
      timer = globalThis.setTimeout(() => {
        const err = new Error(`${label} timed out after ${timeoutMs}ms`) as NodeJS.ErrnoException;
        err.code = "ETIMEOUT";
        reject(err);
      }, timeoutMs);
      timer.unref?.();
    }),
  ]).finally(() => {
    if (timer) {
      globalThis.clearTimeout(timer);
    }
  });
}

function getDnsErrorCode(error: unknown): string | null {
  if (error && typeof error === "object" && "code" in error) {
    const code = (error as { code?: unknown }).code;
    return typeof code === "string" ? code : null;
  }
  return null;
}

function uniqueSorted(values: string[]): string[] {
  return [...new Set(values.map((v) => v.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean))].sort();
}

function matchesSuffix(host: string, suffix: string): boolean {
  return host === suffix || host.endsWith(`.${suffix}`);
}

/**
 * Extracts a normalized lowercase hostname (without brackets or trailing dot)
 * from either a full URL or bare hostname string.
 */
export function normalizeHostname(input: string): string | null {
  const trimmed = input.trim();
  if (!trimmed) {
    return null;
  }

  let candidate = trimmed;
  if (trimmed.includes("://")) {
    try {
      candidate = new URL(trimmed).hostname;
    } catch {
      return null;
    }
  } else {
    candidate = trimmed.split("/")[0]?.split("?")[0]?.split("#")[0] ?? "";
  }

  const stripped = candidate
    .trim()
    .replace(/^\[(.*)\]$/, "$1")
    .replace(/\.$/, "")
    .toLowerCase();

  return stripped || null;
}

/**
 * Expands an IPv4 or IPv6 address into 32 lowercase hex nibbles (for IPv6)
 * so it can be reversed for Team Cymru `origin6.asn.cymru.com` lookups.
 */
export function expandIpv6ToNibbles(ip: string): string | null {
  if (isIP(ip) !== 6) {
    return null;
  }

  let normalized = ip.toLowerCase().split("%")[0] ?? ip.toLowerCase();
  // Convert trailing IPv4-mapped segment (e.g. ::ffff:192.0.2.1) into two hex hextets.
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const v4 = normalized.slice(lastColon + 1);
    if (isIP(v4) !== 4) {
      return null;
    }
    const octets = v4.split(".").map((n) => Number(n));
    const h1 = ((octets[0] << 8) | octets[1]).toString(16).padStart(4, "0");
    const h2 = ((octets[2] << 8) | octets[3]).toString(16).padStart(4, "0");
    normalized = `${normalized.slice(0, lastColon)}:${h1}:${h2}`;
  }

  const parts = normalized.split("::");
  if (parts.length > 2) {
    return null;
  }

  let hextets: string[];
  if (parts.length === 2) {
    const left = parts[0] ? parts[0].split(":") : [];
    const right = parts[1] ? parts[1].split(":") : [];
    const missing = 8 - left.length - right.length;
    if (missing < 0) {
      return null;
    }
    hextets = [...left, ...Array<string>(missing).fill("0"), ...right];
  } else {
    hextets = normalized.split(":");
  }

  if (hextets.length !== 8) {
    return null;
  }

  const expanded = hextets
    .map((h) => h.padStart(4, "0"))
    .join("");
  return /^[0-9a-f]{32}$/.test(expanded) ? expanded : null;
}

/**
 * Builds the Team Cymru DNS origin query name for an IPv4 or IPv6 address.
 */
export function buildCymruOriginQuery(ip: string): string | null {
  const family = isIP(ip);
  if (family === 4) {
    return `${ip.split(".").reverse().join(".")}.origin.asn.cymru.com`;
  }
  if (family === 6) {
    const nibbles = expandIpv6ToNibbles(ip);
    if (!nibbles) {
      return null;
    }
    return `${nibbles.split("").reverse().join(".")}.origin6.asn.cymru.com`;
  }
  return null;
}

/**
 * Parses a Team Cymru `origin.asn.cymru.com` TXT record:
 * `"<asn> | <prefix> | <cc> | <rir> | <allocated>"`.
 */
export function parseCymruOriginTxt(rawTxt: string): {
  asn: number | null;
  bgpPrefix: string | null;
  countryCode: string | null;
} {
  const parts = rawTxt.split("|").map((p) => p.trim());
  const firstAsnToken = parts[0]?.split(/\s+/)[0] ?? "";
  const asnNum = /^\d+$/.test(firstAsnToken) ? Number(firstAsnToken) : null;
  const bgpPrefix = parts[1] ? parts[1] : null;
  const countryCode = parts[2] ? parts[2].toUpperCase() : null;

  return {
    asn: asnNum != null && Number.isSafeInteger(asnNum) ? asnNum : null,
    bgpPrefix,
    countryCode,
  };
}

/**
 * Parses a Team Cymru `AS<asn>.asn.cymru.com` TXT record:
 * `"<asn> | <cc> | <rir> | <allocated> | <as_org>"`.
 */
export function parseCymruAsTxt(rawTxt: string): {
  asOrg: string | null;
  countryCode: string | null;
} {
  const parts = rawTxt.split("|").map((p) => p.trim());
  const countryCode = parts[1] ? parts[1].toUpperCase() : null;
  const asOrg = parts[4] ? parts[4] : null;
  return { asOrg, countryCode };
}

/**
 * Classifies known CDN/edge/platform fronts using hostname, CNAMEs,
 * nameservers, and CDN-specific ASNs.
 */
export function classifyEdgeProvider(input: {
  hostname: string;
  cnames?: string[];
  nameservers?: string[];
  asn?: number | null;
}): string | null {
  const hosts = [
    input.hostname.toLowerCase().replace(/\.$/, ""),
    ...(input.cnames ?? []).map((c) => c.toLowerCase().replace(/\.$/, "")),
  ];

  for (const host of hosts) {
    for (const entry of EDGE_SUFFIX_PROVIDERS) {
      if (matchesSuffix(host, entry.suffix)) {
        return entry.provider;
      }
    }
  }

  if (isCdnAsn(input.asn)) {
    return CDN_ASN_PROVIDERS[input.asn!];
  }

  // Only infer edge proxy from nameservers (e.g. ns.cloudflare.com) when we do
  // not have a live non-CDN origin ASN. When Cloudflare DNS is grey-clouded
  // (DNS-only) directly to a VPS IP, the origin is exposed rather than proxied.
  if (input.asn == null) {
    for (const ns of input.nameservers ?? []) {
      const cleanNs = ns.toLowerCase().replace(/\.$/, "");
      for (const entry of EDGE_NS_SUFFIX_PROVIDERS) {
        if (matchesSuffix(cleanNs, entry.suffix)) {
          return entry.provider;
        }
      }
    }
  }

  return null;
}

/**
 * Looks up the authoritative RDAP base URL for a TLD from an IANA bootstrap
 * JSON document (`https://data.iana.org/rdap/dns.json`).
 */
export function resolveRdapBaseUrlFromBootstrap(
  bootstrap: unknown,
  tld: string
): string | null {
  const target = tld.trim().toLowerCase().replace(/^\./, "");
  if (!target || bootstrap == null || typeof bootstrap !== "object") {
    return null;
  }

  const services = (bootstrap as { services?: unknown }).services;
  if (!Array.isArray(services)) {
    return null;
  }

  for (const service of services) {
    if (!Array.isArray(service) || service.length < 2) {
      continue;
    }
    const [tlds, urls] = service;
    if (!Array.isArray(tlds) || !Array.isArray(urls)) {
      continue;
    }
    if (!tlds.some((item) => typeof item === "string" && item.toLowerCase() === target)) {
      continue;
    }
    const httpsUrl = urls.find(
      (u): u is string => typeof u === "string" && u.startsWith("https://")
    );
    const anyUrl = httpsUrl ?? urls.find((u): u is string => typeof u === "string" && u.startsWith("http"));
    if (anyUrl) {
      return anyUrl.replace(/\/+$/, "");
    }
  }

  return null;
}

function parseIsoDate(value: unknown): Date | null {
  if (typeof value !== "string" || !value.trim()) {
    return null;
  }
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * Extracts registrar, IANA ID, lifecycle timestamps, EPP statuses, and
 * nameservers from an RDAP domain response JSON payload.
 */
export function parseRdapResponse(payload: unknown): ParsedRdapInfo {
  const empty: ParsedRdapInfo = {
    registrar: null,
    registrarIanaId: null,
    domainCreatedAt: null,
    domainUpdatedAt: null,
    domainExpiresAt: null,
    eppStatuses: [],
    rdapNameservers: [],
  };

  if (payload == null || typeof payload !== "object" || Array.isArray(payload)) {
    return empty;
  }

  const data = payload as Record<string, unknown>;

  let registrar: string | null = null;
  let registrarIanaId: string | null = null;
  if (Array.isArray(data.entities)) {
    for (const entity of data.entities) {
      if (entity == null || typeof entity !== "object") continue;
      const ent = entity as Record<string, unknown>;
      const roles = Array.isArray(ent.roles) ? ent.roles : [];
      if (!roles.some((r) => typeof r === "string" && r.toLowerCase() === "registrar")) {
        continue;
      }

      if (registrar == null && Array.isArray(ent.vcardArray) && Array.isArray(ent.vcardArray[1])) {
        const fnEntry = ent.vcardArray[1].find(
          (row): row is unknown[] =>
            Array.isArray(row) &&
            typeof row[0] === "string" &&
            row[0].toLowerCase() === "fn" &&
            typeof row[3] === "string"
        );
        if (fnEntry && typeof fnEntry[3] === "string" && fnEntry[3].trim()) {
          registrar = fnEntry[3].trim();
        }
      }

      if (registrarIanaId == null && Array.isArray(ent.publicIds)) {
        const ianaEntry = ent.publicIds.find(
          (pid): pid is { type?: unknown; identifier?: unknown } =>
            pid != null &&
            typeof pid === "object" &&
            typeof (pid as { type?: unknown }).type === "string" &&
            (pid as { type: string }).type.toLowerCase() === "iana registrar id"
        );
        if (ianaEntry && ianaEntry.identifier != null) {
          const val = String(ianaEntry.identifier).trim();
          if (val) registrarIanaId = val;
        }
      }
      if (registrarIanaId == null && (typeof ent.handle === "string" || typeof ent.handle === "number")) {
        const val = String(ent.handle).trim();
        if (val) registrarIanaId = val;
      }

      if (registrar != null) {
        break;
      }
    }
  }

  let domainCreatedAt: Date | null = null;
  let domainUpdatedAt: Date | null = null;
  let domainExpiresAt: Date | null = null;
  if (Array.isArray(data.events)) {
    for (const event of data.events) {
      if (event == null || typeof event !== "object") continue;
      const ev = event as Record<string, unknown>;
      const action = typeof ev.eventAction === "string" ? ev.eventAction.toLowerCase() : "";
      const date = parseIsoDate(ev.eventDate);
      if (!date) continue;

      if (action === "registration" && domainCreatedAt == null) {
        domainCreatedAt = date;
      } else if (action === "last changed" && domainUpdatedAt == null) {
        domainUpdatedAt = date;
      } else if (action === "expiration" && domainExpiresAt == null) {
        domainExpiresAt = date;
      }
    }
  }

  const eppStatuses = Array.isArray(data.status)
    ? uniqueSorted(data.status.filter((s): s is string => typeof s === "string"))
    : [];

  const rdapNameservers = Array.isArray(data.nameservers)
    ? uniqueSorted(
        data.nameservers
          .map((ns) =>
            ns != null && typeof ns === "object" && typeof (ns as { ldhName?: unknown }).ldhName === "string"
              ? (ns as { ldhName: string }).ldhName
              : ""
          )
          .filter(Boolean)
      )
    : [];

  return {
    registrar,
    registrarIanaId,
    domainCreatedAt,
    domainUpdatedAt,
    domainExpiresAt,
    eppStatuses,
    rdapNameservers,
  };
}

export function parseRetryAfterMs(
  headerValue: string | null,
  maxMs: number = RDAP_MAX_RETRY_AFTER_MS
): number | null {
  if (!headerValue) {
    return null;
  }
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.min(Number(trimmed) * 1000, maxMs);
  }
  const asDate = Date.parse(trimmed);
  if (!Number.isNaN(asDate)) {
    return Math.max(0, Math.min(asDate - Date.now(), maxMs));
  }
  return null;
}

function emptyRdap(
  rdapStatus: InfraRdapStatus,
  overrides: Partial<RdapSnapshotResult> = {}
): RdapSnapshotResult {
  return {
    rdapStatus,
    rdapHttpStatus: null,
    rdapServer: null,
    registrar: null,
    registrarIanaId: null,
    domainCreatedAt: null,
    domainUpdatedAt: null,
    domainExpiresAt: null,
    eppStatuses: [],
    rdapNameservers: [],
    errorMessage: null,
    ...overrides,
  };
}

export class DestinationInfraService {
  private readonly dns: DnsResolverLike;
  private readonly fetchFn: FetchLike;
  private readonly queryFn: QueryLike;
  private readonly readConfigFn: () => Promise<{ classifierProxy?: string }>;
  private readonly sleepFn: (ms: number) => Promise<void>;
  private readonly nowFn: () => number;
  private readonly rdapSpacingMs: number;
  private readonly onOriginIpDiscoveredFn: (
    input: OriginIpDiscoveryInput
  ) => Promise<unknown>;

  private ianaBootstrap: unknown = null;
  private ianaLoadedAt: number = 0;
  private proxyAgentUrl: string | null = null;
  private proxyAgent: ProxyAgent | null = null;
  private cymruOriginCache = new Map<string, { expiresAt: number; value: { asn: number | null; bgpPrefix: string | null; countryCode: string | null } }>();
  private cymruAsCache = new Map<number, { expiresAt: number; value: { asOrg: string | null; countryCode: string | null } }>();
  private lastRdapRequestByHost = new Map<string, number>();
  private rdapQueuesByHost = new Map<string, Promise<unknown>>();
  private inFlightCaptures = new Set<string>();

  constructor(deps: DestinationInfraDeps = {}) {
    this.dns = deps.dnsResolver ?? defaultDnsResolver();
    this.fetchFn = deps.fetchFn ?? ((input, init) => undiciFetch(input as string, init as any));
    this.queryFn =
      deps.queryFn ??
      (async (sql, params) => {
        const res = await pool.query(sql, params);
        return { rows: res.rows as Record<string, unknown>[], rowCount: res.rowCount };
      });
    this.readConfigFn = deps.readConfigFn ?? (() => readConfig());
    this.sleepFn =
      deps.sleepFn ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
    this.nowFn = deps.nowFn ?? (() => Date.now());
    this.rdapSpacingMs = deps.rdapSpacingMs ?? RDAP_DEFAULT_SPACING_MS;
    this.onOriginIpDiscoveredFn =
      deps.onOriginIpDiscoveredFn ??
      ((input) => siblingDiscoveryService.enqueueOriginIpCandidate(input));
  }

  /**
   * Prefers `classifierProxy` for RDAP and IANA bootstrap requests so outbound
   * monitoring stays off the home IP. Falls back cleanly to a direct fetch if
   * the proxy config is missing or unavailable.
   */
  private async getRdapDispatcher(): Promise<{ dispatcher?: unknown; viaProxy: boolean }> {
    try {
      const cfg = await this.readConfigFn();
      const rawProxy = typeof cfg?.classifierProxy === "string" ? cfg.classifierProxy.trim() : "";
      if (!rawProxy) {
        return { viaProxy: false };
      }
      if (this.proxyAgent == null || this.proxyAgentUrl !== rawProxy) {
        this.proxyAgent = new ProxyAgent(rawProxy);
        this.proxyAgentUrl = rawProxy;
      }
      return { dispatcher: this.proxyAgent, viaProxy: true };
    } catch (error) {
      console.warn(
        `[dest-infra] Could not load classifierProxy for RDAP, falling back to direct (${error instanceof Error ? error.message : String(error)})`
      );
      return { viaProxy: false };
    }
  }

  private async fetchRdapHttp(
    url: string,
    accept: string
  ): ReturnType<FetchLike> {
    const { dispatcher, viaProxy } = await this.getRdapDispatcher();
    const baseInit: RequestInit & { dispatcher?: unknown } = {
      headers: { "User-Agent": RDAP_USER_AGENT, Accept: accept },
      signal: AbortSignal.timeout(RDAP_TIMEOUT_MS),
    };

    if (!viaProxy) {
      return await this.fetchFn(url, baseInit);
    }

    try {
      return await this.fetchFn(url, { ...baseInit, dispatcher });
    } catch (proxyError) {
      console.warn(
        `[dest-infra] RDAP fetch via classifierProxy failed (${proxyError instanceof Error ? proxyError.message : String(proxyError)}); retrying direct`
      );
      return await this.fetchFn(url, {
        headers: { "User-Agent": RDAP_USER_AGENT, Accept: accept },
        signal: AbortSignal.timeout(RDAP_TIMEOUT_MS),
      });
    }
  }

  private setCacheBounded<K, V>(
    map: Map<K, { expiresAt: number; value: V }>,
    key: K,
    value: V,
    ttlMs: number
  ): void {
    if (map.size >= CYMRU_CACHE_MAX_SIZE) {
      const firstKey = map.keys().next().value;
      if (firstKey !== undefined) {
        map.delete(firstKey);
      }
    }
    map.set(key, { expiresAt: this.nowFn() + ttlMs, value });
  }

  async resolveHostDns(
    hostname: string,
    registrableDomain: string | null
  ): Promise<DnsSnapshotResult> {
    const family = isIP(hostname);
    if (family === 4) {
      return {
        dnsStatus: "ok",
        ipv4s: [hostname],
        ipv6s: [],
        cnames: [],
        nameservers: [],
        primaryIp: hostname,
        errorMessage: null,
      };
    }
    if (family === 6) {
      return {
        dnsStatus: "ok",
        ipv4s: [],
        ipv6s: [hostname],
        cnames: [],
        nameservers: [],
        primaryIp: hostname,
        errorMessage: null,
      };
    }

    const nsTarget = registrableDomain || hostname;
    const [v4Res, v6Res, cnameRes, nsRes] = await Promise.allSettled([
      withTimeout(this.dns.resolve4(hostname), DNS_TIMEOUT_MS, "resolve4"),
      withTimeout(this.dns.resolve6(hostname), DNS_TIMEOUT_MS, "resolve6"),
      withTimeout(this.dns.resolveCname(hostname), DNS_TIMEOUT_MS, "resolveCname"),
      withTimeout(this.dns.resolveNs(nsTarget), DNS_TIMEOUT_MS, "resolveNs"),
    ]);

    const ipv4s = v4Res.status === "fulfilled" ? uniqueSorted(v4Res.value) : [];
    const ipv6s = v6Res.status === "fulfilled" ? uniqueSorted(v6Res.value) : [];
    const cnames = cnameRes.status === "fulfilled" ? uniqueSorted(cnameRes.value) : [];
    const nameservers = nsRes.status === "fulfilled" ? uniqueSorted(nsRes.value) : [];
    const primaryIp = ipv4s[0] ?? ipv6s[0] ?? null;

    let dnsStatus: InfraDnsStatus;
    let errorMessage: string | null = null;

    if (ipv4s.length > 0 || ipv6s.length > 0 || cnames.length > 0) {
      dnsStatus = "ok";
    } else {
      const addressErrors = [v4Res, v6Res, cnameRes]
        .filter((r): r is PromiseRejectedResult => r.status === "rejected")
        .map((r) => ({
          code: getDnsErrorCode(r.reason),
          message: r.reason instanceof Error ? r.reason.message : String(r.reason),
        }));

      const hasNxdomain = addressErrors.some((e) => e.code === "ENOTFOUND");
      const hardError = addressErrors.find(
        (e) => e.code !== "ENODATA" && e.code !== "ENOTFOUND"
      );

      if (hasNxdomain && !hardError) {
        dnsStatus = "nxdomain";
      } else if (hardError) {
        dnsStatus = "error";
        errorMessage = hardError.message;
      } else {
        dnsStatus = "nodata";
      }
    }

    return {
      dnsStatus,
      ipv4s,
      ipv6s,
      cnames,
      nameservers,
      primaryIp,
      errorMessage,
    };
  }

  async lookupCymruAsn(ip: string | null): Promise<CymruAsnResult> {
    if (!ip) {
      return { asn: null, asOrg: null, countryCode: null, bgpPrefix: null };
    }

    const originQuery = buildCymruOriginQuery(ip);
    if (!originQuery) {
      return { asn: null, asOrg: null, countryCode: null, bgpPrefix: null };
    }

    const now = this.nowFn();
    let origin = this.cymruOriginCache.get(ip);
    if (!origin || origin.expiresAt <= now) {
      try {
        const records = await withTimeout(
          this.dns.resolveTxt(originQuery),
          DNS_TIMEOUT_MS,
          "cymru origin TXT"
        );
        const firstLine = records[0]?.join("") ?? "";
        const parsed = parseCymruOriginTxt(firstLine);
        this.setCacheBounded(this.cymruOriginCache, ip, parsed, CYMRU_CACHE_TTL_MS);
        origin = { expiresAt: now + CYMRU_CACHE_TTL_MS, value: parsed };
      } catch {
        return { asn: null, asOrg: null, countryCode: null, bgpPrefix: null };
      }
    }

    const { asn, bgpPrefix, countryCode } = origin.value;
    if (asn == null) {
      return { asn: null, asOrg: null, countryCode, bgpPrefix };
    }

    let asInfo = this.cymruAsCache.get(asn);
    if (!asInfo || asInfo.expiresAt <= now) {
      try {
        const records = await withTimeout(
          this.dns.resolveTxt(`AS${asn}.asn.cymru.com`),
          DNS_TIMEOUT_MS,
          "cymru AS TXT"
        );
        const firstLine = records[0]?.join("") ?? "";
        const parsed = parseCymruAsTxt(firstLine);
        this.setCacheBounded(this.cymruAsCache, asn, parsed, CYMRU_CACHE_TTL_MS);
        asInfo = { expiresAt: now + CYMRU_CACHE_TTL_MS, value: parsed };
      } catch {
        return { asn, asOrg: null, countryCode, bgpPrefix };
      }
    }

    return {
      asn,
      asOrg: asInfo.value.asOrg,
      countryCode: countryCode ?? asInfo.value.countryCode,
      bgpPrefix,
    };
  }

  private async getRdapBaseUrl(tld: string): Promise<{ baseUrl: string | null; usedFallback: boolean }> {
    const now = this.nowFn();
    if (this.ianaBootstrap == null || now - this.ianaLoadedAt >= IANA_CACHE_TTL_MS) {
      try {
        const res = await this.fetchRdapHttp(
          IANA_RDAP_BOOTSTRAP_URL,
          "application/json"
        );
        if (res.ok) {
          this.ianaBootstrap = await res.json();
          this.ianaLoadedAt = now;
        }
      } catch (error) {
        console.warn(
          `[dest-infra] Failed to load IANA RDAP bootstrap (${error instanceof Error ? error.message : String(error)})`
        );
      }
    }

    if (this.ianaBootstrap != null) {
      return {
        baseUrl: resolveRdapBaseUrlFromBootstrap(this.ianaBootstrap, tld),
        usedFallback: false,
      };
    }

    return { baseUrl: RDAP_FALLBACK_BASE_URL, usedFallback: true };
  }

  private scheduleRdapRequest<T>(hostKey: string, task: () => Promise<T>): Promise<T> {
    const previous = this.rdapQueuesByHost.get(hostKey) ?? Promise.resolve();
    const run = previous
      .catch(() => {})
      .then(async () => {
        const lastAt = this.lastRdapRequestByHost.get(hostKey) ?? 0;
        const waitMs = this.rdapSpacingMs - (this.nowFn() - lastAt);
        if (waitMs > 0) {
          await this.sleepFn(waitMs);
        }
        this.lastRdapRequestByHost.set(hostKey, this.nowFn());
        return await task();
      });

    this.rdapQueuesByHost.set(hostKey, run);
    void run.finally(() => {
      if (this.rdapQueuesByHost.get(hostKey) === run) {
        this.rdapQueuesByHost.delete(hostKey);
      }
    });
    return run;
  }

  async lookupRdap(
    hostname: string,
    registrableDomain: string | null,
    isSharedPlatform: boolean
  ): Promise<RdapSnapshotResult> {
    if (isIP(hostname) !== 0) {
      return emptyRdap("skipped_ip");
    }
    if (isSharedPlatform) {
      return emptyRdap("skipped_platform");
    }
    if (!registrableDomain) {
      return emptyRdap("unsupported_tld");
    }

    const tld = registrableDomain.split(".").pop()?.toLowerCase() ?? "";
    if (!tld) {
      return emptyRdap("unsupported_tld");
    }

    const { baseUrl } = await this.getRdapBaseUrl(tld);
    if (!baseUrl) {
      return emptyRdap("unsupported_tld");
    }

    let rdapHost = baseUrl;
    try {
      rdapHost = new URL(baseUrl).hostname.toLowerCase();
    } catch {
      // Keep baseUrl string as queue key fallback.
    }

    const requestUrl = `${baseUrl}/domain/${encodeURIComponent(registrableDomain)}`;

    return await this.scheduleRdapRequest(rdapHost, async () => {
      for (let attempt = 1; attempt <= 2; attempt++) {
        try {
          const response = await this.fetchRdapHttp(
            requestUrl,
            "application/rdap+json, application/json"
          );

          if (response.status === 404) {
            return emptyRdap("not_found", {
              rdapHttpStatus: 404,
              rdapServer: rdapHost,
            });
          }

          if (response.status === 429) {
            if (attempt === 1) {
              const retryMs =
                parseRetryAfterMs(response.headers.get("retry-after")) ??
                this.rdapSpacingMs;
              await this.sleepFn(retryMs);
              this.lastRdapRequestByHost.set(rdapHost, this.nowFn());
              continue;
            }
            return emptyRdap("rate_limited", {
              rdapHttpStatus: 429,
              rdapServer: rdapHost,
            });
          }

          if (!response.ok) {
            return emptyRdap("error", {
              rdapHttpStatus: response.status,
              rdapServer: rdapHost,
              errorMessage: `RDAP HTTP ${response.status}`,
            });
          }

          const payload = await response.json();
          const parsed = parseRdapResponse(payload);
          return {
            rdapStatus: "ok",
            rdapHttpStatus: response.status,
            rdapServer: rdapHost,
            ...parsed,
            errorMessage: null,
          };
        } catch (error) {
          return emptyRdap("error", {
            rdapServer: rdapHost,
            errorMessage: error instanceof Error ? error.message : String(error),
          });
        }
      }

      return emptyRdap("rate_limited", {
        rdapHttpStatus: 429,
        rdapServer: rdapHost,
      });
    });
  }

  /**
   * Performs DNS, Team Cymru ASN, and authoritative RDAP lookups without
   * writing to Postgres (useful for read-only smoke checks).
   */
  async inspectDestinationInfra(
    urlOrHostname: string
  ): Promise<DestinationInfraSnapshot | null> {
    const hostname = normalizeHostname(urlOrHostname);
    if (!hostname) {
      return null;
    }

    const isIpHost = isIP(hostname) !== 0;
    const isSharedPlatform = !isIpHost && isThirdPartyHostingHostname(hostname);
    const registrableDomain = isIpHost
      ? null
      : (parseTldts(hostname, { allowPrivateDomains: false }).domain ?? null);

    const [dnsResult, rdapResult] = await Promise.all([
      this.resolveHostDns(hostname, registrableDomain),
      this.lookupRdap(hostname, registrableDomain, isSharedPlatform),
    ]);

    const cymruResult = await this.lookupCymruAsn(dnsResult.primaryIp);
    const edgeProvider = classifyEdgeProvider({
      hostname,
      cnames: dnsResult.cnames,
      nameservers:
        dnsResult.nameservers.length > 0
          ? dnsResult.nameservers
          : rdapResult.rdapNameservers,
      asn: cymruResult.asn,
    });

    const combinedError =
      [dnsResult.errorMessage, rdapResult.errorMessage].filter(Boolean).join("; ") ||
      null;

    return {
      hostname,
      registrableDomain,
      isSharedPlatform,
      edgeProvider,
      ...dnsResult,
      ...cymruResult,
      ...rdapResult,
      errorMessage: combinedError,
    };
  }

  /**
   * Captures and stores one infrastructure snapshot for a scam destination.
   * Safe for fire-and-forget usage: never throws and skips if a snapshot of
   * the same kind already exists.
   */
  async captureSnapshotForDestination(
    redirectDestinationId: number,
    urlOrHostname: string,
    snapshotKind: InfraSnapshotKind
  ): Promise<DestinationInfraSnapshot | null> {
    const key = `${redirectDestinationId}:${snapshotKind}`;
    if (this.inFlightCaptures.has(key)) {
      return null;
    }

    this.inFlightCaptures.add(key);
    try {
      const existing = await this.queryFn(
        `SELECT 1 FROM destination_infra_snapshots
         WHERE redirect_destination_id = $1 AND snapshot_kind = $2`,
        [redirectDestinationId, snapshotKind]
      );
      if (existing.rows.length > 0) {
        return null;
      }

      const snapshot = await this.inspectDestinationInfra(urlOrHostname);
      if (!snapshot) {
        return null;
      }

      await this.queryFn(
        `INSERT INTO destination_infra_snapshots
           (redirect_destination_id, snapshot_kind, hostname, registrable_domain,
            is_shared_platform, edge_provider, dns_status, ipv4s, ipv6s, cnames,
            nameservers, primary_ip, asn, as_org, country_code, bgp_prefix,
            rdap_status, rdap_http_status, rdap_server, registrar,
            registrar_iana_id, domain_created_at, domain_updated_at,
            domain_expires_at, epp_statuses, rdap_nameservers, error_message)
         VALUES
           ($1, $2, $3, $4,
            $5, $6, $7, $8, $9, $10,
            $11, $12, $13, $14, $15, $16,
            $17, $18, $19, $20,
            $21, $22, $23,
            $24, $25, $26, $27)
         ON CONFLICT (redirect_destination_id, snapshot_kind) DO NOTHING`,
        [
          redirectDestinationId,
          snapshotKind,
          snapshot.hostname,
          snapshot.registrableDomain,
          snapshot.isSharedPlatform,
          snapshot.edgeProvider,
          snapshot.dnsStatus,
          snapshot.ipv4s,
          snapshot.ipv6s,
          snapshot.cnames,
          snapshot.nameservers,
          snapshot.primaryIp,
          snapshot.asn,
          snapshot.asOrg,
          snapshot.countryCode,
          snapshot.bgpPrefix,
          snapshot.rdapStatus,
          snapshot.rdapHttpStatus,
          snapshot.rdapServer,
          snapshot.registrar,
          snapshot.registrarIanaId,
          snapshot.domainCreatedAt,
          snapshot.domainUpdatedAt,
          snapshot.domainExpiresAt,
          snapshot.eppStatuses,
          snapshot.rdapNameservers,
          snapshot.errorMessage,
        ]
      );

      console.log(
        `[dest-infra] Captured ${snapshotKind} snapshot for ${snapshot.hostname} (dns=${snapshot.dnsStatus}, ip=${snapshot.primaryIp ?? "none"}, asn=${snapshot.asn ?? "none"}, edge=${snapshot.edgeProvider ?? "direct"}, rdap=${snapshot.rdapStatus}${snapshot.registrar ? `, registrar=${snapshot.registrar}` : ""})`
      );

      if (snapshotKind === "discovery") {
        const nsList =
          snapshot.nameservers.length > 0
            ? snapshot.nameservers
            : snapshot.rdapNameservers;
        if (nsList.length > 0) {
          void scamCampaignService.attachInfraSnapshot(
            redirectDestinationId,
            nsList
          );
        }

        if (
          isIP(snapshot.hostname) === 0 &&
          !snapshot.isSharedPlatform &&
          snapshot.edgeProvider == null &&
          snapshot.primaryIp != null &&
          isPublicIpv4(snapshot.primaryIp) &&
          !isCdnAsn(snapshot.asn)
        ) {
          void this.onOriginIpDiscoveredFn({
            destinationId: redirectDestinationId,
            sourceUrl: urlOrHostname,
            primaryIp: snapshot.primaryIp,
            asn: snapshot.asn,
            asOrg: snapshot.asOrg,
          });
        }
      }

      return snapshot;
    } catch (error) {
      console.error(
        `[dest-infra] Failed to capture ${snapshotKind} snapshot for dest ${redirectDestinationId} (${urlOrHostname}): ${error instanceof Error ? error.message : String(error)}`
      );
      return null;
    } finally {
      this.inFlightCaptures.delete(key);
    }
  }
}

export const destinationInfraService = new DestinationInfraService();
