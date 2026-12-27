import dns from "dns/promises";
import { isIP } from "node:net";
import type { PoolClient } from "pg";
import { parse as parseDomain } from "tldts";
import { fetch as undiciFetch, ProxyAgent } from "undici";
import {
  readConfig,
  resolveSiblingDiscoveryConfig,
  type Config,
} from "../../config.js";
import pool from "../../dbPool.js";
import {
  aiClassifierService,
  type ClassificationResult,
} from "../classification/aiClassifierService.js";
import { decisionModelService } from "../classification/decisionModelService.js";
import { decideScam } from "../classification/scamDecision.js";
import { logRedirectEvent } from "../logging/redirectEventLogger.js";
import { logScamReport } from "../logging/scamReportLogger.js";
import {
  classificationSummaryForReport,
  reportSite,
  type ReportOptions,
} from "../reporting/reportService.js";
import {
  destinationInfraService,
  isPublicIpv4,
} from "./destinationInfraService.js";
import {
  normalizeNanpPhone,
  scamCampaignService,
} from "./scamCampaignService.js";
import { initTakedownStatusForDestination } from "./takedownMonitorService.js";

const PRECHECK_TIMEOUT_MS = 10_000;
const MAX_TRANSIENT_ATTEMPTS = 2;
const MAX_EXTRACTED_HOSTS_PER_HTML = 1000;
const PRECHECK_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const CLICK_PARAM_KEYS = new Set([
  "bcid",
  "clickid",
  "click_id",
  "gclid",
  "fbclid",
  "msclkid",
  "ttclid",
  "lp_key",
  "lpkey",
  "key",
  "subid",
  "sub_id",
  "ts",
  "t",
  "cb",
  "rnd",
  "rand",
  "v",
  "_",
  "tid",
]);

const ANALYTICS_ID_REGEX =
  /^(?:G|GT|AW|DC)-[A-Z0-9]{4,}$|^UA-\d{4,}-\d+$|^GTM-[A-Z0-9]{4,}$/i;

export function getRegistrableTail(hostname: string): string {
  const cleaned = hostname.trim().toLowerCase().replace(/\.$/, "");
  const parsed = parseDomain(cleaned, { allowPrivateDomains: false });
  return parsed.domain ?? cleaned;
}

function extractHostStem(hostname: string): string | null {
  const parsed = parseDomain(hostname, { allowPrivateDomains: false });
  if (!parsed.domainWithoutSuffix) {
    return null;
  }
  const sub =
    parsed.subdomain && parsed.subdomain !== "www"
      ? parsed.subdomain.split(".")[0]
      : null;
  const label = (sub || parsed.domainWithoutSuffix).toLowerCase();
  const stem = label.replace(/[-_]?\d+$/, "");
  return stem.length >= 6 ? stem : null;
}

/**
 * Validates and normalizes a candidate sibling hostname from a script literal
 * using the ICANN Public Suffix List (`tldts`). Automatically rejects file
 * extensions, i18n keys, and IP addresses without hand-maintained word lists.
 */
export function isValidCandidateHostname(raw: string): string | null {
  const host = raw.trim().toLowerCase().replace(/\.$/, "");
  if (!host || host.length > 253 || !host.includes(".")) {
    return null;
  }
  if (/[\s/:?#@[\]]/.test(host)) {
    return null;
  }

  const labels = host.split(".");
  if (labels.length < 2 || labels.length > 6) {
    return null;
  }
  for (const label of labels) {
    if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) {
      return null;
    }
  }

  const parsed = parseDomain(host, { allowPrivateDomains: false });
  if (!parsed.isIcann || parsed.isIp || !parsed.domain || parsed.hostname !== host) {
    return null;
  }

  return host;
}

/**
 * Swaps the hostname on a confirmed scam URL while stripping single-use click
 * or session tracking parameters.
 */
export function buildSiblingCandidateUrl(
  sourceUrl: string,
  siblingHostname: string
): string | null {
  const normalizedHost = isValidCandidateHostname(siblingHostname);
  if (!normalizedHost) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(sourceUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }

  parsed.hostname = normalizedHost;
  parsed.hash = "";

  const keysToDelete: string[] = [];
  for (const key of parsed.searchParams.keys()) {
    if (CLICK_PARAM_KEYS.has(key.toLowerCase())) {
      keysToDelete.push(key);
    }
  }
  for (const key of keysToDelete) {
    parsed.searchParams.delete(key);
  }

  return parsed.toString();
}

/**
 * Builds an HTTP bare-IP probe URL from a confirmed scam URL and its exposed
 * non-CDN origin IPv4 address, stripping single-use click tracking params.
 * Always uses `http:` because bare-IP HTTPS almost always fails SNI validation.
 */
export function buildOriginIpCandidateUrl(
  sourceUrl: string,
  primaryIp: string
): string | null {
  const ip = primaryIp.trim();
  if (!isPublicIpv4(ip)) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(sourceUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return null;
  }

  parsed.protocol = "http:";
  parsed.hostname = ip;
  parsed.port = "";
  parsed.hash = "";

  const keysToDelete: string[] = [];
  for (const key of parsed.searchParams.keys()) {
    if (CLICK_PARAM_KEYS.has(key.toLowerCase())) {
      keysToDelete.push(key);
    }
  }
  for (const key of keysToDelete) {
    parsed.searchParams.delete(key);
  }

  return parsed.toString();
}

export interface ExtractSiblingOptions {
  maxCandidates?: number;
  isWhitelisted?: (url: string) => boolean;
}

interface CandidateCollection {
  hosts: string[];
  analyticsOrPhoneRatio: number;
}

function isCrossDomainUrlValue(hostKey: string, rawValue: string): boolean {
  const trimmed = rawValue.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    return false;
  }
  try {
    const valHost = new URL(trimmed).hostname.toLowerCase().replace(/\.$/, "");
    return getRegistrableTail(valHost) !== getRegistrableTail(hostKey);
  } catch {
    return false;
  }
}

function extractCollectionsFromScript(scriptBody: string): CandidateCollection[] {
  const collections: CandidateCollection[] = [];

  // 1. Flat JS object literals mapping hostnames -> values (e.g. GA4/GTM/phone/config maps)
  for (const objMatch of scriptBody.matchAll(/\{[^{}]{20,100000}\}/g)) {
    const block = objMatch[0];
    const hosts = new Set<string>();
    let analyticsOrPhoneCount = 0;
    let crossDomainUrlCount = 0;
    let totalEntries = 0;

    for (const pair of block.matchAll(
      /["']([^"'\r\n]{4,253})["']\s*:\s*["']([^"'\r\n]{0,200})["']/g
    )) {
      const valid = isValidCandidateHostname(pair[1]);
      if (!valid) continue;
      const val = pair[2].trim();
      hosts.add(valid);
      totalEntries++;
      if (ANALYTICS_ID_REGEX.test(val) || normalizeNanpPhone(val) != null) {
        analyticsOrPhoneCount++;
      } else if (isCrossDomainUrlValue(valid, val)) {
        crossDomainUrlCount++;
      }
    }

    // Structurally skip external redirect maps (e.g. webmail/provider lookup tables)
    if (totalEntries > 0 && crossDomainUrlCount / totalEntries >= 0.5) {
      continue;
    }

    if (hosts.size >= 2) {
      collections.push({
        hosts: [...hosts],
        analyticsOrPhoneRatio:
          totalEntries > 0 ? analyticsOrPhoneCount / totalEntries : 0,
      });
    }
  }

  // 2. Flat JS string arrays of hostnames
  for (const arrMatch of scriptBody.matchAll(/\[[^\[\]]{10,50000}\]/g)) {
    const block = arrMatch[0];
    const hosts = new Set<string>();
    for (const item of block.matchAll(/["']([^"'\r\n]{4,253})["']/g)) {
      const valid = isValidCandidateHostname(item[1]);
      if (valid) {
        hosts.add(valid);
      }
    }
    if (hosts.size >= 2) {
      collections.push({ hosts: [...hosts], analyticsOrPhoneRatio: 0 });
    }
  }

  // 3. switch (location.hostname) { case "host.tld": ... }
  if (/\bswitch\s*\([^)]*location\s*\.\s*host(?:name)?/i.test(scriptBody)) {
    const hosts = new Set<string>();
    for (const caseMatch of scriptBody.matchAll(
      /\bcase\s+["']([^"'\r\n]{4,253})["']\s*:/g
    )) {
      const valid = isValidCandidateHostname(caseMatch[1]);
      if (valid) {
        hosts.add(valid);
      }
    }
    if (hosts.size >= 2) {
      collections.push({ hosts: [...hosts], analyticsOrPhoneRatio: 0 });
    }
  }

  return collections;
}

/**
 * Extracts sibling hostnames embedded in inline `<script>` hostname maps,
 * arrays, or `switch(location.hostname)` blocks on a confirmed scam page.
 *
 * Anti-false-positive anchor rules: a candidate collection is accepted ONLY if:
 *  - Primary anchor: the current scam's own hostname or registrable domain
 *    appears in the collection; OR
 *  - Secondary anchor: the `<script>` references `location.hostname` /
 *    `location.host` AND the collection has >= 3 valid ICANN hostnames where
 *    either >= 60% map to analytics IDs / phone numbers, OR >= 2 share a
 *    non-trivial hostname stem with the current scam host.
 */
export function extractSiblingHostsFromHtml(
  html: string,
  currentUrl: string,
  options: ExtractSiblingOptions = {}
): string[] {
  if (!html) {
    return [];
  }

  let currentHost: string;
  try {
    currentHost = new URL(currentUrl).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return [];
  }
  if (!currentHost || !currentHost.includes(".")) {
    return [];
  }

  const currentBase = getRegistrableTail(currentHost);
  const currentStem = extractHostStem(currentHost);
  const maxCandidates = options.maxCandidates ?? MAX_EXTRACTED_HOSTS_PER_HTML;
  const isWhitelisted = options.isWhitelisted ?? (() => false);

  const siblings = new Set<string>();

  for (const scriptMatch of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
    const scriptBody = scriptMatch[1];
    if (!scriptBody || scriptBody.trim().length < 20) {
      continue;
    }

    const inspectsLocationHost = /\blocation\s*\.\s*host(?:name)?\b/i.test(
      scriptBody
    );
    const collections = extractCollectionsFromScript(scriptBody);

    for (const col of collections) {
      const hasPrimaryAnchor =
        col.hosts.includes(currentHost) || col.hosts.includes(currentBase);

      let hasSecondaryAnchor = false;
      if (!hasPrimaryAnchor && inspectsLocationHost && col.hosts.length >= 3) {
        const sharedStemCount = currentStem
          ? col.hosts.filter((h) => extractHostStem(h) === currentStem).length
          : 0;
        hasSecondaryAnchor =
          col.analyticsOrPhoneRatio >= 0.6 || sharedStemCount >= 2;
      }

      if (!hasPrimaryAnchor && !hasSecondaryAnchor) {
        continue;
      }

      for (const host of col.hosts) {
        if (host === currentHost || host === currentBase) {
          continue;
        }
        if (isWhitelisted(`https://${host}/`)) {
          continue;
        }
        siblings.add(host);
        if (siblings.size >= maxCandidates) {
          return [...siblings];
        }
      }
    }
  }

  return [...siblings];
}

export type QueryLike = (
  sql: string,
  params?: unknown[]
) => Promise<{ rows: Record<string, unknown>[]; rowCount?: number | null }>;

export interface ClientLike {
  query: QueryLike;
  release(): void;
}

export type FetchLike = (
  input: string | URL,
  init?: RequestInit & { dispatcher?: unknown }
) => Promise<{
  ok: boolean;
  status: number;
  headers: { get(name: string): string | null };
  body?: { cancel?: () => Promise<void> } | null;
}>;

export interface SiblingDiscoveryServiceDeps {
  queryFn?: QueryLike;
  connectFn?: () => Promise<ClientLike>;
  readConfigFn?: () => Promise<Partial<Config>>;
  dnsResolveFn?: (hostname: string) => Promise<boolean>;
  fetchFn?: FetchLike;
  isWhitelistedFn?: (url: string) => boolean;
  classifyUrlFn?: (url: string) => Promise<ClassificationResult | null>;
  reportSiteFn?: (
    site: string,
    redirect: string,
    screenshot: Buffer | null,
    html: string | null,
    options?: ReportOptions
  ) => Promise<void>;
  initTakedownFn?: (
    redirectDestinationId: number,
    isScam: boolean,
    client: PoolClient
  ) => Promise<void>;
  logScamReportFn?: (url: string, source: "redirect" | "ad") => Promise<void>;
  logRedirectEventFn?: typeof logRedirectEvent;
  updateDecisionSummaryFn?: (
    redirectDestinationId: number,
    result: ClassificationResult["decisionModel"] | null
  ) => Promise<void>;
  captureInfraFn?: (
    redirectDestinationId: number,
    url: string,
    kind: "discovery"
  ) => Promise<unknown>;
  recordCampaignFn?: (input: {
    redirectDestinationId: number;
    url: string;
    html: string;
    screenshot: Buffer | null;
    visibleText?: string;
    telHrefs?: string[];
  }) => Promise<unknown>;
}

export type SiblingCandidateKind = "dom_sibling" | "origin_ip";

export interface EnqueueSiblingInput {
  redirectId: number;
  destinationId: number;
  url: string;
  html: string;
  /** Recursive discovery depth (1 = primary redirect scam, >1 = promoted sibling). Defaults to 1. */
  depth?: number;
}

export interface EnqueueOriginIpInput {
  destinationId: number;
  sourceUrl: string;
  primaryIp: string;
  asn?: number | null;
  asOrg?: string | null;
}

export type DrainOutcome =
  | { action: "disabled" | "busy" | "empty" | "daily_check_cap" | "daily_promotion_cap" }
  | {
      action:
        | "already_known"
        | "skipped"
        | "dead"
        | "retry_later"
        | "clean"
        | "failed"
        | "promoted";
      hostname: string;
      detail?: string;
      destinationId?: number;
    };

async function defaultDnsResolve(hostname: string): Promise<boolean> {
  try {
    const v4 = await dns.resolve4(hostname);
    if (v4.length > 0) return true;
  } catch {
    // Fall through to AAAA
  }
  try {
    const v6 = await dns.resolve6(hostname);
    return v6.length > 0;
  } catch {
    return false;
  }
}

export class SiblingDiscoveryService {
  private readonly queryFn: QueryLike;
  private readonly connectFn: () => Promise<ClientLike>;
  private readonly readConfigFn: () => Promise<Partial<Config>>;
  private readonly dnsResolveFn: (hostname: string) => Promise<boolean>;
  private readonly fetchFn: FetchLike;
  private readonly isWhitelistedFn: (url: string) => boolean;
  private readonly classifyUrlFn: (
    url: string
  ) => Promise<ClassificationResult | null>;
  private readonly reportSiteFn: (
    site: string,
    redirect: string,
    screenshot: Buffer | null,
    html: string | null,
    options?: ReportOptions
  ) => Promise<void>;
  private readonly initTakedownFn: (
    redirectDestinationId: number,
    isScam: boolean,
    client: PoolClient
  ) => Promise<void>;
  private readonly logScamReportFn: (
    url: string,
    source: "redirect" | "ad"
  ) => Promise<void>;
  private readonly logRedirectEventFn: typeof logRedirectEvent;
  private readonly updateDecisionSummaryFn: (
    redirectDestinationId: number,
    result: ClassificationResult["decisionModel"] | null
  ) => Promise<void>;
  private readonly captureInfraFn: (
    redirectDestinationId: number,
    url: string,
    kind: "discovery"
  ) => Promise<unknown>;
  private readonly recordCampaignFn: (input: {
    redirectDestinationId: number;
    url: string;
    html: string;
    screenshot: Buffer | null;
    visibleText?: string;
    telHrefs?: string[];
  }) => Promise<unknown>;

  private draining = false;

  constructor(deps: SiblingDiscoveryServiceDeps = {}) {
    this.queryFn =
      deps.queryFn ??
      (async (sql, params) => {
        const res = await pool.query(sql, params);
        return {
          rows: res.rows as Record<string, unknown>[],
          rowCount: res.rowCount,
        };
      });
    this.connectFn =
      deps.connectFn ??
      (async () => (await pool.connect()) as unknown as ClientLike);
    this.readConfigFn = deps.readConfigFn ?? (() => readConfig());
    this.dnsResolveFn = deps.dnsResolveFn ?? defaultDnsResolve;
    this.fetchFn =
      deps.fetchFn ?? ((input, init) => undiciFetch(input as string, init as any));
    this.isWhitelistedFn =
      deps.isWhitelistedFn ?? ((url) => aiClassifierService.isWhitelisted(url));
    this.classifyUrlFn =
      deps.classifyUrlFn ?? ((url) => aiClassifierService.classifyUrl(url));
    this.reportSiteFn = deps.reportSiteFn ?? reportSite;
    this.initTakedownFn = deps.initTakedownFn ?? initTakedownStatusForDestination;
    this.logScamReportFn = deps.logScamReportFn ?? logScamReport;
    this.logRedirectEventFn = deps.logRedirectEventFn ?? logRedirectEvent;
    this.updateDecisionSummaryFn =
      deps.updateDecisionSummaryFn ??
      ((id, res) =>
        decisionModelService.updateRedirectDestinationSummary(id, res ?? null));
    this.captureInfraFn =
      deps.captureInfraFn ??
      ((id, url, kind) =>
        destinationInfraService.captureSnapshotForDestination(id, url, kind));
    this.recordCampaignFn =
      deps.recordCampaignFn ??
      ((input) => scamCampaignService.recordScamFingerprintAndCluster(input));
  }

  /**
   * Harvests sibling hostnames from a confirmed scam page (primary redirect or
   * promoted sibling up to `maxDepth`) and inserts unknown ones into
   * `sibling_domain_candidates`. Never throws.
   */
  async enqueueFromScamHtml(input: EnqueueSiblingInput): Promise<number> {
    try {
      const config = await this.readConfigFn();
      const settings = resolveSiblingDiscoveryConfig(config.siblingDiscovery);
      if (!settings.enabled) {
        return 0;
      }

      const depth =
        typeof input.depth === "number" &&
        Number.isFinite(input.depth) &&
        input.depth >= 1
          ? Math.floor(input.depth)
          : 1;
      if (depth > settings.maxDepth) {
        return 0;
      }

      const sourceHostname = new URL(input.url).hostname
        .toLowerCase()
        .replace(/\.$/, "");
      const siblingHosts = extractSiblingHostsFromHtml(input.html, input.url, {
        maxCandidates: Math.max(
          MAX_EXTRACTED_HOSTS_PER_HTML,
          settings.maxCandidatesPerScam
        ),
        isWhitelisted: this.isWhitelistedFn,
      });

      if (siblingHosts.length === 0) {
        return 0;
      }

      const pendingRes = await this.queryFn(
        `SELECT COUNT(*)::int AS pending_count
         FROM sibling_domain_candidates
         WHERE status = 'pending'`
      );
      const pendingCount = Number(pendingRes.rows[0]?.pending_count ?? 0);
      const remainingQueueSlots = Math.max(
        0,
        settings.maxPendingQueue - pendingCount
      );
      if (remainingQueueSlots === 0) {
        console.log(
          `[sibling-discovery] Pending queue at cap (${pendingCount}/${settings.maxPendingQueue}); skipping enqueue from dest=${input.destinationId}`
        );
        return 0;
      }

      const knownRes = await this.queryFn(
        `SELECT LOWER(hostname) AS hostname
         FROM redirect_destinations
         WHERE LOWER(hostname) = ANY($1::text[])`,
        [siblingHosts]
      );
      const knownSet = new Set(
        knownRes.rows.map((r) => String(r.hostname ?? "").toLowerCase())
      );

      const existingCandidatesRes = await this.queryFn(
        `SELECT LOWER(hostname) AS hostname
         FROM sibling_domain_candidates
         WHERE LOWER(hostname) = ANY($1::text[])`,
        [siblingHosts]
      );
      for (const r of existingCandidatesRes.rows) {
        knownSet.add(String(r.hostname ?? "").toLowerCase());
      }

      const insertLimit = Math.min(
        settings.maxCandidatesPerScam,
        remainingQueueSlots
      );

      let enqueued = 0;
      for (const host of siblingHosts) {
        if (enqueued >= insertLimit) {
          break;
        }
        if (knownSet.has(host)) {
          continue;
        }
        const candidateUrl = buildSiblingCandidateUrl(input.url, host);
        if (!candidateUrl) {
          continue;
        }
        const res = await this.queryFn(
          `INSERT INTO sibling_domain_candidates
             (hostname, candidate_url, source_redirect_id, source_destination_id, source_hostname, candidate_kind, depth)
           VALUES ($1, $2, $3, $4, $5, 'dom_sibling', $6)
           ON CONFLICT (hostname) DO NOTHING`,
          [
            host,
            candidateUrl,
            input.redirectId,
            input.destinationId,
            sourceHostname,
            depth,
          ]
        );
        if ((res.rowCount ?? 0) > 0) {
          enqueued++;
        }
      }

      if (enqueued > 0) {
        console.log(
          `[sibling-discovery] Enqueued ${enqueued} sibling candidate(s) from dest=${input.destinationId} (${sourceHostname}, depth=${depth})`
        );
      }
      return enqueued;
    } catch (error) {
      console.error(
        `[sibling-discovery] Failed to enqueue siblings for dest ${input.destinationId}: ${error instanceof Error ? error.message : String(error)}`
      );
      return 0;
    }
  }

  /**
   * Enqueues an exposed non-CDN origin IPv4 address for direct HTTP probing
   * through the same throttled verification queue. Never throws.
   */
  async enqueueOriginIpCandidate(
    input: EnqueueOriginIpInput
  ): Promise<boolean> {
    try {
      const config = await this.readConfigFn();
      const settings = resolveSiblingDiscoveryConfig(config.siblingDiscovery);
      if (!settings.enabled || !settings.probeOriginIp) {
        return false;
      }

      const ip = input.primaryIp.trim();
      if (!isPublicIpv4(ip)) {
        return false;
      }

      const pendingRes = await this.queryFn(
        `SELECT COUNT(*)::int AS pending_count
         FROM sibling_domain_candidates
         WHERE status = 'pending'`
      );
      const pendingCount = Number(pendingRes.rows[0]?.pending_count ?? 0);
      if (pendingCount >= settings.maxPendingQueue) {
        console.log(
          `[sibling-discovery] Pending queue at cap (${pendingCount}/${settings.maxPendingQueue}); skipping origin IP ${ip}`
        );
        return false;
      }

      const destRes = await this.queryFn(
        `SELECT redirect_id, destination_url, hostname, is_scam
         FROM redirect_destinations
         WHERE id = $1
         LIMIT 1`,
        [input.destinationId]
      );
      const destRow = destRes.rows[0];
      if (!destRow || destRow.is_scam !== true) {
        return false;
      }

      const sourceRedirectId = Number(destRow.redirect_id);
      const sourceHostname = String(destRow.hostname ?? "").toLowerCase();
      const effectiveSourceUrl = input.sourceUrl.includes("://")
        ? input.sourceUrl
        : String(destRow.destination_url ?? "");
      const candidateUrl = buildOriginIpCandidateUrl(effectiveSourceUrl, ip);
      if (!candidateUrl || this.isWhitelistedFn(candidateUrl)) {
        return false;
      }

      const knownRes = await this.queryFn(
        `SELECT 1 FROM redirect_destinations WHERE LOWER(hostname) = LOWER($1) LIMIT 1`,
        [ip]
      );
      if (knownRes.rows.length > 0) {
        return false;
      }

      const insertRes = await this.queryFn(
        `INSERT INTO sibling_domain_candidates
           (hostname, candidate_url, source_redirect_id, source_destination_id, source_hostname, candidate_kind, depth)
         VALUES ($1, $2, $3, $4, $5, 'origin_ip', 1)
         ON CONFLICT (hostname) DO NOTHING`,
        [
          ip,
          candidateUrl,
          sourceRedirectId,
          input.destinationId,
          sourceHostname || ip,
        ]
      );

      if ((insertRes.rowCount ?? 0) > 0) {
        const asnNote = input.asn != null ? `, AS${input.asn}` : "";
        console.log(
          `[sibling-discovery] Enqueued origin IP candidate ${ip} from dest=${input.destinationId} (${sourceHostname}${asnNote})`
        );
        return true;
      }
      return false;
    } catch (error) {
      console.error(
        `[sibling-discovery] Failed to enqueue origin IP ${input.primaryIp} for dest ${input.destinationId}: ${error instanceof Error ? error.message : String(error)}`
      );
      return false;
    }
  }

  private async markCandidate(
    id: number,
    status: string,
    detail: string,
    attempts: number,
    promotedDestinationId: number | null = null
  ): Promise<void> {
    await this.queryFn(
      `UPDATE sibling_domain_candidates
       SET status = $2,
           status_detail = $3,
           attempts = $4,
           promoted_destination_id = COALESCE($5, promoted_destination_id),
           checked_at = CURRENT_TIMESTAMP
       WHERE id = $1`,
      [id, status, detail, attempts, promotedDestinationId]
    );
  }

  private async precheckHttp(
    candidateUrl: string,
    hostname: string,
    proxyUrl?: string
  ): Promise<
    | { ok: true; effectiveUrl: string }
    | { ok: false; transient: boolean; detail: string }
  > {
    const dispatcher = proxyUrl ? new ProxyAgent(proxyUrl) : undefined;
    try {
      const response = await this.fetchFn(candidateUrl, {
        method: "GET",
        redirect: "manual",
        headers: {
          "user-agent": PRECHECK_USER_AGENT,
          accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        },
        dispatcher,
        signal: AbortSignal.timeout(PRECHECK_TIMEOUT_MS),
      });

      // Avoid buffering full bodies during lightweight pre-flight.
      try {
        await response.body?.cancel?.();
      } catch {
        // Ignore stream cancel errors.
      }

      if (response.status >= 200 && response.status < 300) {
        return { ok: true, effectiveUrl: candidateUrl };
      }

      if (response.status >= 300 && response.status < 400) {
        const location = response.headers.get("location");
        if (location) {
          try {
            const target = new URL(location, candidateUrl);
            const targetHost = target.hostname.toLowerCase().replace(/\.$/, "");
            if (
              !this.isWhitelistedFn(target.toString()) &&
              getRegistrableTail(targetHost) === getRegistrableTail(hostname)
            ) {
              return { ok: true, effectiveUrl: target.toString() };
            }
          } catch {
            // Fall through to dead redirect
          }
        }
        return {
          ok: false,
          transient: false,
          detail: `http_redirect_${response.status}`,
        };
      }

      if (response.status === 429 || response.status >= 500) {
        return {
          ok: false,
          transient: true,
          detail: `http_${response.status}`,
        };
      }

      return {
        ok: false,
        transient: false,
        detail: `http_${response.status}`,
      };
    } catch (error) {
      return {
        ok: false,
        transient: true,
        detail: `http_error:${error instanceof Error ? error.message.slice(0, 80) : String(error).slice(0, 80)}`,
      };
    } finally {
      if (dispatcher) {
        await dispatcher.close().catch(() => {});
      }
    }
  }

  /**
   * Drains at most 1 pending candidate from `sibling_domain_candidates`,
   * enforcing rolling 24h caps, DNS + HTTP pre-checks, and full Playwright
   * verification before promoting confirmed scams into `redirect_destinations`.
   */
  async drainNextCandidate(): Promise<DrainOutcome> {
    if (this.draining) {
      return { action: "busy" };
    }
    this.draining = true;

    try {
      const config = await this.readConfigFn();
      const settings = resolveSiblingDiscoveryConfig(config.siblingDiscovery);
      if (!settings.enabled) {
        return { action: "disabled" };
      }

      // Enforce rolling 24-hour check & promotion caps
      const capRes = await this.queryFn(
        `SELECT
           COUNT(*) FILTER (WHERE checked_at > NOW() - INTERVAL '24 hours')::int AS checks_24h,
           COUNT(*) FILTER (WHERE status = 'scam' AND checked_at > NOW() - INTERVAL '24 hours')::int AS promotions_24h
         FROM sibling_domain_candidates`
      );
      const checks24h = Number(capRes.rows[0]?.checks_24h ?? 0);
      const promotions24h = Number(capRes.rows[0]?.promotions_24h ?? 0);

      if (promotions24h >= settings.maxPromotionsPerDay) {
        return { action: "daily_promotion_cap" };
      }
      if (checks24h >= settings.maxChecksPerDay) {
        return { action: "daily_check_cap" };
      }

      const nextRes = await this.queryFn(
        `SELECT s.id,
                s.hostname,
                s.candidate_url,
                s.source_redirect_id,
                s.source_destination_id,
                s.source_hostname,
                s.candidate_kind,
                s.depth,
                s.attempts,
                r.source_url AS redirect_source_url
         FROM sibling_domain_candidates s
         JOIN redirects r ON r.id = s.source_redirect_id
         WHERE s.status = 'pending'
         ORDER BY s.attempts ASC, s.created_at ASC
         LIMIT 1`
      );

      if (nextRes.rows.length === 0) {
        return { action: "empty" };
      }

      const row = nextRes.rows[0];
      const candidateId = Number(row.id);
      const hostname = String(row.hostname).toLowerCase();
      const candidateUrl = String(row.candidate_url);
      const sourceRedirectId = Number(row.source_redirect_id);
      const sourceDestinationId =
        row.source_destination_id != null
          ? Number(row.source_destination_id)
          : null;
      const sourceHostname = String(row.source_hostname);
      const candidateKind: SiblingCandidateKind =
        row.candidate_kind === "origin_ip" ? "origin_ip" : "dom_sibling";
      const isIpCandidate = isIP(hostname) !== 0;
      const candidateDepth =
        Number.isFinite(Number(row.depth)) && Number(row.depth) >= 1
          ? Math.floor(Number(row.depth))
          : 1;
      const redirectSourceUrl = String(row.redirect_source_url);
      const nextAttempts = Number(row.attempts ?? 0) + 1;

      // 1. Check if already discovered organically in redirect_destinations
      const existingRes = await this.queryFn(
        `SELECT id FROM redirect_destinations WHERE LOWER(hostname) = LOWER($1) LIMIT 1`,
        [hostname]
      );
      if (existingRes.rows.length > 0) {
        await this.markCandidate(
          candidateId,
          "already_known",
          "exists_in_redirect_destinations",
          nextAttempts
        );
        return { action: "already_known", hostname };
      }

      // 2. Whitelist check
      if (this.isWhitelistedFn(candidateUrl)) {
        await this.markCandidate(
          candidateId,
          "skipped",
          "whitelisted",
          nextAttempts
        );
        return { action: "skipped", hostname, detail: "whitelisted" };
      }

      // 3. Cheap DNS resolution check (skipped for bare IP candidates)
      if (!isIpCandidate) {
        const resolves = await this.dnsResolveFn(hostname);
        if (!resolves) {
          await this.markCandidate(
            candidateId,
            "dead",
            "dns_unresolvable",
            nextAttempts
          );
          console.log(
            `[sibling-discovery] ${hostname} -> dead (dns_unresolvable)`
          );
          return { action: "dead", hostname, detail: "dns_unresolvable" };
        }
      }

      // 4. Cheap HTTP pre-flight before launching Playwright
      const precheck = await this.precheckHttp(
        candidateUrl,
        hostname,
        config.classifierProxy
      );
      if (!precheck.ok) {
        if (precheck.transient && nextAttempts < MAX_TRANSIENT_ATTEMPTS) {
          await this.markCandidate(
            candidateId,
            "pending",
            precheck.detail,
            nextAttempts
          );
          console.log(
            `[sibling-discovery] ${hostname} -> transient precheck failure (${precheck.detail}), will retry`
          );
          return { action: "retry_later", hostname, detail: precheck.detail };
        }
        await this.markCandidate(
          candidateId,
          "dead",
          precheck.detail,
          nextAttempts
        );
        console.log(
          `[sibling-discovery] ${hostname} -> dead (${precheck.detail})`
        );
        return { action: "dead", hostname, detail: precheck.detail };
      }

      // 5. Full Playwright classification + Drex decision model
      const classificationResult = await this.classifyUrlFn(
        precheck.effectiveUrl
      );
      if (classificationResult == null) {
        if (nextAttempts < MAX_TRANSIENT_ATTEMPTS) {
          await this.markCandidate(
            candidateId,
            "pending",
            "classification_null",
            nextAttempts
          );
          return {
            action: "retry_later",
            hostname,
            detail: "classification_null",
          };
        }
        await this.markCandidate(
          candidateId,
          "failed",
          "classification_failed",
          nextAttempts
        );
        return {
          action: "failed",
          hostname,
          detail: "classification_failed",
        };
      }

      const decision = decideScam(
        classificationResult.isScam,
        classificationResult.confidenceScore,
        classificationResult.signals
      );
      const isScam =
        classificationResult.decisionModel?.finalIsScam ?? decision.isScam;

      if (!isScam) {
        await this.markCandidate(
          candidateId,
          "clean",
          `score=${classificationResult.confidenceScore.toFixed(3)}`,
          nextAttempts
        );
        console.log(
          `[sibling-discovery] ${hostname} -> clean (score=${classificationResult.confidenceScore.toFixed(3)})`
        );
        return { action: "clean", hostname };
      }

      // 6. Verified scam: atomically insert into redirect_destinations & report
      const effectiveDestination =
        classificationResult.url || precheck.effectiveUrl;
      const signals = classificationResult.signals;
      const client = await this.connectFn();
      let promotedDestinationId: number | null = null;

      try {
        await client.query("BEGIN");
        const insertRes = await client.query(
          `INSERT INTO redirect_destinations
             (redirect_id, destination_url, hostname, is_scam, classifier_is_scam,
              confidence_score, signal_fullscreen, signal_keyboard_lock,
              signal_pointer_lock, signal_third_party_hosting, signal_ip_address,
              signal_page_frozen, signal_worker_bomb, discovery_source,
              discovered_from_destination_id)
           VALUES ($1, $2, $3, true, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
           ON CONFLICT (hostname) DO NOTHING
           RETURNING id`,
          [
            sourceRedirectId,
            effectiveDestination,
            hostname,
            classificationResult.isScam,
            classificationResult.confidenceScore,
            signals.fullscreenRequested,
            signals.keyboardLockRequested,
            signals.pointerLockRequested,
            signals.isThirdPartyHosting,
            signals.isIpAddress,
            signals.pageLoadFrozen,
            signals.workerBombDetected,
            candidateKind,
            sourceDestinationId,
          ]
        );

        if (insertRes.rows.length === 0) {
          await client.query("COMMIT");
          await this.markCandidate(
            candidateId,
            "already_known",
            "race_inserted_elsewhere",
            nextAttempts
          );
          return { action: "already_known", hostname };
        }

        promotedDestinationId = Number(insertRes.rows[0].id);

        await this.initTakedownFn(
          promotedDestinationId,
          true,
          client as unknown as PoolClient
        );

        const discoveryLabel =
          candidateKind === "origin_ip"
            ? `Direct origin IP of ${sourceHostname}`
            : `DOM sibling of ${sourceHostname}`;

        await this.logScamReportFn(effectiveDestination, "redirect");
        await this.logRedirectEventFn(
          "scam_found",
          `${candidateKind === "origin_ip" ? "Direct origin IP" : "DOM sibling"} scam verified: ${effectiveDestination} (from ${sourceHostname})`,
          redirectSourceUrl,
          {
            destination: effectiveDestination,
            hostname,
            confidence: classificationResult.confidenceScore,
            discovery_source: candidateKind,
            source_hostname: sourceHostname,
            sibling_depth: candidateDepth,
          }
        );

        await this.reportSiteFn(
          effectiveDestination,
          redirectSourceUrl,
          classificationResult.screenshot,
          classificationResult.html,
          {
            signals,
            confidenceScore: classificationResult.confidenceScore,
            classification: classificationSummaryForReport(classificationResult),
            redirectDestinationId: promotedDestinationId,
            skipWebRisk: settings.skipWebRisk,
            skipDiscourse: settings.skipDiscourse,
            discoveryNote: discoveryLabel,
          }
        );

        await client.query(
          `UPDATE sibling_domain_candidates
           SET status = 'scam',
               status_detail = 'promoted',
               promoted_destination_id = $2,
               attempts = $3,
               checked_at = CURRENT_TIMESTAMP
           WHERE id = $1`,
          [candidateId, promotedDestinationId, nextAttempts]
        );

        await client.query("COMMIT");
      } catch (err) {
        await client.query("ROLLBACK").catch(() => {});
        throw err;
      } finally {
        client.release();
      }

      await this.updateDecisionSummaryFn(
        promotedDestinationId,
        classificationResult.decisionModel ?? null
      );

      void this.captureInfraFn(
        promotedDestinationId,
        effectiveDestination,
        "discovery"
      );
      void this.recordCampaignFn({
        redirectDestinationId: promotedDestinationId,
        url: effectiveDestination,
        html: classificationResult.html,
        screenshot: classificationResult.screenshot,
        visibleText: classificationResult.visibleText,
        telHrefs: classificationResult.telHrefs,
      });

      if (
        candidateKind === "dom_sibling" &&
        candidateDepth < settings.maxDepth &&
        classificationResult.html
      ) {
        await this.enqueueFromScamHtml({
          redirectId: sourceRedirectId,
          destinationId: promotedDestinationId,
          url: effectiveDestination,
          html: classificationResult.html,
          depth: candidateDepth + 1,
        });
      }

      console.log(
        `[sibling-discovery] Promoted & reported verified ${candidateKind === "origin_ip" ? "origin IP" : "DOM sibling"} ${hostname} -> dest=${promotedDestinationId} (from ${sourceHostname}, depth=${candidateDepth})`
      );

      return {
        action: "promoted",
        hostname,
        destinationId: promotedDestinationId,
      };
    } catch (error) {
      console.error(
        `[sibling-discovery] Drain error: ${error instanceof Error ? error.message : String(error)}`
      );
      return { action: "empty" };
    } finally {
      this.draining = false;
    }
  }
}

export const siblingDiscoveryService = new SiblingDiscoveryService();
