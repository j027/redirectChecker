import pool from "../../dbPool.js";
import { PatentHash } from "../../utils/patentHash.js";
import { v4 as uuidv4 } from 'uuid';
import { lookup } from 'dns/promises';
import { readConfig } from "../../config.js";
import { setTimeout } from 'timers/promises';
import { userAgentService } from "../browser/userAgentService.js";
import { fetch, ProxyAgent } from "undici";
import { PoolClient } from "pg";
import { checkUrlsSafeBrowsingV5, type SafeBrowsingCheckResult } from "./safeBrowsingV5Service.js";
import { destinationInfraService } from "./destinationInfraService.js";

// Configuration
const SAFEBROWSING_BATCH_SIZE = 500; // Maximum URLs to check in one SafeBrowsing batch
const NETCRAFT_DELAY_MS = 500; // 0.5 seconds between requests

export const TAKEDOWN_MONITOR_MAX_AGE_DAYS = 7;
export const TAKEDOWN_TIER1_HOURS = 24;
export const TAKEDOWN_TIER2_DAYS = 3;
export const TAKEDOWN_TIER2_INTERVAL_MS = 15 * 60 * 1000;
export const TAKEDOWN_TIER3_INTERVAL_MS = 60 * 60 * 1000;

export function getTakedownCheckIntervalMs(
  lastSeen: Date,
  now: Date = new Date()
): number | null {
  const ageMs = Math.max(0, now.getTime() - lastSeen.getTime());
  if (ageMs >= TAKEDOWN_MONITOR_MAX_AGE_DAYS * 24 * 60 * 60 * 1000) {
    return null;
  }
  if (ageMs < TAKEDOWN_TIER1_HOURS * 60 * 60 * 1000) {
    return 0;
  }
  if (ageMs < TAKEDOWN_TIER2_DAYS * 24 * 60 * 60 * 1000) {
    return TAKEDOWN_TIER2_INTERVAL_MS;
  }
  return TAKEDOWN_TIER3_INTERVAL_MS;
}

export function isDestinationDueForTakedownCheck(
  lastSeen: Date,
  lastChecked: Date | null,
  now: Date = new Date()
): boolean {
  const intervalMs = getTakedownCheckIntervalMs(lastSeen, now);
  if (intervalMs === null) {
    return false;
  }
  if (intervalMs === 0 || lastChecked === null) {
    return true;
  }
  return now.getTime() - lastChecked.getTime() >= intervalMs;
}

interface TakedownStatusRecord {
  id: number;
  redirect_destination_id: number;
  destination_url: string;
  last_seen: Date;
  safebrowsing_flagged_at: Date | null;
  netcraft_flagged_at: Date | null;
  smartscreen_flagged_at: Date | null;
  dns_unresolvable_at: Date | null;
  host_status_at: Date | null;
  host_status_kind: string | null;
  host_status_provider: string | null;
  host_status_reason: string | null;
  host_status_url: string | null;
  last_checked: Date | null;
  check_active: boolean;
}

export type HostStatusKind = "suspended_confirmed" | "unavailable" | "gone";

export interface HostStatusProvider {
  suffix: string;
  provider: string;
  kind: HostStatusKind;
  reason: string;
  suspensionHosts: string[];
  statusCodes: number[];
  bodyPatterns?: RegExp[];
}

export interface HostStatusProbeResult {
  kind: HostStatusKind;
  provider: string;
  reason: string;
  url: string;
}

const HOST_STATUS_PROVIDERS: HostStatusProvider[] = [
  {
    suffix: "on-forge.com",
    provider: "forge",
    kind: "suspended_confirmed",
    reason: "legal_451",
    suspensionHosts: ["suspended.on-forge.com"],
    statusCodes: [451],
  },
  {
    suffix: "b-cdn.net",
    provider: "bunny",
    kind: "unavailable",
    reason: "suspended_or_not_configured",
    suspensionHosts: ["suspended.b-cdn.net"],
    statusCodes: [403],
    bodyPatterns: [/suspended/i, /not configured/i],
  },
  {
    suffix: "azurefd.net",
    provider: "azurefd",
    kind: "gone",
    reason: "http_404",
    suspensionHosts: [],
    statusCodes: [404],
  },
  {
    suffix: "azurestaticapps.net",
    provider: "azurestaticapps",
    kind: "gone",
    reason: "http_404",
    suspensionHosts: [],
    statusCodes: [404],
  },
];

export function matchHostStatusProvider(url: string): HostStatusProvider | null {
  try {
    const hostname = new URL(url).hostname.toLowerCase();
    return (
      HOST_STATUS_PROVIDERS.find(
        (provider) =>
          hostname === provider.suffix ||
          hostname.endsWith(`.${provider.suffix}`)
      ) ?? null
    );
  } catch {
    return null;
  }
}

export function classifyHostStatusResponse(
  provider: HostStatusProvider,
  status: number,
  finalUrl: string,
  body: string
): HostStatusProbeResult | null {
  let finalHost = "";
  try {
    finalHost = new URL(finalUrl).hostname.toLowerCase();
  } catch {
    return null;
  }

  const hostMatched = provider.suspensionHosts.some(
    (host) => finalHost === host || finalHost.endsWith(`.${host}`)
  );
  const bodyMatched = provider.bodyPatterns?.some((pattern) =>
    pattern.test(body)
  ) ?? false;
  const statusMatched = provider.statusCodes.includes(status);

  // A known suspension host is enough on its own. Otherwise, require both the
  // configured status code and (when present) a body marker. This keeps Bunny's
  // ambiguous "suspended or not configured" page from matching every 403.
  if (hostMatched || (statusMatched && (provider.bodyPatterns == null || bodyMatched))) {
    return {
      kind: provider.kind,
      provider: provider.provider,
      reason: provider.reason,
      url: finalUrl,
    };
  }

  return null;
}

async function readResponseBodyCapped(
  response: Awaited<ReturnType<typeof fetch>>,
  maxBytes: number
): Promise<string> {
  const reader = response.body?.getReader();
  if (reader == null) {
    return "";
  }

  const chunks: Buffer[] = [];
  let total = 0;

  try {
    while (total < maxBytes) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      const chunk = Buffer.from(value);
      chunks.push(chunk);
      total += chunk.length;
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
      // The stream may already be closed.
    }
  }

  return Buffer.concat(chunks).toString("utf8");
}

export async function probeHostStatus(
  destinationUrl: string
): Promise<HostStatusProbeResult | null> {
  const provider = matchHostStatusProvider(destinationUrl);
  if (provider == null) {
    return null;
  }

  const { classifierProxy } = await readConfig();
  if (typeof classifierProxy !== "string" || classifierProxy.trim() === "") {
    console.error("Missing classifierProxy for host status check");
    return null;
  }

  let status = 0;
  let finalUrl = destinationUrl;
  let body = "";

  try {
    const userAgent =
      (await userAgentService.getUserAgent().catch(() => null)) ??
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    const response = await fetch(destinationUrl, {
      dispatcher: new ProxyAgent(classifierProxy),
      redirect: "follow",
      signal: AbortSignal.timeout(10_000),
      headers: { "User-Agent": userAgent },
    });

    status = response.status;
    finalUrl = response.url || destinationUrl;

    if (provider.bodyPatterns?.length) {
      body = await readResponseBodyCapped(response, 64 * 1024);
    } else {
      await response.body?.cancel();
    }
  } catch (error) {
    console.error(`Error probing host status for ${destinationUrl}: ${error}`);
    return null;
  }

  return classifyHostStatusResponse(provider, status, finalUrl, body);
}

async function checkHostSuspension(
  destination: TakedownStatusRecord
): Promise<void> {
  const result = await probeHostStatus(destination.destination_url);
  if (result == null) {
    return;
  }

  const client = await pool.connect();
  try {
    const update = await client.query(
      `UPDATE takedown_status
       SET host_status_at = NOW(),
           host_status_kind = $2,
           host_status_provider = $3,
           host_status_reason = $4,
           host_status_url = $5
       WHERE id = $1
         AND host_status_at IS NULL`,
      [
        destination.id,
        result.kind,
        result.provider,
        result.reason,
        result.url,
      ]
    );

    if (update.rowCount != null && update.rowCount > 0) {
      console.log(
        `Host status detected for ${destination.destination_url}: ${result.provider} ${result.kind}`
      );
    }
  } finally {
    client.release();
  }
}

// Interface for Netcraft API response
interface NetcraftApiResponse {
  patterns?: NetcraftPattern[];
}

interface NetcraftPattern {
  message_override: string;  // Description of the threat, e.g. "Suspected Tech Support Scam"
  pattern: string;           // Regex pattern to match URLs
  subtype: string;           // Subcategory of threat, e.g. "support"
  type: string;              // Main threat category, e.g. "scam"
}

interface SmartScreenRequest {
  correlationId: string;
  destination: {
    uri: string;
  };
  identity: {
    client: {
      version: string;
    };
    device: {
      id: string;
    };
    user: {
      locale: string;
    };
  };
  userAgent: string;
}

interface SmartScreenAuthObject {
  authId: string;
  hash: string;
  key: string;
}

interface SmartScreenResponse {
  responseCategory: string;
  allow: boolean;
}



export async function initTakedownStatusForDestination(
  destinationId: number,
  isPopup: boolean,
  client: PoolClient
): Promise<void> {
  // HACK: we aren't tracking takedown status for non scams at all, so no need to save it to the database
  if (isPopup == false) {
    return;
  }

  try {
    await client.query(
      `INSERT INTO takedown_status (redirect_destination_id, check_active)
       VALUES ($1, $2)
       ON CONFLICT (redirect_destination_id)
       DO UPDATE SET check_active = TRUE
       WHERE takedown_status.dns_unresolvable_at IS NULL`,
      [destinationId, isPopup]
    );
  } catch (error) {
    console.error("Error initializing takedown status:", error);
  }
}

async function retireExpiredTakedownChecks(): Promise<void> {
  const client = await pool.connect();
  try {
    const result = await client.query(
      `UPDATE takedown_status ss
       SET check_active = FALSE
       FROM redirect_destinations rd
       WHERE ss.redirect_destination_id = rd.id
         AND ss.check_active = TRUE
         AND rd.last_seen <= NOW() - make_interval(days => $1::int)`,
      [TAKEDOWN_MONITOR_MAX_AGE_DAYS]
    );
    if ((result.rowCount ?? 0) > 0) {
      console.log(
        `Retired ${result.rowCount} expired takedown_status row(s) (>${TAKEDOWN_MONITOR_MAX_AGE_DAYS}d since last_seen)`
      );
    }
  } finally {
    client.release();
  }
}

export async function monitorTakedownStatus(): Promise<void> {
  try {
    await retireExpiredTakedownChecks();

    const destinations = await getDestinationsToCheck();

    if (destinations.length === 0) {
      return;
    }

    // Batch process SafeBrowsing checks
    await processSafeBrowsingChecks(destinations);

    // Process individual service checks concurrently (with rate limiting)
    const checks = destinations.map(async dest => {
      // Only check services that haven't been flagged yet
      const tasks: Promise<void>[] = [];

      // Check DNS resolvability first
      if (dest.dns_unresolvable_at === null) {
        tasks.push(checkDnsResolvability(dest));

        // only do other checks if dns is resolvable and the checks
        // haven't been flagged already
        if (dest.netcraft_flagged_at === null) {
          tasks.push(checkNetcraft(dest));
        }
        if (dest.smartscreen_flagged_at === null) {
          tasks.push(checkSmartScreen(dest));
        }
        if (dest.host_status_at === null) {
          tasks.push(checkHostSuspension(dest));
        }
      }

      // Wait for all checks to complete
      await Promise.allSettled(tasks);

      // Update last_checked timestamp
      await updateLastChecked(dest.id);
    });

    // Process all checks with some concurrency control
    await processInBatches(checks, 10);

  } catch (error) {
    console.error("Error in takedown monitoring:", error);
  }
}

async function getDestinationsToCheck(): Promise<TakedownStatusRecord[]> {
  const client = await pool.connect();
  try {
    const result = await client.query<TakedownStatusRecord>(
      `SELECT ss.*, rd.destination_url, rd.last_seen
       FROM takedown_status ss
       JOIN redirect_destinations rd ON ss.redirect_destination_id = rd.id
       WHERE ss.check_active = TRUE
         AND rd.last_seen > NOW() - make_interval(days => $1::int)`,
      [TAKEDOWN_MONITOR_MAX_AGE_DAYS]
    );

    const now = new Date();
    return result.rows.filter((row) =>
      isDestinationDueForTakedownCheck(
        new Date(row.last_seen),
        row.last_checked ? new Date(row.last_checked) : null,
        now
      )
    );
  } finally {
    client.release();
  }
}


async function processSafeBrowsingChecks(destinations: TakedownStatusRecord[]): Promise<void> {
  // Only process destinations that haven't been flagged yet
  const urlsToCheck = destinations
    .filter(d => d.safebrowsing_flagged_at === null)
    .map(d => d.destination_url);

  if (urlsToCheck.length === 0) return;

  // Process in batches
  for (let i = 0; i < urlsToCheck.length; i += SAFEBROWSING_BATCH_SIZE) {
    const batch = urlsToCheck.slice(i, i + SAFEBROWSING_BATCH_SIZE);
    await checkSafeBrowsingBatch(batch);
  }
}

export async function isSafeBrowsingBatchFlagged(urls: string[]): Promise<Map<string, {
  isFlagged: boolean;
  threatTypes?: string[];
}>> {
  return checkUrlsSafeBrowsingV5(urls);
}

async function checkSafeBrowsingBatch(urls: string[]): Promise<void> {
  // Skip if no URLs to check
  if (urls.length === 0) return;

  const results = await isSafeBrowsingBatchFlagged(urls);

  // Get list of flagged URLs
  const flaggedUrls = [...results.entries()]
    .filter(([_, result]) => result.isFlagged)
    .map(([url, _]) => url);

  // Update database for flagged URLs
  if (flaggedUrls.length > 0) {
    const client = await pool.connect();
    try {
      for (const url of flaggedUrls) {
        await client.query(`
          UPDATE takedown_status ss
          SET safebrowsing_flagged_at = NOW()
          FROM redirect_destinations rd 
          WHERE rd.id = ss.redirect_destination_id
          AND rd.destination_url = $1
        `, [url]);
      }
    } finally {
      client.release();
    }
  }
}

const netcraftRequestQueue: Array<() => Promise<void>> = [];
let isProcessingNetcraftQueue = false;

function enqueueNetcraftRequest(request: () => Promise<void>): void {
  netcraftRequestQueue.push(request);
  if (!isProcessingNetcraftQueue) {
    void processNetcraftQueue();
  }
}

async function processNetcraftQueue(): Promise<void> {
  if (isProcessingNetcraftQueue) return;
  isProcessingNetcraftQueue = true;

  try {
    while (netcraftRequestQueue.length > 0) {
      const nextRequest = netcraftRequestQueue.shift();
      if (!nextRequest) continue;
      await nextRequest();

      if (netcraftRequestQueue.length > 0) {
        await setTimeout(NETCRAFT_DELAY_MS);
      }
    }
  } finally {
    isProcessingNetcraftQueue = false;
  }
}

export async function isNetcraftFlagged(url: string): Promise<boolean> {
  return new Promise((resolve) => {
    enqueueNetcraftRequest(async () => {
      try {
        // fail hard if the user agent is not available - this ensures this is properly fixed
        const userAgent = await userAgentService.getUserAgent();
        if (userAgent == null) {
          console.log("Failed to get user agent");
          resolve(false);
          return;
        }

        const { classifierProxy } = await readConfig();
        const proxyAgent = new ProxyAgent(classifierProxy);

        const urlObj = new URL(url);
        const baseUrl = `${urlObj.protocol}//${urlObj.host}`;
        const encodedUrl = Buffer.from(baseUrl).toString("base64");
        const netcraftApiUrl = `https://mirror2.extension.netcraft.com/check_url/v4/${encodedUrl}/dodns`;
        
        const response = await fetch(netcraftApiUrl, {
          headers: { "User-Agent": userAgent },
          dispatcher: proxyAgent,
        });

        if (!response.ok) {
          // Handle errors and potential rate limit (429)
          console.log(`Netcraft API error: ${response.status} ${response.statusText} ${await response.text()}`);
          resolve(false);
          return;
        }
        
        const data = (await response.json()) as NetcraftApiResponse;
        if (data.patterns?.length) {
          for (const patternObj of data.patterns) {
            // Decode the base64 regex pattern
            const regexStr = Buffer.from(patternObj.pattern, "base64").toString("utf-8");
            
            // Convert PCRE flags to JS flags
            let flags = '';
            let cleanPattern = regexStr;
            if (cleanPattern.startsWith('(?i)')) {
              flags += 'i';
              cleanPattern = cleanPattern.substring(4);
            }
            if (cleanPattern.startsWith('(?m)')) {
              flags += 'm';
              cleanPattern = cleanPattern.substring(4);
            }
            
            const regex = new RegExp(cleanPattern, flags);
            if (regex.test(url)) {
              console.log(`Netcraft flagged: ${url} as ${patternObj.type} (${patternObj.message_override})`);
              resolve(true);
              return;
            }
          }
        }
        resolve(false);
      } catch (error) {
        console.error(`Error checking Netcraft status for ${url}: ${error}`);
        resolve(false);
      }
    });
  });
}

async function checkNetcraft(destination: TakedownStatusRecord): Promise<void> {
  const isFlagged = await isNetcraftFlagged(destination.destination_url);

  // Only update database if Netcraft flagged the URL
  if (isFlagged) {
    const client = await pool.connect();
    try {
      await client.query(
        "UPDATE takedown_status SET netcraft_flagged_at = NOW() WHERE id = $1",
        [destination.id]
      );
    } finally {
      client.release();
    }
  }
}

export async function isSmartScreenFlagged(url: string): Promise<{
  isFlagged: boolean;
  category?: string;
}> {
  try {
    const urlObj = new URL(url);
    const normalizedHostPath = `${urlObj.hostname}${urlObj.pathname}`.toLowerCase();

    // fail hard if the user agent is not available - this ensures this is properly fixed
    const userAgent = await userAgentService.getUserAgent();
    if (userAgent == null) {
      throw new Error("Failed to get user agent");
    }

    const { classifierProxy } = await readConfig();
    const proxyAgent = new ProxyAgent(classifierProxy);

    const payload: SmartScreenRequest = {
      correlationId: uuidv4(),
      destination: {
        uri: normalizedHostPath
      },
      identity: {
        client: {
          version: "1664"
        },
        device: {
          id: uuidv4()
        },
        user: {
          locale: "en-US"
        }
      },
      userAgent: userAgent
    };

    const payloadStr = JSON.stringify(payload);

    // Generate the authorization hash using the PatentHash utility
    const hashResult = PatentHash.hash(payloadStr);

    const authObj: SmartScreenAuthObject = {
      authId: "6D2E7D9C-1334-4FC2-A549-5EC504F0E8F1", // SmartScreen fixed auth ID
      hash: hashResult.hash,
      key: hashResult.key
    };

    // Create the authorization header
    const authHeader = "SmartScreenHash " + Buffer.from(JSON.stringify(authObj)).toString('base64');

    // Make request to SmartScreen API
    const response = await fetch("https://bf.smartscreen.microsoft.com/api/browser/Navigate/1", {
      method: "POST",
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Authorization": authHeader,
        "User-Agent": payload.userAgent
      },
      body: payloadStr,
      dispatcher: proxyAgent,
    });

    if (!response.ok) {
      console.log(`SmartScreen API error: ${response.status} ${response.statusText}`);
      return { isFlagged: false };
    }

    const data = await response.json() as SmartScreenResponse;

    // Check if the URL is flagged by SmartScreen
    const isFlagged = !data.allow ||
        data.responseCategory === "Malicious" ||
        data.responseCategory === "Phishing";

    if (isFlagged) {
      console.log(`SmartScreen flagged: ${url} as ${data.responseCategory}`);
    }

    return {
      isFlagged: isFlagged,
      category: data.responseCategory
    };
  } catch (error) {
    console.error(`Error checking SmartScreen status for ${url}: ${error}`);
    return { isFlagged: false };
  }
}

async function checkSmartScreen(destination: TakedownStatusRecord): Promise<void> {
  const result = await isSmartScreenFlagged(destination.destination_url);

  // Only update database if SmartScreen flagged the URL
  if (result.isFlagged) {
    const client = await pool.connect();
    try {
      await client.query(
        "UPDATE takedown_status SET smartscreen_flagged_at = NOW() WHERE id = $1",
        [destination.id]
      );
    } finally {
      client.release();
    }
  }
}

export async function isDnsResolvable(url: string): Promise<boolean> {
  try {
    const hostname = new URL(url).hostname;
    await lookup(hostname);
    return true; // DNS resolved successfully
  } catch (error: unknown) {
    // Type-safe error handling
    if (error && typeof error === 'object' && 'code' in error) {
      const dnsError = error as NodeJS.ErrnoException;

      // Only ENOTFOUND means the domain truly doesn't exist
      if (dnsError.code === 'ENOTFOUND') {
        console.log(`DNS unresolvable (NXDOMAIN): ${url}`);
        return false;
      }

      // Other DNS errors (timeouts, server failures, etc.) are likely temporary
      console.log(`Temporary DNS error for ${url}: ${dnsError.code} - ${dnsError.message}`);
    } else {
      console.error(`Unknown DNS error type for ${url}:`, error);
    }

    // For all other errors, treat as "possibly resolvable" (temporary issue)
    return true;
  }
}

async function checkDnsResolvability(destination: TakedownStatusRecord): Promise<void> {
  const isResolvable = await isDnsResolvable(destination.destination_url);

  // Only update database if DNS is unresolvable
  if (!isResolvable) {
    const client = await pool.connect();
    try {
      await client.query(
        `UPDATE takedown_status 
         SET dns_unresolvable_at = NOW(),
             check_active = FALSE
         WHERE id = $1`,
        [destination.id]
      );

      const hostname = new URL(destination.destination_url).hostname;
      console.log(`Marked ${hostname} as DNS unresolvable (NXDOMAIN)`);
      void destinationInfraService.captureSnapshotForDestination(
        destination.redirect_destination_id,
        destination.destination_url,
        "dns_down"
      );
    } finally {
      client.release();
    }
  }
}

async function updateLastChecked(statusId: number): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query(
      "UPDATE takedown_status SET last_checked = NOW() WHERE id = $1",
      [statusId]
    );
  } finally {
    client.release();
  }
}

async function processInBatches<T>(tasks: Promise<T>[], batchSize: number): Promise<void> {
  for (let i = 0; i < tasks.length; i += batchSize) {
    const batch = tasks.slice(i, i + batchSize);
    await Promise.allSettled(batch);
  }
}
