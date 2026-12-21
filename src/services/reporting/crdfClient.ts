import { fetch, ProxyAgent } from "undici";
import { readConfig } from "../../config.js";
import { userAgentService } from "../browser/userAgentService.js";

export const CRDF_REQUEST_TIMEOUT_MS = 15_000;
export const DEFAULT_CRDF_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

export type CrdfFetchInit = NonNullable<Parameters<typeof fetch>[1]>;
export type CrdfFetchResponse = Awaited<ReturnType<typeof fetch>>;

const proxyAgents = new Map<string, ProxyAgent>();

function getProxyAgent(proxyUrl: string): ProxyAgent {
  let agent = proxyAgents.get(proxyUrl);
  if (agent == null) {
    agent = new ProxyAgent(proxyUrl);
    proxyAgents.set(proxyUrl, agent);
  }
  return agent;
}

export async function resolveCrdfUserAgent(): Promise<string> {
  try {
    const userAgent = await userAgentService.getUserAgent();
    if (userAgent != null && userAgent.trim().length > 0) {
      return userAgent;
    }
  } catch (error) {
    console.warn(`Failed to resolve CRDF user agent: ${error}`);
  }
  return DEFAULT_CRDF_USER_AGENT;
}

function normalizeHeaders(headers: CrdfFetchInit["headers"]): Record<string, string> {
  const normalized: Record<string, string> = {};
  if (headers == null) {
    return normalized;
  }
  if (headers instanceof Headers) {
    headers.forEach((value, key) => {
      normalized[key] = value;
    });
    return normalized;
  }
  if (Array.isArray(headers)) {
    for (const [key, value] of headers) {
      normalized[key] = value;
    }
    return normalized;
  }
  for (const [key, value] of Object.entries(headers)) {
    if (value != null) {
      normalized[key] = String(value);
    }
  }
  return normalized;
}

function isCloudflareChallenge(response: CrdfFetchResponse): boolean {
  if (response.status !== 403) return false;
  const contentType = response.headers?.get?.("content-type") ?? "";
  return contentType.toLowerCase().includes("text/html");
}

async function discardResponse(response: CrdfFetchResponse): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore cancellation errors from an already-closed response.
  }
}

function buildAttemptSignal(externalSignal?: AbortSignal | null): AbortSignal {
  const timeout = AbortSignal.timeout(CRDF_REQUEST_TIMEOUT_MS);
  return externalSignal == null
    ? timeout
    : AbortSignal.any([externalSignal, timeout]);
}

/**
 * CRDF's Cloudflare WAF challenges direct undici requests from the host IP.
 * Route through the stable classifier proxy first, falling back to the hunter
 * mobile proxy only if the primary proxy fails or is challenged.
 */
export async function crdfFetch(
  url: string,
  init: CrdfFetchInit = {}
): Promise<CrdfFetchResponse> {
  const config = await readConfig();
  const proxies = [config.classifierProxy, config.hunterProxy]
    .map((proxy) => proxy?.trim())
    .filter((proxy): proxy is string => Boolean(proxy));
  const uniqueProxies = [...new Set(proxies)];
  const candidates: Array<string | null> =
    uniqueProxies.length > 0 ? uniqueProxies : [null];

  const userAgent = await resolveCrdfUserAgent();
  const headers = normalizeHeaders(init.headers);
  if (!Object.keys(headers).some((key) => key.toLowerCase() === "user-agent")) {
    headers["User-Agent"] = userAgent;
  }

  let lastResponse: CrdfFetchResponse | null = null;
  let lastError: unknown = null;

  for (let index = 0; index < candidates.length; index++) {
    const proxyUrl = candidates[index];
    const hasFallback = index < candidates.length - 1;
    const dispatcher = proxyUrl == null ? undefined : getProxyAgent(proxyUrl);

    try {
      const response = await fetch(url, {
        ...init,
        headers,
        signal: buildAttemptSignal(init.signal),
        ...(dispatcher == null ? {} : { dispatcher }),
      });

      if (isCloudflareChallenge(response) && hasFallback) {
        lastResponse = response;
        await discardResponse(response);
        console.warn(
          `CRDF request challenged via ${proxyUrl ?? "direct connection"}; trying fallback proxy`
        );
        continue;
      }

      return response;
    } catch (error) {
      lastError = error;
      if (init.signal?.aborted) {
        throw error;
      }
      if (!hasFallback) {
        throw error;
      }
      console.warn(
        `CRDF request failed via ${proxyUrl ?? "direct connection"}; trying fallback proxy: ${error}`
      );
    }
  }

  if (lastResponse != null) {
    return lastResponse;
  }
  throw lastError ?? new Error("CRDF request failed");
}
