/**
 * Discover and verify publisher sites running AdSpyGlass and/or direct ExoClick.
 *
 * Modes:
 *   1. URLScan search:
 *      yarn tsx scripts/discover-popunder-sites.ts --source=urlscan --network=adspyglass [--limit=100] [--verify]
 *      yarn tsx scripts/discover-popunder-sites.ts --source=urlscan --network=exoclick --limit=100 --verify
 *      yarn tsx scripts/discover-popunder-sites.ts --source=urlscan --network=both --limit=100
 *
 *   2. Check a custom list of domains/URLs (one per line, e.g. exported from PornGeek):
 *      yarn tsx scripts/discover-popunder-sites.ts --file=sites.txt
 *
 * Options:
 *   --verify      Fetch each candidate's homepage HTML and confirm HTTP 200 + live markers
 *                 (skips Cloudflare/CAPTCHA challenge pages cleanly without bypassing).
 *   --json        Emit verified/matched URLs as a JSON array suitable for adspyglass.json.
 */
import "dotenv/config";
import fs from "fs/promises";
import {
  detectPopunderNetworks,
  type PopunderNetwork,
} from "../src/utils/popunderDetection.js";

const IGNORED_INFRA_HOSTS = [
  "tapioni.com",
  "adspyglass.com",
  "magsrv.com",
  "exoclick.com",
  "exosrv.com",
  "realsrv.com",
  "pemsrv.com",
  "exdynsrv.com",
  "tsyndicate.com",
  "trafficstars.com",
  "wpadmngr.com",
  "clladss.com",
  "adclickad.com",
  "pointcontinentrtb.com",
  "clickadilla.com",
  "hilltopads.com",
  "hilltopads.net",
  "unlawfuldamage.com",
  "juvenileconstant.com",
  "unselfish-husband.com",
  "icky-rough.com",
  "bruisedpollution.com",
  "kindlynet.com",
  "google.com",
  "googleapis.com",
  "gstatic.com",
  "cloudflare.com",
  "github.com",
  "slashdot.org",
  "sourceforge.net",
];

const URLSCAN_QUERIES: Record<PopunderNetwork, string[]> = {
  adspyglass: [
    "domain:cdn.tapioni.com",
    "domain:tapioni.com",
    "domain:cdn.adspyglass.com",
    "filename:v2-banner.js",
    "filename:asg_embed.js",
  ],
  exoclick: [
    "domain:s.magsrv.com",
    "domain:s.pemsrv.com",
    "domain:s.realsrv.com",
    "domain:a.pemsrv.com",
    "domain:a.realsrv.com",
    "domain:a.magsrv.com",
    "domain:syndication.exdynsrv.com",
    "filename:popunder1000.js",
  ],
  trafficstars: [
    "domain:cdn.tsyndicate.com AND filename:p.js",
    "domain:cdn.tsyndicate.com",
    "domain:a.tsyndicate.com",
    "domain:s.tsyndicate.com",
    "domain:pxl-eu.rtb.tsyndicate.com",
  ],
  clickadilla: [
    "domain:js.wpadmngr.com AND filename:adManager.js",
    "domain:js.wpadmngr.com",
    "domain:clladss.com",
    "domain:adclickad.com",
  ],
  hilltopads: [
    "domain:icky-rough.com",
    "domain:bruisedpollution.com",
    "domain:kindlynet.com",
    "domain:unlawfuldamage.com",
    "domain:juvenileconstant.com",
    "domain:unselfish-husband.com",
    "domain:hilltopads.net",
    "domain:hilltopads.com",
  ],
};

const CHALLENGE_PATTERN =
  /cf-browser-verification|Just a moment\.\.\.|Enable JavaScript and cookies to continue|challenges\.cloudflare\.com|hcaptcha|g-recaptcha/i;

function readArg(name: string): string | undefined {
  const prefix = `--${name}=`;
  const found = process.argv.find((arg) => arg.startsWith(prefix));
  return found ? found.slice(prefix.length).trim() : undefined;
}

function hasFlag(name: string): boolean {
  return process.argv.includes(`--${name}`);
}

function isIgnoredHost(host: string): boolean {
  const lower = host.toLowerCase();
  return IGNORED_INFRA_HOSTS.some(
    (suffix) => lower === suffix || lower.endsWith(`.${suffix}`),
  );
}

function normalizeCandidateUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith("#")) return null;
  const withScheme = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return `${parsed.protocol}//${parsed.hostname.toLowerCase()}/`;
  } catch {
    return null;
  }
}

interface Candidate {
  url: string;
  host: string;
  scanCount: number;
  sourceNetworks: Set<PopunderNetwork>;
}

async function discoverFromUrlscan(
  networks: PopunderNetwork[],
  limit: number,
): Promise<Candidate[]> {
  const apiKey = process.env.URLSCAN_API_KEY;
  const byHost = new Map<string, Candidate>();
  const size = Math.min(100, Math.max(10, limit));

  for (const network of networks) {
    for (const q of URLSCAN_QUERIES[network]) {
      const endpoint = `https://urlscan.io/api/v1/search/?size=${size}&q=${encodeURIComponent(q)}`;
      const res = await fetch(endpoint, {
        headers: apiKey ? { "API-Key": apiKey } : {},
        signal: AbortSignal.timeout(20_000),
      });
      if (!res.ok) {
        console.error(`URLScan search failed for "${q}": HTTP ${res.status}`);
        continue;
      }

      const data = (await res.json()) as {
        results?: Array<{
          page?: { domain?: string; url?: string; status?: string };
        }>;
      };

      for (const item of data.results ?? []) {
        const domain = item.page?.domain?.trim().toLowerCase();
        if (!domain || isIgnoredHost(domain)) continue;
        // Skip raw IP addresses
        if (/^\d+\.\d+\.\d+\.\d+$/.test(domain)) continue;
        const normalizedHost = domain.replace(/^www\./, "");
        const url = `https://${domain}/`;

        const existing = byHost.get(normalizedHost);
        if (existing) {
          existing.scanCount += 1;
          existing.sourceNetworks.add(network);
        } else {
          byHost.set(normalizedHost, {
            url,
            host: normalizedHost,
            scanCount: 1,
            sourceNetworks: new Set([network]),
          });
        }
      }
    }
  }

  return Array.from(byHost.values())
    .sort((a, b) => b.scanCount - a.scanCount || a.host.localeCompare(b.host))
    .slice(0, limit);
}

async function loadFromFile(filePath: string): Promise<Candidate[]> {
  const raw = await fs.readFile(filePath, "utf8");
  const byHost = new Map<string, Candidate>();

  for (const line of raw.split(/\r?\n/)) {
    const url = normalizeCandidateUrl(line);
    if (!url) continue;
    const host = new URL(url).hostname.replace(/^www\./, "");
    if (!byHost.has(host)) {
      byHost.set(host, {
        url,
        host,
        scanCount: 1,
        sourceNetworks: new Set(),
      });
    }
  }

  return Array.from(byHost.values());
}

interface VerificationResult {
  url: string;
  finalUrl: string | null;
  status: "ok" | "challenge" | "error";
  httpStatus: number | null;
  networks: PopunderNetwork[];
  markers: string[];
  error?: string;
}

async function verifyCandidateHtml(candidate: Candidate): Promise<VerificationResult> {
  try {
    const res = await fetch(candidate.url, {
      redirect: "follow",
      headers: {
        "User-Agent":
          "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36",
        Accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
      },
      signal: AbortSignal.timeout(12_000),
    });

    const text = await res.text();
    const isChallenge =
      res.status === 403 ||
      res.status === 503 ||
      CHALLENGE_PATTERN.test(text.slice(0, 15_000));

    if (isChallenge) {
      return {
        url: candidate.url,
        finalUrl: res.url,
        status: "challenge",
        httpStatus: res.status,
        networks: [],
        markers: [],
      };
    }

    if (!res.ok) {
      return {
        url: candidate.url,
        finalUrl: res.url,
        status: "error",
        httpStatus: res.status,
        networks: [],
        markers: [],
        error: `HTTP ${res.status}`,
      };
    }

    const detected = detectPopunderNetworks(text);
    const markers = [
      ...detected.matches.adspyglass,
      ...detected.matches.exoclick,
      ...detected.matches.trafficstars,
      ...detected.matches.clickadilla,
      ...detected.matches.hilltopads,
    ];

    return {
      url: candidate.url,
      finalUrl: res.url,
      status: "ok",
      httpStatus: res.status,
      networks: detected.networks,
      markers,
    };
  } catch (error) {
    return {
      url: candidate.url,
      finalUrl: null,
      status: "error",
      httpStatus: null,
      networks: [],
      markers: [],
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

async function main(): Promise<void> {
  const source = readArg("source") ?? "urlscan";
  const filePath = readArg("file");
  const networkArg = (readArg("network") ?? "both").toLowerCase();
  const limit = Number.parseInt(readArg("limit") ?? "60", 10) || 60;
  const verify = hasFlag("verify") || filePath !== undefined;
  const jsonOutput = hasFlag("json");
  const excludeAdSpyGlass = hasFlag("exclude-adspyglass");

  const networks: PopunderNetwork[] =
    networkArg === "adspyglass"
      ? ["adspyglass"]
      : networkArg === "exoclick"
        ? ["exoclick"]
        : networkArg === "trafficstars"
          ? ["trafficstars"]
          : networkArg === "clickadilla"
            ? ["clickadilla"]
            : networkArg === "hilltopads"
              ? ["hilltopads"]
              : [
                  "adspyglass",
                  "exoclick",
                  "trafficstars",
                  "clickadilla",
                  "hilltopads",
                ];

  const candidates = filePath
    ? await loadFromFile(filePath)
    : source === "urlscan"
      ? await discoverFromUrlscan(networks, limit)
      : [];

  if (!jsonOutput) {
    console.log(
      `Found ${candidates.length} candidate host(s) (networks=${networks.join(",")}, verify=${verify})`,
    );
  }

  if (!verify) {
    if (jsonOutput) {
      console.log(JSON.stringify(candidates.map((c) => c.url), null, 2));
    } else {
      for (const c of candidates) {
        console.log(
          `${c.url.padEnd(42)} scans=${String(c.scanCount).padEnd(4)} sources=${Array.from(c.sourceNetworks).join(",")}`,
        );
      }
    }
    return;
  }

  const matchedUrls: string[] = [];
  const CONCURRENCY = 6;

  for (let i = 0; i < candidates.length; i += CONCURRENCY) {
    const batch = candidates.slice(i, i + CONCURRENCY);
    const results = await Promise.all(batch.map(verifyCandidateHtml));

    for (const r of results) {
      const wantsMatch =
        r.networks.some((n) => networks.includes(n)) &&
        (!excludeAdSpyGlass || !r.networks.includes("adspyglass"));
      if (r.status === "ok" && wantsMatch) {
        const cleanUrl = r.finalUrl
          ? `${new URL(r.finalUrl).origin}/`
          : r.url;
        matchedUrls.push(cleanUrl);
        if (!jsonOutput) {
          console.log(
            `[MATCH] ${cleanUrl.padEnd(42)} networks=${r.networks.join(",")} markers=${r.markers.join(",")}`,
          );
        }
      } else if (!jsonOutput) {
        const reason =
          r.status === "challenge"
            ? `challenge (HTTP ${r.httpStatus})`
            : r.status === "error"
              ? `error (${r.error})`
              : "no markers in initial HTML";
        console.log(`[SKIP]  ${r.url.padEnd(42)} ${reason}`);
      }
    }
  }

  const deduped = Array.from(new Set(matchedUrls));
  if (jsonOutput) {
    console.log(JSON.stringify(deduped, null, 2));
  } else {
    console.log(`\nVerified matches (${deduped.length}):`);
    console.log(JSON.stringify(deduped, null, 2));
  }
}

void main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
