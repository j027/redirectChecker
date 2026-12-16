/**
 * Offline typosquat discovery via QWERTY typo generation + native DNS NS/A fingerprinting.
 *
 * Strictly read-only: never modifies typosquats.json or the database.
 *
 * Usage:
 *   yarn tsx scripts/discover-typosquats.ts
 *   yarn tsx scripts/discover-typosquats.ts --brands=yahoo,amazon,walmart,ebay,paypal
 *   yarn tsx scripts/discover-typosquats.ts --file=candidates.txt
 *   yarn tsx scripts/discover-typosquats.ts --audit-existing
 *
 * Options:
 *   --brands=a,b,c      Comma-separated seed brands/domains (defaults to DEFAULT_TYPOSQUAT_SEEDS)
 *   --file=path         Read candidate domains (one per line) instead of generating typos
 *   --audit-existing    Audit current typosquats.json against live DNS
 *   --tier=1|all        Show Tier-1 proven monetization hits only (default: 1) or Tier 1+2 (all)
 *   --include-existing  Include domains already present in typosquats.json
 *   --concurrency=N     Concurrent DNS lookups (default: 40)
 *   --dns=ip1,ip2       Optional custom DNS servers (defaults to system native DNS)
 *   --limit=N           Cap number of candidates checked
 *   --json              Emit matched domain array as JSON on stdout (logs go to stderr)
 *   --out=path.json     Write full structured discovery report to a JSON file
 */
import dns from "node:dns/promises";
import fs from "node:fs/promises";
import path from "node:path";
import {
  classifyTyposquatDns,
  DEFAULT_TYPOSQUAT_SEEDS,
  generateTyposForSeeds,
  normalizeSeedDomain,
  type TyposquatCandidate,
  type TyposquatDnsClassification,
} from "../src/utils/typosquatDiscovery.js";

interface CliOptions {
  brands: string[] | null;
  file: string | null;
  auditExisting: boolean;
  tier: "1" | "all";
  includeExisting: boolean;
  concurrency: number;
  dnsServers: string[] | null;
  limit: number | null;
  json: boolean;
  out: string | null;
}

interface DiscoveryRecord extends TyposquatCandidate {
  classification: TyposquatDnsClassification;
}

function parseArgs(argv: string[]): CliOptions {
  const opts: CliOptions = {
    brands: null,
    file: null,
    auditExisting: false,
    tier: "1",
    includeExisting: false,
    concurrency: 40,
    dnsServers: null,
    limit: null,
    json: false,
    out: null,
  };

  for (const arg of argv) {
    if (arg === "--audit-existing") {
      opts.auditExisting = true;
    } else if (arg === "--include-existing") {
      opts.includeExisting = true;
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg.startsWith("--brands=")) {
      opts.brands = arg
        .slice("--brands=".length)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
    } else if (arg.startsWith("--file=")) {
      opts.file = arg.slice("--file=".length).trim() || null;
    } else if (arg.startsWith("--tier=")) {
      const val = arg.slice("--tier=".length).trim().toLowerCase();
      opts.tier = val === "all" ? "all" : "1";
    } else if (arg.startsWith("--concurrency=")) {
      const n = Number(arg.slice("--concurrency=".length));
      if (Number.isInteger(n) && n > 0 && n <= 200) {
        opts.concurrency = n;
      }
    } else if (arg.startsWith("--dns=")) {
      const servers = arg
        .slice("--dns=".length)
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      opts.dnsServers = servers.length > 0 ? servers : null;
    } else if (arg.startsWith("--limit=")) {
      const n = Number(arg.slice("--limit=".length));
      if (Number.isInteger(n) && n > 0) {
        opts.limit = n;
      }
    } else if (arg.startsWith("--out=")) {
      opts.out = arg.slice("--out=".length).trim() || null;
    }
  }

  return opts;
}

async function loadExistingTyposquats(): Promise<string[]> {
  const filePath = path.join(process.cwd(), "typosquats.json");
  try {
    const raw = await fs.readFile(filePath, "utf8");
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed
        .filter((x): x is string => typeof x === "string")
        .map(normalizeSeedDomain)
        .filter(Boolean);
    }
  } catch {
    // Missing typosquats.json is non-fatal
  }
  return [];
}

async function resolveWithTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  fallback: T
): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise.catch(() => fallback),
      new Promise<T>((resolve) => {
        timer = setTimeout(() => resolve(fallback), timeoutMs);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function resolveCandidates(
  candidates: TyposquatCandidate[],
  concurrency: number,
  dnsServers: string[] | null,
  log: (msg: string) => void
): Promise<DiscoveryRecord[]> {
  const resolver = new dns.Resolver();
  if (dnsServers && dnsServers.length > 0) {
    resolver.setServers(dnsServers);
  }

  const results: DiscoveryRecord[] = new Array(candidates.length);
  let nextIdx = 0;
  let completed = 0;
  const total = candidates.length;
  const progressStep = Math.max(100, Math.floor(total / 10));

  async function worker(): Promise<void> {
    while (true) {
      const idx = nextIdx++;
      if (idx >= total) return;
      const candidate = candidates[idx]!;

      // Check A record first: NXDOMAIN / no-A skips quickly; only query NS if
      // we get an IP or want to audit defensive domains without A records.
      const [aRecords, nsRecords] = await Promise.all([
        resolveWithTimeout(resolver.resolve4(candidate.domain), 4000, [] as string[]),
        resolveWithTimeout(resolver.resolveNs(candidate.domain), 4000, [] as string[]),
      ]);

      results[idx] = {
        ...candidate,
        classification: classifyTyposquatDns(nsRecords, aRecords),
      };

      completed++;
      if (completed % progressStep === 0 || completed === total) {
        log(`Progress: ${completed}/${total} domains resolved`);
      }
    }
  }

  const workerCount = Math.min(concurrency, Math.max(1, total));
  await Promise.all(Array.from({ length: workerCount }, () => worker()));
  return results;
}

async function main(): Promise<void> {
  const opts = parseArgs(process.argv.slice(2));
  const log = (msg: string) => {
    if (opts.json) {
      console.error(msg);
    } else {
      console.log(msg);
    }
  };

  const existing = await loadExistingTyposquats();
  let candidates: TyposquatCandidate[];

  if (opts.auditExisting) {
    candidates = existing.map((domain) => ({
      domain,
      seed: domain,
      mutation: "substitution",
    }));
    log(`Auditing ${candidates.length} existing domains from typosquats.json...`);
  } else if (opts.file) {
    const text = await fs.readFile(opts.file, "utf8");
    const lines = text
      .split(/\r?\n/)
      .map((l) => normalizeSeedDomain(l))
      .filter(Boolean);
    const existingSet = opts.includeExisting ? new Set<string>() : new Set(existing);
    const seen = new Set<string>();
    candidates = [];
    for (const domain of lines) {
      if (seen.has(domain) || existingSet.has(domain)) continue;
      seen.add(domain);
      candidates.push({ domain, seed: domain, mutation: "substitution" });
    }
    log(`Loaded ${candidates.length} candidates from ${opts.file}`);
  } else {
    const seeds = opts.brands ?? [...DEFAULT_TYPOSQUAT_SEEDS];
    candidates = generateTyposForSeeds(
      seeds,
      opts.includeExisting ? [] : existing
    );
    log(
      `Generated ${candidates.length} unique typo candidates from ${seeds.length} seed brand(s) ` +
        `(excluding ${opts.includeExisting ? 0 : existing.length} existing)`
    );
  }

  if (opts.limit != null && candidates.length > opts.limit) {
    candidates = candidates.slice(0, opts.limit);
    log(`Capped candidate list to --limit=${opts.limit}`);
  }

  const startedAt = Date.now();
  const records = await resolveCandidates(
    candidates,
    opts.concurrency,
    opts.dnsServers,
    log
  );
  const elapsedSec = ((Date.now() - startedAt) / 1000).toFixed(1);

  const tier1 = records.filter((r) => r.classification.tier === "tier1");
  const tier2 = records.filter((r) => r.classification.tier === "tier2");
  const defensive = records.filter((r) => r.classification.tier === "defensive");
  const unclassified = records.filter(
    (r) => r.classification.tier === "unclassified"
  );
  const unresolved = records.filter((r) => r.classification.tier === "unresolved");

  const matched = opts.tier === "all" ? [...tier1, ...tier2] : tier1;
  matched.sort(
    (a, b) =>
      a.classification.tier.localeCompare(b.classification.tier) ||
      (a.classification.matchReason ?? "").localeCompare(
        b.classification.matchReason ?? ""
      ) ||
      a.seed.localeCompare(b.seed) ||
      a.domain.localeCompare(b.domain)
  );

  log(
    `\nCompleted in ${elapsedSec}s: tier1=${tier1.length}, tier2=${tier2.length}, ` +
      `defensive=${defensive.length}, unclassified=${unclassified.length}, unresolved=${unresolved.length}`
  );

  if (opts.out) {
    const payload = {
      generatedAt: new Date().toISOString(),
      summary: {
        checked: records.length,
        tier1: tier1.length,
        tier2: tier2.length,
        defensive: defensive.length,
        unclassified: unclassified.length,
        unresolved: unresolved.length,
      },
      matched: matched.map((r) => ({
        domain: r.domain,
        seed: r.seed,
        mutation: r.mutation,
        tier: r.classification.tier,
        matchReason: r.classification.matchReason,
        nsParents: r.classification.nsParents,
        ips: r.classification.ips,
      })),
    };
    await fs.writeFile(opts.out, JSON.stringify(payload, null, 2) + "\n", "utf8");
    log(`Wrote report to ${opts.out}`);
  }

  if (opts.json) {
    console.log(JSON.stringify(matched.map((r) => r.domain), null, 2));
    return;
  }

  if (opts.auditExisting) {
    console.log("\n=== UNRESOLVED / DEFENSIVE EXISTING DOMAINS ===");
    for (const r of [...unresolved, ...defensive]) {
      console.log(
        `${r.domain.padEnd(24)} ${r.classification.tier.padEnd(11)} ` +
          `ns=${r.classification.nsParents.join(",") || "NONE"} ip=${r.classification.ips[0] ?? "NONE"}`
      );
    }
    return;
  }

  // Group matched hits by NS/IP matchReason
  const byReason = new Map<string, DiscoveryRecord[]>();
  for (const r of matched) {
    const key = `${r.classification.tier}:${r.classification.matchReason ?? "unknown"}`;
    const list = byReason.get(key) ?? [];
    list.push(r);
    byReason.set(key, list);
  }

  console.log(`\n=== MATCHED CANDIDATES (${matched.length}) BY FINGERPRINT ===`);
  for (const [key, list] of [...byReason.entries()].sort(
    (a, b) => b[1].length - a[1].length
  )) {
    console.log(
      `  ${key.padEnd(32)} count=${String(list.length).padStart(3)}  sample: ${list
        .slice(0, 6)
        .map((r) => r.domain)
        .join(", ")}`
    );
  }

  // Group matched hits by seed brand
  const bySeed = new Map<string, DiscoveryRecord[]>();
  for (const r of matched) {
    const list = bySeed.get(r.seed) ?? [];
    list.push(r);
    bySeed.set(r.seed, list);
  }

  console.log(`\n=== MATCHED CANDIDATES BY BRAND ===`);
  for (const [seed, list] of [...bySeed.entries()].sort(
    (a, b) => b[1].length - a[1].length
  )) {
    console.log(
      `  ${seed.padEnd(20)} count=${String(list.length).padStart(3)}  ${list
        .slice(0, 8)
        .map((r) => r.domain)
        .join(", ")}${list.length > 8 ? ` (+${list.length - 8} more)` : ""}`
    );
  }

  // Surface recurring unclassified NS fleets (>= 5 live typo hits) so we spot new parking networks
  const byUnknownNs = new Map<string, DiscoveryRecord[]>();
  for (const r of unclassified) {
    for (const ns of r.classification.nsParents) {
      const list = byUnknownNs.get(ns) ?? [];
      list.push(r);
      byUnknownNs.set(ns, list);
    }
  }
  const recurringUnknown = [...byUnknownNs.entries()]
    .filter(([, list]) => list.length >= 5)
    .sort((a, b) => b[1].length - a[1].length)
    .slice(0, 15);

  if (recurringUnknown.length > 0) {
    console.log(`\n=== RECURRING UNCLASSIFIED NS (>=5 LIVE TYPOS) ===`);
    for (const [ns, list] of recurringUnknown) {
      console.log(
        `  ${ns.padEnd(30)} count=${String(list.length).padStart(3)}  sample: ${list
          .slice(0, 5)
          .map((r) => r.domain)
          .join(", ")}`
      );
    }
  }
}

main().catch((err) => {
  console.error("Typosquat discovery failed:", err);
  process.exit(1);
});
