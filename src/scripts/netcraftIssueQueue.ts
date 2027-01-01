import path from "path";
import { fileURLToPath } from "url";
import pool from "../dbPool.js";
import {
  claimNetcraftIssueCandidate,
  fetchUrlscanInvestigationDetails,
  getNetcraftIssueCandidate,
  getNetcraftIssueQueueStats,
  listNetcraftIssueCandidates,
  reclaimStaleNetcraftIssueClaims,
  rejectNetcraftIssueCandidate,
  submitNetcraftIssue,
  type NetcraftIssueCandidateStatus,
  type NetcraftIssueReviewerType,
} from "../services/followups/netcraftIssueService.js";
import { autoReviewPendingNetcraftIssues } from "../services/followups/netcraftIssueAutoReviewer.js";

const VALID_STATUSES = new Set<string>([
  "candidate",
  "in_review",
  "submitted",
  "rejected",
  "failed",
  "resolved",
  "no_effect",
  "all",
]);

export function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

export function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

export function parseReviewerType(
  raw: string | undefined,
): NetcraftIssueReviewerType {
  return raw === "human" ? "human" : "agent";
}

export function parseCandidateId(raw: string | undefined): number {
  const id = Number(raw);
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new Error(`Invalid candidate ID: ${raw ?? "(missing)"}`);
  }
  return id;
}

export function parseIssueQueueStatus(
  raw: string | undefined,
): NetcraftIssueCandidateStatus | "all" {
  const normalized = (raw ?? "candidate").trim().toLowerCase();
  if (normalized === "pending") {
    return "candidate";
  }
  if (!VALID_STATUSES.has(normalized)) {
    throw new Error(
      `Invalid status "${raw}". Expected one of: candidate, in_review, submitted, rejected, failed, resolved, no_effect, all.`,
    );
  }
  return normalized as NetcraftIssueCandidateStatus | "all";
}

export function extractUrlscanUuidFromLinks(
  evidence: Record<string, unknown>,
): string | null {
  const links =
    evidence.links != null && typeof evidence.links === "object"
      ? (evidence.links as Record<string, unknown>)
      : null;
  const urlscanUrl = links?.urlscan;
  if (typeof urlscanUrl !== "string") {
    return null;
  }
  const match = urlscanUrl.match(/\/result\/([^/?#]+)/);
  return match?.[1] ?? null;
}

function printUsage(): void {
  console.log(`Usage: netcraftIssueQueue <command> [options]

Commands:
  list [--status candidate|in_review|submitted|rejected|failed|resolved|no_effect|all] [--limit 20] [--reclaim-stale] [--json]
  inspect <id> [--fetch-urlscan] [--json]
  claim <id> [--reviewer agent|human]
  submit <id> [--notes "<audit note>"] [--reviewer agent|human] [--json]
  reject <id> [--notes "<reason>"] [--reviewer agent|human] [--json]
  auto-review [--limit 10] [--dry-run] [--include-manual] [--delay-ms 1500] [--json]
  reclaim [--max-age-minutes 45] [--json]
  stats [--json]
`);
}

function formatPercent(value: unknown): string {
  return typeof value === "number" && Number.isFinite(value)
    ? `${(value * 100).toFixed(1)}%`
    : "n/a";
}

async function runCli(argv: string[]): Promise<void> {
  const [command, ...rest] = argv;
  if (!command || command === "--help" || command === "-h") {
    printUsage();
    return;
  }

  const jsonOutput = hasFlag(rest, "--json");

  switch (command) {
    case "list": {
      if (hasFlag(rest, "--reclaim-stale")) {
        const maxAge = Number(getFlag(rest, "--max-age-minutes") ?? "45") || 45;
        await reclaimStaleNetcraftIssueClaims(maxAge);
      }

      const status = parseIssueQueueStatus(getFlag(rest, "--status"));
      const limit = Number(getFlag(rest, "--limit") ?? "20") || 20;
      const candidates = await listNetcraftIssueCandidates({ status, limit });

      if (jsonOutput) {
        console.log(JSON.stringify(candidates, null, 2));
        return;
      }

      if (candidates.length === 0) {
        console.log(`No Netcraft issue candidates with status="${status}".`);
        return;
      }

      console.log(
        `Netcraft issue candidates (${status}, showing ${candidates.length}):`,
      );
      for (const c of candidates) {
        const dm =
          c.evidence.decision_model != null &&
          typeof c.evidence.decision_model === "object"
            ? (c.evidence.decision_model as Record<string, unknown>)
            : {};
        const clf =
          c.evidence.classifier != null &&
          typeof c.evidence.classifier === "object"
            ? (c.evidence.classifier as Record<string, unknown>)
            : {};
        console.log(
          `#${c.id} [${c.status}] (${c.reason ?? "unknown"}, netcraft="${c.netcraft_url_state ?? "unknown"}") drex=${formatPercent(dm.target_probability)} onnx=${formatPercent(clf.confidence)}`,
        );
        console.log(`   URL:        ${c.url}`);
        console.log(`   Screenshot: ${c.screenshot_path ?? "(missing)"}`);
        if (c.phones.length > 0) {
          console.log(`   Phones:     ${c.phones.join(", ")}`);
        }
        if (c.campaign_id != null) {
          console.log(`   Campaign:   #${c.campaign_id}`);
        }
        if (c.reviewer_type || c.reviewer_notes) {
          console.log(
            `   Review:     ${c.reviewer_type ?? "unknown"}${c.reviewer_notes ? ` — ${c.reviewer_notes}` : ""}`,
          );
        }
      }
      return;
    }

    case "inspect": {
      const id = parseCandidateId(rest[0]);
      const candidate = await getNetcraftIssueCandidate(id);
      if (candidate == null) {
        console.error(`Candidate #${id} not found.`);
        process.exitCode = 1;
        return;
      }

      const fetchUrlscan = hasFlag(rest, "--fetch-urlscan");
      const urlscanUuid = extractUrlscanUuidFromLinks(candidate.evidence);
      const urlscanDetails =
        fetchUrlscan && urlscanUuid != null
          ? await fetchUrlscanInvestigationDetails(urlscanUuid)
          : null;

      if (jsonOutput) {
        console.log(JSON.stringify({ candidate, urlscanDetails }, null, 2));
        return;
      }

      console.log(`=== Netcraft Issue Candidate #${candidate.id} ===`);
      console.log(
        `Status:       ${candidate.status} (reviewer=${candidate.reviewer_type ?? "none"})`,
      );
      console.log(`URL:          ${candidate.url}`);
      console.log(`Reason:       ${candidate.reason ?? "unknown"}`);
      console.log(
        `Netcraft:     ${candidate.netcraft_url_state ?? "unknown"} (${candidate.submission_uuid})`,
      );
      console.log(`Source:       ${candidate.discovery_source ?? "unknown"}`);
      console.log(`Screenshot:   ${candidate.screenshot_path ?? "(missing)"}`);
      if (candidate.phones.length > 0) {
        console.log(`Phones:       ${candidate.phones.join(", ")}`);
      }
      if (candidate.campaign_id != null) {
        console.log(`Campaign:     #${candidate.campaign_id}`);
      }
      if (candidate.infra != null) {
        console.log(
          `Infra:        ip=${candidate.infra.primary_ip ?? "n/a"} asn=${candidate.infra.asn ?? "n/a"} org=${candidate.infra.as_org ?? "n/a"} edge=${candidate.infra.edge_provider ?? "direct"} registrar=${candidate.infra.registrar ?? "n/a"}`,
        );
      }
      if (candidate.reviewer_notes) {
        console.log(`Notes:        ${candidate.reviewer_notes}`);
      }
      const additionalInfo = candidate.payload?.additional_info;
      if (typeof additionalInfo === "string" && additionalInfo.length > 0) {
        console.log("\n--- Standard additional_info ---");
        console.log(additionalInfo);
      }
      if (urlscanDetails != null) {
        console.log("\n--- Live URLScan Investigation Details ---");
        console.log(JSON.stringify(urlscanDetails, null, 2));
      }
      return;
    }

    case "claim": {
      const id = parseCandidateId(rest[0]);
      const reviewerType = parseReviewerType(getFlag(rest, "--reviewer"));
      const ok = await claimNetcraftIssueCandidate(id, reviewerType);
      console.log(
        ok
          ? `Claimed candidate #${id} for ${reviewerType} review.`
          : `Could not claim candidate #${id} (not found or not candidate/failed).`,
      );
      if (!ok) process.exitCode = 1;
      return;
    }

    case "submit": {
      const id = parseCandidateId(rest[0]);
      const reviewerType = parseReviewerType(getFlag(rest, "--reviewer"));
      const reviewerNotes = getFlag(rest, "--notes");

      const result = await submitNetcraftIssue(id, {
        reviewerType,
        reviewerNotes,
      });

      if (jsonOutput) {
        console.log(JSON.stringify(result, null, 2));
      } else {
        console.log(
          `${result.ok ? "OK" : "FAILED"} #${id}: ${result.message} (HTTP ${result.status})`,
        );
      }
      if (!result.ok) process.exitCode = 1;
      return;
    }

    case "reject":
    case "dismiss": {
      const id = parseCandidateId(rest[0]);
      const reviewerType = parseReviewerType(getFlag(rest, "--reviewer"));
      const reviewerNotes = getFlag(rest, "--notes") ?? "rejected";
      const ok = await rejectNetcraftIssueCandidate(id, {
        reviewerType,
        reviewerNotes,
      });

      if (jsonOutput) {
        console.log(
          JSON.stringify({ ok, id, reviewerType, reviewerNotes }, null, 2),
        );
      } else {
        console.log(
          ok
            ? `Rejected candidate #${id} (${reviewerType}): ${reviewerNotes}`
            : `Could not reject candidate #${id} (not found or already closed).`,
        );
      }
      if (!ok) process.exitCode = 1;
      return;
    }

    case "auto-review": {
      const limitRaw = getFlag(rest, "--limit");
      const limit = limitRaw != null ? Number(limitRaw) : undefined;
      const delayRaw = getFlag(rest, "--delay-ms");
      const delayMs = delayRaw != null ? Number(delayRaw) : undefined;
      const dryRun = hasFlag(rest, "--dry-run");
      const includeManualDeferred = hasFlag(rest, "--include-manual");

      const summary = await autoReviewPendingNetcraftIssues({
        limit: limit != null && Number.isFinite(limit) ? limit : undefined,
        delayMs: delayMs != null && Number.isFinite(delayMs) ? delayMs : undefined,
        dryRun,
        includeManualDeferred,
      });

      if (jsonOutput) {
        console.log(JSON.stringify(summary, null, 2));
      } else if (!summary.enabled) {
        console.log(
          "Netcraft decision-model auto-review is disabled or openRouterApiKey is missing.",
        );
      } else {
        console.log(
          `Auto-review${dryRun ? " (dry-run)" : ""}: scanned=${summary.scanned} reviewed=${summary.reviewed} submitted=${summary.submitted} rejected=${summary.rejected} manual=${summary.deferredManual} errors=${summary.transientErrors} cost=$${summary.totalCostUsd.toFixed(5)}${summary.stoppedOnRateLimit ? " [stopped on HTTP 429]" : ""}`,
        );
        for (const item of summary.items) {
          console.log(
            `  #${item.id} [${item.action}]${item.model ? ` model=${item.model}` : ""}${item.notes ? ` — ${item.notes}` : ""}${item.error ? ` (error: ${item.error})` : ""}`,
          );
        }
      }
      return;
    }

    case "reclaim": {
      const maxAge = Number(getFlag(rest, "--max-age-minutes") ?? "45") || 45;
      const reclaimed = await reclaimStaleNetcraftIssueClaims(maxAge);
      if (jsonOutput) {
        console.log(JSON.stringify({ reclaimed, maxAgeMinutes: maxAge }));
      } else {
        console.log(
          `Reclaimed ${reclaimed} stale in_review candidate(s) older than ${maxAge} minute(s).`,
        );
      }
      return;
    }

    case "stats": {
      const stats = await getNetcraftIssueQueueStats();
      if (jsonOutput) {
        console.log(JSON.stringify(stats, null, 2));
        return;
      }
      console.log("========================================");
      console.log("  Netcraft Issue Review Queue Stats");
      console.log("========================================");
      console.log(`Candidate:  ${stats.candidate}`);
      console.log(`In Review:  ${stats.inReview}`);
      console.log(`Submitted:  ${stats.submitted}`);
      console.log(`Resolved:   ${stats.resolved} (overturned)`);
      console.log(`No Effect:  ${stats.noEffect}`);
      console.log(`Rejected:   ${stats.rejected}`);
      console.log(`Failed:     ${stats.failed}`);
      console.log(`Total:      ${stats.total}`);
      console.log(
        `Reviewers:  agent=${stats.byReviewer.agent} human=${stats.byReviewer.human} unattributed=${stats.byReviewer.unattributed}`,
      );
      console.log("========================================");
      return;
    }

    default:
      console.error(`Unknown command: ${command}`);
      printUsage();
      process.exitCode = 1;
  }
}

const isMainModule =
  process.argv[1] != null &&
  path.resolve(process.argv[1]) ===
    path.resolve(fileURLToPath(import.meta.url));

if (isMainModule) {
  runCli(process.argv.slice(2))
    .catch((error) => {
      console.error(`[netcraft-issue-queue] Error: ${error}`);
      process.exitCode = 1;
    })
    .finally(async () => {
      await pool.end().catch(() => {});
    });
}
