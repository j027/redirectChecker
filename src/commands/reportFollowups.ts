import { CommandDefinition } from "./commands.js";
import {
  SlashCommandBuilder,
  EmbedBuilder,
  ChatInputCommandInteraction,
} from "discord.js";
import pool from "../dbPool.js";
import {
  formatTimeDifference,
  formatUrl,
} from "../utils/discordFormatting.js";

const ORIGINS = ["redirect_checker", "hunter", "other"] as const;
const STATUSES = ["active", "completed", "expired", "archived", "not_found", "failed"] as const;
const CHANNELS = ["netcraft", "web_risk", "crdf", "urlscan", "cloudflare_urlscan"] as const;

interface FollowupRow {
  id: number;
  channel: string;
  status: string;
  origin: string;
  url: string;
  reported_at: Date;
  expires_at: Date;
  last_checked_at: Date | null;
  next_check_at: Date;
  last_error: string | null;
  submission_uuid: string | null;
  submission_state: string | null;
  url_state: string | null;
  first_suspicious_at: Date | null;
  first_malicious_at: Date | null;
  already_flagged_at: Date | null;
  credited: boolean | null;
  credited_at: Date | null;
  tag_names: string[] | null;
  takedown_state: string | null;
  first_takedown_seen_at: Date | null;
  takedown_resolved_at: Date | null;
  takedown_link: string | null;
  incident_report_url: string | null;
  operation_name: string | null;
  operation_state: string | null;
  operation_done: boolean | null;
  operation_update_time: Date | null;
  operation_completed_at: Date | null;
  operation_threat_types: string[] | null;
  listed_at: Date | null;
  closed_at: Date | null;
  closed_reason: string | null;
  safe_browsing_flagged_at: Date | null;
  crdf_ref: string | null;
  crdf_report_url: string | null;
  crdf_submission_state: string | null;
  crdf_url_state: string | null;
  crdf_verdict: string | null;
  crdf_added: boolean | null;
  crdf_flagged_at: Date | null;
  crdf_completed_at: Date | null;
  scan_id: string | null;
  scanner_result_url: string | null;
  scan_status: string | null;
  scanner_malicious: boolean | null;
  scanner_score: number | null;
  scanner_verdict_label: string | null;
  scanner_categories: string[] | null;
  scanner_brands: string[] | null;
  scanner_tags: string[] | null;
  scanner_http_status: number | null;
  scan_finished_at: Date | null;
}

interface SummaryRow {
  total: number;
  active: number;
  completed: number;
  expired: number;
  malicious: number;
  credited: number;
  takedowns: number;
  resolved: number;
  median_seconds_to_flag: number | null;
  webrisk_succeeded: number;
  webrisk_closed: number;
  webrisk_safe_browsing_flags: number;
  webrisk_median_seconds: number | null;
  crdf_total: number;
  crdf_accepted: number;
  crdf_malicious: number;
  crdf_rejected: number;
  scanner_total: number;
  scanner_completed: number;
  scanner_malicious: number;
}

export const reportFollowupsCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("report_followups")
    .setDescription("Shows report status, credit, and takedown follow-ups")
    .addStringOption((option) =>
      option
        .setName("channel")
        .setDescription("Filter by report channel")
        .setRequired(false)
        .addChoices(...CHANNELS.map((channel) => ({ name: channel, value: channel })))
    )
    .addStringOption((option) =>
      option
        .setName("origin")
        .setDescription("Filter by report origin")
        .setRequired(false)
        .addChoices(...ORIGINS.map((origin) => ({ name: origin, value: origin })))
    )
    .addStringOption((option) =>
      option
        .setName("status")
        .setDescription("Filter by follow-up status")
        .setRequired(false)
        .addChoices(...STATUSES.map((status) => ({ name: status, value: status })))
    )
    .addStringOption((option) =>
      option
        .setName("url")
        .setDescription("Filter by the exact reported URL")
        .setRequired(false)
    )
    .addIntegerOption((option) =>
      option
        .setName("days")
        .setDescription("Lookback window in days (default 7, max 90)")
        .setRequired(false)
        .setMinValue(1)
        .setMaxValue(90)
    )
    .addIntegerOption((option) =>
      option
        .setName("limit")
        .setDescription("Number of rows to show (default 10, max 20)")
        .setRequired(false)
        .setMinValue(1)
        .setMaxValue(20)
    )
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });

    const channel = interaction.options.getString("channel");
    const origin = interaction.options.getString("origin");
    const status = interaction.options.getString("status");
    const url = interaction.options.getString("url");
    const days = interaction.options.getInteger("days") ?? 7;
    const limit = interaction.options.getInteger("limit") ?? 10;
    const now = new Date();

    try {
      const [rowsResult, summaryResult] = await Promise.all([
        pool.query<FollowupRow>(
          `SELECT f.id, f.channel, f.status, f.origin, f.url, f.reported_at,
                  f.expires_at, f.last_checked_at, f.next_check_at, f.last_error,
                  n.submission_uuid, n.submission_state, n.url_state,
                  n.first_suspicious_at, n.first_malicious_at,
                  n.already_flagged_at, n.credited, n.credited_at,
                  n.tag_names, n.takedown_state, n.first_takedown_seen_at,
                  n.takedown_resolved_at, n.takedown_link,
                  n.incident_report_url,
                  w.operation_name, w.operation_state, w.operation_done,
                  w.operation_update_time, w.operation_completed_at,
                  w.operation_threat_types, w.listed_at, w.closed_at,
                  w.closed_reason, w.safe_browsing_flagged_at,
                  c.submission_ref AS crdf_ref,
                  c.report_url AS crdf_report_url,
                  c.submission_state AS crdf_submission_state,
                  c.url_state AS crdf_url_state,
                  c.verdict AS crdf_verdict,
                  c.added_to_database AS crdf_added,
                  c.first_flagged_at AS crdf_flagged_at,
                  c.completed_at AS crdf_completed_at,
                  s.scan_id,
                  s.result_url AS scanner_result_url,
                  s.scan_status,
                  s.malicious AS scanner_malicious,
                  s.score AS scanner_score,
                  s.verdict_label AS scanner_verdict_label,
                  s.categories AS scanner_categories,
                  s.brands AS scanner_brands,
                  s.tags AS scanner_tags,
                  s.http_status AS scanner_http_status,
                  s.scan_finished_at
           FROM report_followups f
           JOIN report_submissions rs ON rs.id = f.report_submission_id
           LEFT JOIN netcraft_report_followups n ON n.followup_id = f.id
           LEFT JOIN webrisk_report_followups w ON w.followup_id = f.id
           LEFT JOIN crdf_report_followups c ON c.followup_id = f.id
           LEFT JOIN scanner_report_followups s ON s.followup_id = f.id
           WHERE ($1::text IS NULL OR f.channel = $1)
             AND ($2::text IS NULL OR f.origin = $2)
             AND ($3::text IS NULL OR f.status = $3)
             AND ($4::text IS NULL OR f.url = $4)
             AND f.reported_at > now() - make_interval(days => $5::int)
           ORDER BY f.reported_at DESC
           LIMIT $6`,
          [channel, origin, status, url, days, limit]
        ),
        pool.query<SummaryRow>(
          `SELECT count(*)::int AS total,
                  count(*) FILTER (WHERE f.status = 'active')::int AS active,
                  count(*) FILTER (WHERE f.status = 'completed')::int AS completed,
                  count(*) FILTER (WHERE f.status = 'expired')::int AS expired,
                  count(*) FILTER (WHERE n.url_state = 'malicious')::int AS malicious,
                  count(*) FILTER (WHERE n.credited)::int AS credited,
                  count(*) FILTER (
                    WHERE n.takedown_state IS NOT NULL
                      AND n.takedown_state <> 'not injected'
                  )::int AS takedowns,
                  count(*) FILTER (WHERE n.takedown_state = 'resolved')::int AS resolved,
                  percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY EXTRACT(EPOCH FROM (n.first_malicious_at - f.reported_at))
                  ) FILTER (
                    WHERE n.first_malicious_at IS NOT NULL
                      AND n.first_malicious_at > f.reported_at
                  ) AS median_seconds_to_flag,
                  count(*) FILTER (WHERE w.operation_state = 'SUCCEEDED')::int AS webrisk_succeeded,
                  count(*) FILTER (WHERE w.operation_state = 'CLOSED')::int AS webrisk_closed,
                  count(*) FILTER (WHERE w.safe_browsing_flagged_at IS NOT NULL)::int AS webrisk_safe_browsing_flags,
                  percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY EXTRACT(EPOCH FROM (w.operation_completed_at - f.reported_at))
                  ) FILTER (
                    WHERE w.operation_completed_at IS NOT NULL
                  ) AS webrisk_median_seconds,
                  count(*) FILTER (WHERE f.channel = 'crdf')::int AS crdf_total,
                  count(*) FILTER (WHERE c.url_state = 'accepted')::int AS crdf_accepted,
                  count(*) FILTER (WHERE c.verdict = 'malicious')::int AS crdf_malicious,
                  count(*) FILTER (WHERE c.url_state = 'rejected')::int AS crdf_rejected,
                  count(*) FILTER (
                    WHERE f.channel IN ('urlscan', 'cloudflare_urlscan')
                  )::int AS scanner_total,
                  count(*) FILTER (WHERE s.scan_status = 'completed')::int AS scanner_completed,
                  count(*) FILTER (WHERE s.malicious IS TRUE)::int AS scanner_malicious
           FROM report_followups f
           JOIN report_submissions rs ON rs.id = f.report_submission_id
           LEFT JOIN netcraft_report_followups n ON n.followup_id = f.id
           LEFT JOIN webrisk_report_followups w ON w.followup_id = f.id
           LEFT JOIN crdf_report_followups c ON c.followup_id = f.id
           LEFT JOIN scanner_report_followups s ON s.followup_id = f.id
           WHERE ($1::text IS NULL OR f.channel = $1)
             AND ($2::text IS NULL OR f.origin = $2)
             AND ($3::text IS NULL OR f.status = $3)
             AND ($4::text IS NULL OR f.url = $4)
             AND f.reported_at > now() - make_interval(days => $5::int)`,
          [channel, origin, status, url, days]
        ),
      ]);

      const rows = rowsResult.rows;
      if (rows.length === 0) {
        await interaction.editReply("No report follow-ups found.");
        return;
      }

      const embed = new EmbedBuilder()
        .setTitle("📬 Report Follow-ups")
        .setColor(0x3498db)
        .setTimestamp();

      for (const row of rows) {
        const display = formatUrl(row.url);
        const lines = [
          `Channel: \`${row.channel}\` · Status: \`${row.status}\``,
          `Submitted ${formatTimeDifference(row.reported_at, now)} ago`,
        ];

        if (row.channel === "web_risk") {
          addWebRiskLines(row, lines);
        } else if (row.channel === "crdf") {
          addCrdfLines(row, lines);
        } else if (
          row.channel === "urlscan" ||
          row.channel === "cloudflare_urlscan"
        ) {
          addScannerLines(row, lines);
        } else {
          addNetcraftLines(row, lines);
        }

        if (row.last_checked_at != null) {
          const checked = formatTimeDifference(row.last_checked_at, now);
          const next =
            row.status === "active"
              ? ` · next in ${formatTimeDifference(now, row.next_check_at)}`
              : "";
          lines.push(`Checked ${checked} ago${next}`);
        }

        if (row.last_error != null) {
          lines.push(`Last error: ${truncate(row.last_error, 120)}`);
        }

        embed.addFields({
          name: truncate(`${row.origin} · ${display.display}`, 256),
          value: truncate(lines.join("\n"), 1024),
          inline: false,
        });
      }

      const summary = summaryResult.rows[0];
      if (summary != null) {
        const parts = [
          `${summary.total} tracked`,
          `${summary.active} active`,
          `${summary.completed} completed`,
          `${summary.expired} expired`,
        ];
        if (summary.malicious > 0 || summary.credited > 0 || summary.takedowns > 0) {
          parts.push(
            `Netcraft: ${summary.malicious} malicious, ${summary.credited} credited, ${summary.takedowns} takedowns`
          );
        }
        if (summary.webrisk_succeeded > 0 || summary.webrisk_closed > 0) {
          parts.push(
            `Web Risk: ${summary.webrisk_succeeded} listed, ${summary.webrisk_closed} closed, ${summary.webrisk_safe_browsing_flags} Safe Browsing flags`
          );
        }
        if (summary.crdf_total > 0) {
          parts.push(
            `CRDF: ${summary.crdf_accepted} accepted, ${summary.crdf_malicious} malicious, ${summary.crdf_rejected} rejected`
          );
        }
        if (summary.scanner_total > 0) {
          parts.push(
            `Scanners: ${summary.scanner_completed} finished, ${summary.scanner_malicious} malicious`
          );
        }
        if (summary.median_seconds_to_flag != null) {
          parts.push(
            `Netcraft median flag ${formatSeconds(Number(summary.median_seconds_to_flag))}`
          );
        }
        if (summary.webrisk_median_seconds != null) {
          parts.push(
            `Web Risk median completion ${formatSeconds(Number(summary.webrisk_median_seconds))}`
          );
        }
        embed.setFooter({ text: parts.join(" · ").slice(0, 2048) });
      }

      await interaction.editReply({ embeds: [embed] });
    } catch (error) {
      console.error("Error fetching report follow-ups:", error);
      await interaction.editReply("There was an error fetching report follow-ups.");
    }
  },
};

function addNetcraftLines(
  row: FollowupRow,
  lines: string[]
): void {
  const netcraftState = row.url_state ?? row.submission_state;
  if (netcraftState != null) {
    lines.push(`Netcraft: \`${netcraftState}\``);
  }
  if (row.tag_names != null && row.tag_names.length > 0) {
    lines.push(`Tags: ${row.tag_names.join(", ")}`);
  }

  if (row.already_flagged_at != null) {
    lines.push(
      `Already malicious ${formatTimeDifference(row.already_flagged_at, row.reported_at)} before report`
    );
  } else if (row.first_malicious_at != null) {
    lines.push(
      `Malicious after ${formatTimeDifference(row.reported_at, row.first_malicious_at)}`
    );
  } else if (row.first_suspicious_at != null) {
    lines.push(
      `Suspicious after ${formatTimeDifference(row.reported_at, row.first_suspicious_at)}`
    );
  }

  const malicious = row.url_state?.toLowerCase() === "malicious";
  if (row.credited) {
    lines.push("🏆 Credited");
  } else if (malicious) {
    lines.push("Not credited");
  } else {
    lines.push("Not credited yet");
  }

  if (row.takedown_state != null) {
    const takedownLabel =
      row.takedown_state.toLowerCase() === "not injected"
        ? "no takedown"
        : row.takedown_state;
    lines.push(`Takedown: \`${takedownLabel}\``);
    if (row.first_takedown_seen_at != null) {
      lines.push(
        `Takedown seen ${formatTimeDifference(row.reported_at, row.first_takedown_seen_at)} after report`
      );
    }
  }

  const links: string[] = [];
  if (row.submission_uuid != null) {
    links.push(
      `[submission](https://report.netcraft.com/submission/${row.submission_uuid})`
    );
  }
  if (row.takedown_link != null) {
    links.push(`[takedown](${row.takedown_link})`);
  }
  if (row.incident_report_url != null) {
    links.push(`[incident](${row.incident_report_url})`);
  }
  if (links.length > 0) {
    lines.push(links.join(" · "));
  }
}

function addWebRiskLines(
  row: FollowupRow,
  lines: string[]
): void {
  lines.push(`Web Risk: \`${row.operation_state ?? "unknown"}\``);

  if (row.operation_completed_at != null) {
    lines.push(
      `Completed ${formatTimeDifference(row.reported_at, row.operation_completed_at)} after report`
    );
  }

  if (row.operation_state === "SUCCEEDED") {
    lines.push(
      `Listed: ${row.operation_threat_types?.length ? row.operation_threat_types.join(", ") : "yes"}`
    );
  } else if (row.operation_state === "CLOSED") {
    if (row.closed_at != null) {
      lines.push(
        `Closed ${formatTimeDifference(row.reported_at, row.closed_at)} after report — not listed`
      );
    } else {
      lines.push("Closed — not listed");
    }
    if (row.closed_reason != null) {
      lines.push(`Reason: \`${row.closed_reason}\``);
    }
  } else if (
    row.operation_state === "FAILED" ||
    row.operation_state === "CANCELLED"
  ) {
    lines.push("Operation did not complete successfully");
  }

  if (row.safe_browsing_flagged_at != null) {
    lines.push(
      `Safe Browsing: flagged after ${formatTimeDifference(row.reported_at, row.safe_browsing_flagged_at)}`
    );
  } else {
    lines.push("Safe Browsing: not flagged yet");
  }

  if (row.operation_name != null) {
    lines.push(`Operation: \`${truncate(row.operation_name, 100)}\``);
  }
}

function addCrdfLines(
  row: FollowupRow,
  lines: string[]
): void {
  const statusParts: string[] = [];
  if (row.crdf_submission_state != null) {
    statusParts.push(`submission: \`${row.crdf_submission_state}\``);
  }
  if (row.crdf_url_state != null) {
    statusParts.push(`url: \`${row.crdf_url_state}\``);
  }
  if (row.crdf_verdict != null) {
    statusParts.push(`verdict: \`${row.crdf_verdict}\``);
  }
  lines.push(
    statusParts.length > 0 ? `CRDF: ${statusParts.join(" · ")}` : "CRDF: `pending`"
  );

  if (row.crdf_added) {
    lines.push("✅ Added to CRDF database");
  }

  if (row.crdf_flagged_at != null) {
    lines.push(
      `Flagged after ${formatTimeDifference(row.reported_at, row.crdf_flagged_at)}`
    );
  } else if (row.crdf_completed_at != null) {
    lines.push(
      `Completed ${formatTimeDifference(row.reported_at, row.crdf_completed_at)} after report`
    );
  }

  if (row.crdf_report_url != null) {
    lines.push(`[CRDF report](${row.crdf_report_url})`);
  } else if (row.crdf_ref != null) {
    lines.push(`Ref: \`${row.crdf_ref}\``);
  }
}

function addScannerLines(
  row: FollowupRow,
  lines: string[]
): void {
  const label = row.channel === "urlscan" ? "URLScan" : "Cloudflare Scanner";
  const verdict = row.scanner_verdict_label ?? row.scan_status ?? "pending";
  const scorePart =
    row.scanner_score != null ? ` (score ${row.scanner_score})` : "";
  const httpPart =
    row.scanner_http_status != null ? ` · HTTP ${row.scanner_http_status}` : "";
  lines.push(`${label}: \`${verdict}\`${scorePart}${httpPart}`);

  if (row.scanner_categories != null && row.scanner_categories.length > 0) {
    lines.push(`Categories: ${row.scanner_categories.join(", ")}`);
  }
  if (row.scanner_brands != null && row.scanner_brands.length > 0) {
    lines.push(`Brands: ${row.scanner_brands.join(", ")}`);
  }
  if (row.scanner_tags != null && row.scanner_tags.length > 0) {
    lines.push(`Tags: ${row.scanner_tags.join(", ")}`);
  }

  if (row.scan_finished_at != null) {
    lines.push(
      `Finished ${formatTimeDifference(row.reported_at, row.scan_finished_at)} after report`
    );
  }

  if (row.scanner_result_url != null) {
    lines.push(`[result](${row.scanner_result_url})`);
  } else if (row.scan_id != null) {
    lines.push(`Scan ID: \`${row.scan_id}\``);
  }
}

function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 3)}...` : value;
}

function formatSeconds(value: number): string {
  if (!Number.isFinite(value)) {
    return "n/a";
  }
  if (value < 60) {
    return `${Math.round(value)}s`;
  }
  if (value < 3600) {
    return `${Math.round(value / 60)}m`;
  }
  if (value < 86400) {
    return `${(value / 3600).toFixed(1)}h`;
  }
  return `${(value / 86400).toFixed(1)}d`;
}
