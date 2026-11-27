import { CommandDefinition } from "./commands.js";
import {
  SlashCommandBuilder,
  EmbedBuilder,
  ChatInputCommandInteraction,
} from "discord.js";
import pool from "../dbPool.js";
import {
  EMOJI,
  formatTimeDifference,
  formatUrl,
} from "../utils/discordFormatting.js";

const ORIGINS = ["redirect_checker", "hunter", "other"] as const;
const STATUSES = ["active", "expired", "archived", "not_found", "failed"] as const;

interface FollowupRow {
  id: number;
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
}

interface SummaryRow {
  total: number;
  active: number;
  expired: number;
  malicious: number;
  credited: number;
  takedowns: number;
  resolved: number;
  median_seconds_to_flag: number | null;
}

export const reportFollowupsCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("report_followups")
    .setDescription("Shows Netcraft report status, credit, and takedown follow-ups")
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

    const origin = interaction.options.getString("origin");
    const status = interaction.options.getString("status");
    const url = interaction.options.getString("url");
    const days = interaction.options.getInteger("days") ?? 7;
    const limit = interaction.options.getInteger("limit") ?? 10;
    const now = new Date();

    try {
      const [rowsResult, summaryResult] = await Promise.all([
        pool.query<FollowupRow>(
          `SELECT f.id, f.status, f.origin, f.url, f.reported_at, f.expires_at,
                  f.last_checked_at, f.next_check_at, f.last_error,
                  n.submission_uuid, n.submission_state, n.url_state,
                  n.first_suspicious_at, n.first_malicious_at,
                  n.already_flagged_at, n.credited, n.credited_at,
                  n.tag_names, n.takedown_state, n.first_takedown_seen_at,
                  n.takedown_resolved_at, n.takedown_link,
                  n.incident_report_url
           FROM report_followups f
           JOIN report_submissions rs ON rs.id = f.report_submission_id
           LEFT JOIN netcraft_report_followups n ON n.followup_id = f.id
           WHERE f.channel = 'netcraft'
             AND ($1::text IS NULL OR f.origin = $1)
             AND ($2::text IS NULL OR f.status = $2)
             AND ($3::text IS NULL OR f.url = $3)
             AND f.reported_at > now() - make_interval(days => $4::int)
           ORDER BY f.reported_at DESC
           LIMIT $5`,
          [origin, status, url, days, limit]
        ),
        pool.query<SummaryRow>(
          `SELECT count(*)::int AS total,
                  count(*) FILTER (WHERE f.status = 'active')::int AS active,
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
                  ) AS median_seconds_to_flag
           FROM report_followups f
           JOIN report_submissions rs ON rs.id = f.report_submission_id
           LEFT JOIN netcraft_report_followups n ON n.followup_id = f.id
           WHERE f.channel = 'netcraft'
             AND ($1::text IS NULL OR f.origin = $1)
             AND ($2::text IS NULL OR f.status = $2)
             AND ($3::text IS NULL OR f.url = $3)
             AND f.reported_at > now() - make_interval(days => $4::int)`,
          [origin, status, url, days]
        ),
      ]);

      const rows = rowsResult.rows;
      if (rows.length === 0) {
        await interaction.editReply("No Netcraft report follow-ups found.");
        return;
      }

      const embed = new EmbedBuilder()
        .setTitle(`${EMOJI.NETCRAFT} Netcraft Report Follow-ups`)
        .setColor(0x3498db)
        .setTimestamp();

      for (const row of rows) {
        const display = formatUrl(row.url);
        const lines = [
          `Submitted ${formatTimeDifference(row.reported_at, now)} ago`,
        ];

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
          `${summary.expired} expired`,
          `${summary.malicious} malicious`,
          `${summary.credited} credited`,
          `${summary.takedowns} takedowns`,
        ];
        if (summary.resolved > 0) {
          parts.push(`${summary.resolved} resolved`);
        }
        if (summary.median_seconds_to_flag != null) {
          parts.push(
            `median flag ${formatSeconds(Number(summary.median_seconds_to_flag))}`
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
