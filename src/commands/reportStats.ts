import { CommandDefinition } from "./commands.js";
import {
  SlashCommandBuilder,
  EmbedBuilder,
  ChatInputCommandInteraction,
} from "discord.js";
import pool from "../dbPool.js";

interface DeliveryRow {
  channel: string;
  total: number;
  ok: number;
  errors: number;
}

interface ActionRow {
  channel_group: string;
  action_kind: string;
  acted: number;
  median_seconds: number | null;
}

interface FollowupSummaryRow {
  channel: string;
  total: number;
  completed: number;
  flagged: number;
  median_seconds: number | null;
}

export const reportStatsCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("report_stats")
    .setDescription("Shows outbound report delivery and report-to-action timing")
    .addIntegerOption((option) =>
      option
        .setName("days")
        .setDescription("Lookback window in days (default 7, max 365)")
        .setRequired(false)
        .setMinValue(1)
        .setMaxValue(365)
    )
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });
    const days = interaction.options.getInteger("days") ?? 7;

    try {
      const [deliveryResult, actionResult, followupResult] = await Promise.all([
        pool.query(
          `SELECT channel,
                  COUNT(*)::int AS total,
                  COUNT(*) FILTER (WHERE status IN ('success', 'submitted'))::int AS ok,
                  COUNT(*) FILTER (WHERE status = 'error')::int AS errors
           FROM report_submissions
           WHERE submitted_at > now() - make_interval(days => $1::int)
           GROUP BY channel
           ORDER BY total DESC`,
          [days]
        ),
        pool.query(
          `WITH first_report AS (
             SELECT redirect_destination_id,
                    channel,
                    MIN(completed_at) FILTER (
                      WHERE status IN ('success', 'submitted')
                    ) AS first_success_at
             FROM report_submissions
             WHERE redirect_destination_id IS NOT NULL
               AND submitted_at > now() - make_interval(days => $1::int)
             GROUP BY redirect_destination_id, channel
           ),
           actions AS (
             SELECT
               CASE
                 WHEN fr.channel IN ('safe_browsing_crx', 'safe_browsing_web_form', 'safe_browsing_chrome', 'web_risk')
                   THEN 'safe_browsing'
                 ELSE fr.channel
               END AS channel_group,
               CASE
                 WHEN fr.channel IN ('safe_browsing_crx', 'safe_browsing_web_form', 'safe_browsing_chrome', 'web_risk')
                   THEN 'safebrowsing_flag'
                 WHEN fr.channel = 'netcraft' THEN 'netcraft_flag'
                 WHEN fr.channel = 'smartscreen' THEN 'smartscreen_flag'
                 WHEN fr.channel IN ('xarf', 'msrc') THEN 'host_suspension'
               END AS action_kind,
               CASE
                 WHEN fr.channel IN ('safe_browsing_crx', 'safe_browsing_web_form', 'safe_browsing_chrome', 'web_risk')
                   THEN ts.safebrowsing_flagged_at
                 WHEN fr.channel = 'netcraft' THEN ts.netcraft_flagged_at
                 WHEN fr.channel = 'smartscreen' THEN ts.smartscreen_flagged_at
                 WHEN fr.channel = 'xarf'
                   THEN CASE WHEN ts.host_status_provider = 'forge' THEN ts.host_status_at END
                 WHEN fr.channel = 'msrc'
                   THEN CASE WHEN ts.host_status_provider IN ('azurefd', 'azurestaticapps') THEN ts.host_status_at END
               END AS action_at,
               fr.first_success_at
             FROM first_report fr
             JOIN redirect_destinations rd ON rd.id = fr.redirect_destination_id
             JOIN takedown_status ts ON ts.redirect_destination_id = fr.redirect_destination_id
             WHERE fr.first_success_at IS NOT NULL
           )
           SELECT channel_group,
                  action_kind,
                  COUNT(*) FILTER (WHERE action_at >= first_success_at)::int AS acted,
                  percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY EXTRACT(EPOCH FROM (action_at - first_success_at))::double precision
                  ) FILTER (WHERE action_at >= first_success_at) AS median_seconds
           FROM actions
           WHERE action_kind IS NOT NULL
           GROUP BY channel_group, action_kind
           ORDER BY channel_group, action_kind`,
          [days]
        ),
        pool.query(
          `SELECT channel,
                  COUNT(*)::int AS total,
                  COUNT(*) FILTER (WHERE status = 'completed')::int AS completed,
                  COUNT(*) FILTER (WHERE first_flagged_at IS NOT NULL)::int AS flagged,
                  percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY EXTRACT(EPOCH FROM (first_flagged_at - reported_at))::double precision
                  ) FILTER (
                    WHERE first_flagged_at IS NOT NULL
                      AND first_flagged_at >= reported_at
                  ) AS median_seconds
           FROM report_followups
           WHERE reported_at > now() - make_interval(days => $1::int)
           GROUP BY channel
           ORDER BY total DESC`,
          [days]
        ),
      ]);

      const delivery = deliveryResult.rows as DeliveryRow[];
      const actions = actionResult.rows as ActionRow[];
      const followups = followupResult.rows as FollowupSummaryRow[];

      if (delivery.length === 0 && actions.length === 0 && followups.length === 0) {
        await interaction.editReply(`No report activity in the last ${days} day(s).`);
        return;
      }

      const embed = new EmbedBuilder()
        .setTitle(`📊 Report Activity (last ${days} day(s))`)
        .setColor(0x3498db)
        .setTimestamp();

      if (delivery.length > 0) {
        const lines = delivery.map((row) => {
          const rate = row.total > 0 ? Math.round((row.ok / row.total) * 100) : 0;
          return `**${row.channel}** — ${row.total} total, ${rate}% accepted, ${row.errors} error(s)`;
        });
        embed.addFields({
          name: "Delivery",
          value: lines.join("\n").slice(0, 1024),
          inline: false,
        });
      }

      if (actions.length > 0) {
        const lines = actions.map((row) => {
          const median = formatSeconds(row.median_seconds);
          return `**${row.channel_group}** → ${row.action_kind}: median ${median} (${row.acted} observed)`;
        });
        embed.addFields({
          name: "Report → action",
          value: lines.join("\n").slice(0, 1024),
          inline: false,
        });
      }

      if (followups.length > 0) {
        const lines = followups.map((row) => {
          const median = formatSeconds(row.median_seconds);
          return `**${row.channel}** — ${row.total} tracked, ${row.flagged} flagged/malicious (median ${median})`;
        });
        embed.addFields({
          name: "Follow-up outcomes",
          value: lines.join("\n").slice(0, 1024),
          inline: false,
        });
      }

      embed.setFooter({
        text: "Action times are measured from first successful report; they include monitor polling delay.",
      });

      await interaction.editReply({ embeds: [embed] });
    } catch (error) {
      console.error("Error fetching report stats:", error);
      await interaction.editReply("There was an error fetching report stats.");
    }
  },
};

function formatSeconds(value: number | null): string {
  if (value == null) {
    return "n/a";
  }
  const seconds = Number(value);
  if (!Number.isFinite(seconds)) {
    return "n/a";
  }
  if (seconds < 60) {
    return `${Math.round(seconds)}s`;
  }
  if (seconds < 3600) {
    return `${Math.round(seconds / 60)}m`;
  }
  if (seconds < 86400) {
    return `${(seconds / 3600).toFixed(1)}h`;
  }
  return `${(seconds / 86400).toFixed(1)}d`;
}
