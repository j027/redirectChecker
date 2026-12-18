import { CommandDefinition } from "./commands.js";
import {
  SlashCommandBuilder,
  EmbedBuilder,
  ChatInputCommandInteraction,
} from "discord.js";
import pool from "../dbPool.js";
import {
  getAdHunterPacingStatus,
  type AdHunterPacingStatus,
} from "../services/core/schedulerService.js";

export interface ProxyPoolSummary {
  days: number;
  checks: number;
  uniqueIps: number;
  uniqueSlash24s: number;
  rotations: number;
  errors: number;
}

export interface Slash24Stat {
  subnet: string;
  checks: number;
  uniqueIps: number;
}

export interface TyposquatYieldSummary {
  total: number;
  scams: number;
}

const VALID_WINDOWS = [1, 7, 30, 90] as const;

function truncate(value: string, max: number): string {
  return value.length > max ? value.slice(0, max - 3) + "..." : value;
}

function toCount(value: unknown): number {
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

export function formatPoolSummary(summary: ProxyPoolSummary): string {
  const checksPerDay = summary.days > 0 ? summary.checks / summary.days : 0;
  const avgHitsPerIp =
    summary.uniqueIps > 0 ? summary.checks / summary.uniqueIps : 0;
  const saturationPct =
    summary.uniqueSlash24s > 0
      ? Math.min(100, (summary.uniqueIps / (summary.uniqueSlash24s * 256)) * 100)
      : 0;

  const lines = [
    `Checks: **${summary.checks.toLocaleString("en-US")}** (${checksPerDay.toFixed(1)}/day)`,
    `Unique IPs: **${summary.uniqueIps.toLocaleString("en-US")}** across **${summary.uniqueSlash24s}** \`/24\`s`,
  ];

  if (summary.uniqueIps > 0) {
    lines.push(
      `Reuse: **${avgHitsPerIp.toFixed(2)}** checks/IP · \`/24\` fill: **${saturationPct.toFixed(1)}%**`
    );
  }

  lines.push(
    `Rotations: **${summary.rotations.toLocaleString("en-US")}** · Errors: **${summary.errors.toLocaleString("en-US")}**`
  );

  return lines.join("\n");
}

export function formatTopSubnets(subnets: Slash24Stat[]): string {
  if (subnets.length === 0) {
    return "No IPv4 `/24` observations in this window";
  }

  return subnets
    .map(
      (s) =>
        `\`${s.subnet}\` — ${s.checks.toLocaleString("en-US")} checks (${s.uniqueIps}/256 IPs)`
    )
    .join("\n");
}

export function formatTyposquatYield(yieldStats: TyposquatYieldSummary): string {
  if (yieldStats.total === 0) {
    return "No typosquat checks in this window";
  }

  const pct = (yieldStats.scams / yieldStats.total) * 100;
  return `**${yieldStats.scams}** scams / ${yieldStats.total.toLocaleString("en-US")} checks (**${pct.toFixed(2)}%**)`;
}

export function formatPacingStatus(
  pacing: AdHunterPacingStatus,
  subject: string = "Hunter"
): string {
  const modeLabel = pacing.mode === "peak" ? "Peak" : "Off-peak";
  const minMin = (pacing.minDelaySec / 60).toFixed(pacing.minDelaySec % 60 === 0 ? 0 : 1);
  const maxMin = (pacing.maxDelaySec / 60).toFixed(pacing.maxDelaySec % 60 === 0 ? 0 : 1);
  const parts = [`**${modeLabel}** (${minMin}–${maxMin}m delay)`];

  if (!pacing.running) {
    parts.push(`${subject} stopped`);
  } else if (pacing.nextRunAt) {
    parts.push(`Next cycle <t:${Math.floor(pacing.nextRunAt.getTime() / 1000)}:R>`);
  } else {
    parts.push("Cycle active");
  }

  return parts.join(" · ");
}

export const proxyCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("proxy")
    .setDescription("Shows hunter proxy IP, pool health, pacing status, and recent events")
    .addIntegerOption((opt) =>
      opt
        .setName("days")
        .setDescription("Lookback window in days for pool health stats (default: 7)")
        .setRequired(false)
        .addChoices(
          ...VALID_WINDOWS.map((d) => ({
            name: d === 1 ? "Last 24 hours" : `Last ${d} days`,
            value: d,
          }))
        )
    )
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });

    const days = interaction.options.getInteger("days") ?? 7;

    const embed = new EmbedBuilder()
      .setTitle("Hunter Proxy Status")
      .setColor(0x00ae86);

    const client = await pool.connect();
    try {
      const [recentResult, summaryResult, subnetsResult, yieldResult] =
        await Promise.all([
          client.query(
            `SELECT event_type, message, ip_address, created_at
             FROM proxy_events
             ORDER BY created_at DESC
             LIMIT 8`
          ),
          client.query(
            `SELECT
               COUNT(*) FILTER (WHERE event_type = 'ip_check' AND ip_address IS NOT NULL)::int AS checks,
               COUNT(DISTINCT ip_address) FILTER (WHERE event_type = 'ip_check' AND ip_address IS NOT NULL)::int AS unique_ips,
               COUNT(DISTINCT
                 CASE
                   WHEN ip_address ~ '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$'
                   THEN split_part(ip_address, '.', 1) || '.' || split_part(ip_address, '.', 2) || '.' || split_part(ip_address, '.', 3) || '.0/24'
                 END
               ) FILTER (WHERE event_type = 'ip_check' AND ip_address IS NOT NULL)::int AS unique_slash24s,
               COUNT(*) FILTER (WHERE event_type = 'rotation')::int AS rotations,
               COUNT(*) FILTER (WHERE event_type = 'error')::int AS errors
             FROM proxy_events
             WHERE created_at >= NOW() - ($1::int * INTERVAL '1 day')`,
            [days]
          ),
          client.query(
            `SELECT
               split_part(ip_address, '.', 1) || '.' || split_part(ip_address, '.', 2) || '.' || split_part(ip_address, '.', 3) || '.0/24' AS subnet,
               COUNT(*)::int AS checks,
               COUNT(DISTINCT ip_address)::int AS unique_ips
             FROM proxy_events
             WHERE event_type = 'ip_check'
               AND ip_address ~ '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$'
               AND created_at >= NOW() - ($1::int * INTERVAL '1 day')
             GROUP BY 1
             ORDER BY checks DESC, subnet ASC
             LIMIT 5`,
            [days]
          ),
          client.query(
            `SELECT
               COUNT(*)::int AS total,
               COUNT(*) FILTER (WHERE is_scam)::int AS scams
             FROM ads
             WHERE ad_type = 'typosquat'
               AND first_seen >= NOW() - ($1::int * INTERVAL '1 day')`,
            [days]
          ),
        ]);

      const lastIpEvent = recentResult.rows.find(
        (row) => row.event_type === "ip_check" || row.ip_address != null
      );
      const pacing = getAdHunterPacingStatus();

      embed.addFields(
        {
          name: "Last known IP",
          value: lastIpEvent?.ip_address ?? "unknown",
          inline: true,
        },
        {
          name: "Hunter pacing",
          value: formatPacingStatus(pacing),
          inline: true,
        }
      );

      const summaryRow = (summaryResult.rows[0] ?? {}) as Record<string, unknown>;
      const poolSummary: ProxyPoolSummary = {
        days,
        checks: toCount(summaryRow.checks),
        uniqueIps: toCount(summaryRow.unique_ips),
        uniqueSlash24s: toCount(summaryRow.unique_slash24s),
        rotations: toCount(summaryRow.rotations),
        errors: toCount(summaryRow.errors),
      };

      const subnets: Slash24Stat[] = (
        subnetsResult.rows as Record<string, unknown>[]
      ).map((row) => ({
        subnet: String(row.subnet ?? ""),
        checks: toCount(row.checks),
        uniqueIps: toCount(row.unique_ips),
      }));

      const yieldRow = (yieldResult.rows[0] ?? {}) as Record<string, unknown>;
      const yieldStats: TyposquatYieldSummary = {
        total: toCount(yieldRow.total),
        scams: toCount(yieldRow.scams),
      };

      const windowLabel = days === 1 ? "24h" : `${days}d`;

      embed.addFields(
        {
          name: `IP pool health (${windowLabel})`,
          value: formatPoolSummary(poolSummary),
        },
        {
          name: `Top /24 subnets (${windowLabel})`,
          value: truncate(formatTopSubnets(subnets), 1024),
        },
        {
          name: `Typosquat yield (${windowLabel})`,
          value: formatTyposquatYield(yieldStats),
          inline: true,
        }
      );

      const events = recentResult.rows
        .map((row) => {
          const ts = `<t:${Math.floor(
            new Date(row.created_at).getTime() / 1000
          )}:R>`;
          return `${ts} **${row.event_type}**: ${truncate(
            row.message ?? "",
            160
          )}`;
        })
        .join("\n");

      embed.addFields({
        name: "Recent events",
        value: events.length > 0 ? truncate(events, 1024) : "none",
      });
    } catch (error) {
      console.error("Error fetching proxy events:", error);
      embed.addFields({
        name: "Recent events",
        value: "error fetching proxy events",
      });
    } finally {
      client.release();
    }

    await interaction.editReply({ embeds: [embed] });
  },
};
