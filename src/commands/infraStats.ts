import { CommandDefinition } from "./commands.js";
import {
  SlashCommandBuilder,
  EmbedBuilder,
  ChatInputCommandInteraction,
} from "discord.js";
import pool from "../dbPool.js";

interface RegistrarRow {
  registrar: string;
  total: number;
  nc_flagged: number;
  dns_down: number;
  median_nc_to_dns_sec: number | null;
  deleted_404: number;
  client_hold: number;
  server_hold: number;
}

interface AsnRow {
  asn: number;
  as_org: string;
  country_code: string | null;
  edge_provider: string | null;
  total: number;
  nc_flagged: number;
  dns_down: number;
  median_nc_to_dns_sec: number | null;
}

interface EdgeRow {
  provider: string;
  total: number;
}

interface SummaryRow {
  total: number;
  rdap_ok: number;
  rdap_not_found: number;
  rdap_platform: number;
  rdap_ip: number;
  rdap_rate_limited: number;
  rdap_unsupported: number;
  rdap_error: number;
}

export function formatInfraDuration(secondsValue: number | null): string {
  if (secondsValue == null) {
    return "n/a";
  }
  const seconds = Number(secondsValue);
  if (!Number.isFinite(seconds) || seconds < 0) {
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

function truncateField(lines: string[], maxLen: number = 1024): string {
  const result: string[] = [];
  let len = 0;
  for (const line of lines) {
    const added = result.length === 0 ? line.length : line.length + 1;
    if (len + added > maxLen) {
      break;
    }
    result.push(line);
    len += added;
  }
  return result.join("\n").slice(0, maxLen);
}

export const infraStatsCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("infra_stats")
    .setDescription(
      "Shows hosting providers, registrars, and takedown outcomes for scams"
    )
    .addIntegerOption((option) =>
      option
        .setName("days")
        .setDescription("Lookback window in days (default 30, max 365)")
        .setRequired(false)
        .setMinValue(1)
        .setMaxValue(365)
    )
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });
    const days = interaction.options.getInteger("days") ?? 30;

    try {
      const [summaryRes, registrarRes, asnRes, edgeRes] = await Promise.all([
        pool.query(
          `SELECT COUNT(*)::int AS total,
                  COUNT(*) FILTER (WHERE rdap_status = 'ok')::int AS rdap_ok,
                  COUNT(*) FILTER (WHERE rdap_status = 'not_found')::int AS rdap_not_found,
                  COUNT(*) FILTER (WHERE rdap_status = 'skipped_platform')::int AS rdap_platform,
                  COUNT(*) FILTER (WHERE rdap_status = 'skipped_ip')::int AS rdap_ip,
                  COUNT(*) FILTER (WHERE rdap_status = 'rate_limited')::int AS rdap_rate_limited,
                  COUNT(*) FILTER (WHERE rdap_status = 'unsupported_tld')::int AS rdap_unsupported,
                  COUNT(*) FILTER (WHERE rdap_status = 'error')::int AS rdap_error
           FROM destination_infra_snapshots
           WHERE snapshot_kind = 'discovery'
             AND captured_at > now() - make_interval(days => $1::int)`,
          [days]
        ),
        pool.query(
          `SELECT d.registrar,
                  COUNT(*)::int AS total,
                  COUNT(*) FILTER (WHERE ts.netcraft_flagged_at IS NOT NULL)::int AS nc_flagged,
                  COUNT(*) FILTER (WHERE ts.dns_unresolvable_at IS NOT NULL)::int AS dns_down,
                  percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY EXTRACT(EPOCH FROM (ts.dns_unresolvable_at - ts.netcraft_flagged_at))::double precision
                  ) FILTER (
                    WHERE ts.netcraft_flagged_at IS NOT NULL
                      AND ts.dns_unresolvable_at IS NOT NULL
                      AND ts.dns_unresolvable_at >= ts.netcraft_flagged_at
                  ) AS median_nc_to_dns_sec,
                  COUNT(*) FILTER (WHERE dn.rdap_status = 'not_found')::int AS deleted_404,
                  COUNT(*) FILTER (
                    WHERE 'client hold' = ANY(dn.epp_statuses)
                       OR 'clienthold' = ANY(dn.epp_statuses)
                  )::int AS client_hold,
                  COUNT(*) FILTER (
                    WHERE 'server hold' = ANY(dn.epp_statuses)
                       OR 'serverhold' = ANY(dn.epp_statuses)
                  )::int AS server_hold
           FROM destination_infra_snapshots d
           LEFT JOIN destination_infra_snapshots dn
             ON dn.redirect_destination_id = d.redirect_destination_id
            AND dn.snapshot_kind = 'dns_down'
           LEFT JOIN takedown_status ts
             ON ts.redirect_destination_id = d.redirect_destination_id
           WHERE d.snapshot_kind = 'discovery'
             AND d.captured_at > now() - make_interval(days => $1::int)
             AND d.registrar IS NOT NULL
           GROUP BY d.registrar
           ORDER BY total DESC, d.registrar ASC
           LIMIT 10`,
          [days]
        ),
        pool.query(
          `SELECT d.asn,
                  COALESCE(MAX(d.as_org), 'AS' || d.asn::text) AS as_org,
                  MAX(d.country_code) AS country_code,
                  MAX(d.edge_provider) FILTER (WHERE d.edge_provider IS NOT NULL) AS edge_provider,
                  COUNT(*)::int AS total,
                  COUNT(*) FILTER (WHERE ts.netcraft_flagged_at IS NOT NULL)::int AS nc_flagged,
                  COUNT(*) FILTER (WHERE ts.dns_unresolvable_at IS NOT NULL)::int AS dns_down,
                  percentile_cont(0.5) WITHIN GROUP (
                    ORDER BY EXTRACT(EPOCH FROM (ts.dns_unresolvable_at - ts.netcraft_flagged_at))::double precision
                  ) FILTER (
                    WHERE ts.netcraft_flagged_at IS NOT NULL
                      AND ts.dns_unresolvable_at IS NOT NULL
                      AND ts.dns_unresolvable_at >= ts.netcraft_flagged_at
                  ) AS median_nc_to_dns_sec
           FROM destination_infra_snapshots d
           LEFT JOIN takedown_status ts
             ON ts.redirect_destination_id = d.redirect_destination_id
           WHERE d.snapshot_kind = 'discovery'
             AND d.captured_at > now() - make_interval(days => $1::int)
             AND d.asn IS NOT NULL
           GROUP BY d.asn
           ORDER BY total DESC, d.asn ASC
           LIMIT 10`,
          [days]
        ),
        pool.query(
          `SELECT COALESCE(edge_provider, 'direct') AS provider,
                  COUNT(*)::int AS total
           FROM destination_infra_snapshots
           WHERE snapshot_kind = 'discovery'
             AND captured_at > now() - make_interval(days => $1::int)
           GROUP BY COALESCE(edge_provider, 'direct')
           ORDER BY total DESC, provider ASC
           LIMIT 10`,
          [days]
        ),
      ]);

      const summary = summaryRes.rows[0] as SummaryRow | undefined;
      if (!summary || summary.total === 0) {
        await interaction.editReply(
          `No infrastructure snapshots captured in the last ${days} day(s).`
        );
        return;
      }

      const registrars = registrarRes.rows as RegistrarRow[];
      const asns = asnRes.rows as AsnRow[];
      const edges = edgeRes.rows as EdgeRow[];

      const embed = new EmbedBuilder()
        .setTitle(`🌐 Scam Infrastructure (last ${days} day(s))`)
        .setColor(0x5865f2)
        .setTimestamp();

      if (registrars.length > 0) {
        const lines = registrars.map((row) => {
          const outcomes: string[] = [];
          if (row.deleted_404 > 0) outcomes.push(`${row.deleted_404} 404`);
          if (row.client_hold > 0) outcomes.push(`${row.client_hold} clientHold`);
          if (row.server_hold > 0) outcomes.push(`${row.server_hold} serverHold`);
          const outcomeText =
            outcomes.length > 0 ? ` [${outcomes.join(", ")}]` : "";
          const median = formatInfraDuration(row.median_nc_to_dns_sec);
          return `**${row.registrar}** — ${row.total} scam(s), ${row.nc_flagged} NC flag, ${row.dns_down} down (med ${median})${outcomeText}`;
        });
        embed.addFields({
          name: "Registrars (discovery RDAP)",
          value: truncateField(lines),
          inline: false,
        });
      }

      if (asns.length > 0) {
        const lines = asns.map((row) => {
          const cc = row.country_code ? ` (${row.country_code})` : "";
          const edgeTag = row.edge_provider ? ` [edge: ${row.edge_provider}]` : "";
          const median = formatInfraDuration(row.median_nc_to_dns_sec);
          return `**${row.as_org}** \`AS${row.asn}\`${cc}${edgeTag} — ${row.total} scam(s), ${row.nc_flagged} NC flag, ${row.dns_down} down (med ${median})`;
        });
        embed.addFields({
          name: "Hosting / ASN",
          value: truncateField(lines),
          inline: false,
        });
      }

      if (edges.length > 0) {
        const lines = edges.map(
          (row) => `**${row.provider}** — ${row.total} scam(s)`
        );
        embed.addFields({
          name: "Edge / CDN / Platform",
          value: truncateField(lines),
          inline: false,
        });
      }

      const healthParts = [
        `${summary.total} snapshot(s)`,
        `RDAP ok=${summary.rdap_ok}`,
      ];
      if (summary.rdap_not_found > 0) healthParts.push(`404=${summary.rdap_not_found}`);
      if (summary.rdap_platform > 0) healthParts.push(`platform=${summary.rdap_platform}`);
      if (summary.rdap_ip > 0) healthParts.push(`ip=${summary.rdap_ip}`);
      if (summary.rdap_rate_limited > 0) healthParts.push(`429=${summary.rdap_rate_limited}`);
      if (summary.rdap_unsupported > 0) healthParts.push(`unsupported=${summary.rdap_unsupported}`);
      if (summary.rdap_error > 0) healthParts.push(`err=${summary.rdap_error}`);

      embed.setFooter({
        text: healthParts.join(" | ").slice(0, 2048),
      });

      await interaction.editReply({ embeds: [embed] });
    } catch (error) {
      console.error("Error fetching infrastructure stats:", error);
      await interaction.editReply(
        "There was an error fetching infrastructure stats."
      );
    }
  },
};
