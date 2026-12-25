import { CommandDefinition } from "./commands.js";
import {
  SlashCommandBuilder,
  EmbedBuilder,
  ChatInputCommandInteraction,
} from "discord.js";
import pool from "../dbPool.js";
import { normalizeNanpPhone } from "../services/takedowns/scamCampaignService.js";

interface TopCampaignRow {
  id: number;
  label: string | null;
  last_seen: Date;
  domain_count: number;
  phones: string[] | null;
  cf_ns_pair: string | null;
  platform_env: string | null;
  top_registrar: string | null;
  sample_host: string | null;
}

interface PhoneLookupRow {
  hostname: string;
  campaign_id: number | null;
  campaign_label: string | null;
  phone_raw: string;
  source: string;
  seen_count: number;
  first_seen: Date;
  last_seen: Date;
}

function formatCampaignName(id: number, label: string | null): string {
  return label ? `**${label}** (\`#${id}\`)` : `**Campaign #${id}**`;
}

function formatE164Display(e164: string): string {
  const m = e164.match(/^\+1(\d{3})(\d{3})(\d{4})$/);
  return m ? `+1-${m[1]}-${m[2]}-${m[3]}` : e164;
}

function relativeTime(date: Date): string {
  const diffMins = Math.floor((Date.now() - new Date(date).getTime()) / 60_000);
  if (diffMins < 1) return "just now";
  if (diffMins < 60) return `${diffMins}m ago`;
  const diffHours = Math.floor(diffMins / 60);
  if (diffHours < 24) return `${diffHours}h ago`;
  return `${Math.floor(diffHours / 24)}d ago`;
}

export const campaignsCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("campaigns")
    .setDescription("Inspect auto-clustered scam campaigns and callback phone numbers")
    .addSubcommand((sub) =>
      sub
        .setName("top")
        .setDescription("Show top auto-detected scam campaigns")
        .addIntegerOption((option) =>
          option
            .setName("days")
            .setDescription("Lookback window in days (default 30, max 365)")
            .setRequired(false)
            .setMinValue(1)
            .setMaxValue(365)
        )
    )
    .addSubcommand((sub) =>
      sub
        .setName("phone")
        .setDescription("Look up all scam domains that displayed a phone number")
        .addStringOption((option) =>
          option
            .setName("number")
            .setDescription("Phone number in any US/Canada format (dashes, dots, or parentheses)")
            .setRequired(true)
        )
    )
    .addSubcommand((sub) =>
      sub
        .setName("rename")
        .setDescription("Give an auto-detected campaign a human nickname")
        .addIntegerOption((option) =>
          option
            .setName("id")
            .setDescription("Campaign ID (from /campaigns top)")
            .setRequired(true)
            .setMinValue(1)
        )
        .addStringOption((option) =>
          option
            .setName("label")
            .setDescription("Short nickname (1-64 characters)")
            .setRequired(true)
            .setMinLength(1)
            .setMaxLength(64)
        )
    )
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });
    const subcommand = interaction.options.getSubcommand();

    try {
      if (subcommand === "top") {
        const days = interaction.options.getInteger("days") ?? 30;
        const result = await pool.query(
          `SELECT sc.id,
                  sc.label,
                  sc.last_seen,
                  COUNT(DISTINCT df.redirect_destination_id)::int AS domain_count,
                  ARRAY_REMOVE(ARRAY_AGG(DISTINCT dp.phone_e164), NULL) AS phones,
                  MAX(df.cloudflare_ns_pair) FILTER (WHERE df.cloudflare_ns_pair IS NOT NULL) AS cf_ns_pair,
                  MAX(df.platform_env_key) FILTER (WHERE df.platform_env_key IS NOT NULL) AS platform_env,
                  MAX(di.registrar) FILTER (WHERE di.registrar IS NOT NULL) AS top_registrar,
                  MAX(rd.hostname) AS sample_host
           FROM scam_campaigns sc
           JOIN destination_fingerprints df ON df.campaign_id = sc.id
           JOIN redirect_destinations rd ON rd.id = df.redirect_destination_id
           LEFT JOIN destination_phone_numbers dp
             ON dp.redirect_destination_id = df.redirect_destination_id
           LEFT JOIN destination_infra_snapshots di
             ON di.redirect_destination_id = df.redirect_destination_id
            AND di.snapshot_kind = 'discovery'
           WHERE sc.last_seen > now() - make_interval(days => $1::int)
           GROUP BY sc.id, sc.label, sc.last_seen
           ORDER BY domain_count DESC, sc.last_seen DESC
           LIMIT 10`,
          [days]
        );

        const rows = result.rows as TopCampaignRow[];
        if (rows.length === 0) {
          await interaction.editReply(
            `No scam campaigns tracked in the last ${days} day(s).`
          );
          return;
        }

        const lines: string[] = [];
        for (const row of rows) {
          const header = `${formatCampaignName(row.id, row.label)} — **${row.domain_count}** domain(s), last seen ${relativeTime(row.last_seen)}`;
          const phones = (row.phones ?? []).slice(0, 3).map(formatE164Display);
          const extraPhones =
            (row.phones?.length ?? 0) > 3 ? ` (+${row.phones!.length - 3})` : "";
          const details: string[] = [];
          if (phones.length > 0) {
            details.push(`Phones: \`${phones.join("`, `")}\`${extraPhones}`);
          }
          if (row.top_registrar) {
            details.push(`Registrar: ${row.top_registrar}`);
          }
          if (row.cf_ns_pair) {
            details.push(`CF NS: \`${row.cf_ns_pair}\``);
          } else if (row.platform_env) {
            details.push(`Env: \`${row.platform_env}\``);
          } else if (row.sample_host) {
            details.push(`Sample: \`${row.sample_host}\``);
          }

          lines.push(header);
          if (details.length > 0) {
            lines.push(`> ${details.join(" · ")}`);
          }
          lines.push("");
        }

        const embed = new EmbedBuilder()
          .setTitle(`🕵️ Scam Campaigns (last ${days} day(s))`)
          .setColor(0xe67e22)
          .setDescription(lines.join("\n").slice(0, 4000))
          .setFooter({
            text: `Top ${rows.length} campaign(s) · Use /campaigns rename to nickname a cluster`,
          })
          .setTimestamp();

        await interaction.editReply({ embeds: [embed] });
        return;
      }

      if (subcommand === "phone") {
        const rawInput = interaction.options.getString("number", true);
        const e164 = normalizeNanpPhone(rawInput);
        if (!e164) {
          await interaction.editReply(
            `Could not parse a valid US/Canada phone number from \`${rawInput}\`.`
          );
          return;
        }

        const result = await pool.query(
          `SELECT rd.hostname,
                  df.campaign_id,
                  sc.label AS campaign_label,
                  dp.phone_raw,
                  dp.source,
                  dp.seen_count,
                  dp.first_seen,
                  dp.last_seen
           FROM destination_phone_numbers dp
           JOIN redirect_destinations rd ON rd.id = dp.redirect_destination_id
           LEFT JOIN destination_fingerprints df
             ON df.redirect_destination_id = dp.redirect_destination_id
           LEFT JOIN scam_campaigns sc ON sc.id = df.campaign_id
           WHERE dp.phone_e164 = $1
           ORDER BY dp.last_seen DESC
           LIMIT 25`,
          [e164]
        );

        const rows = result.rows as PhoneLookupRow[];
        if (rows.length === 0) {
          await interaction.editReply(
            `No tracked scam domains have used \`${formatE164Display(e164)}\`.`
          );
          return;
        }

        const lines = rows.map((row) => {
          const camp =
            row.campaign_id != null
              ? formatCampaignName(row.campaign_id, row.campaign_label)
              : "unclustered";
          return `• \`${row.hostname}\` — ${camp} · \`${row.source}\` (${row.seen_count}x, ${relativeTime(row.last_seen)})`;
        });

        const embed = new EmbedBuilder()
          .setTitle(`📞 ${formatE164Display(e164)}`)
          .setColor(0xe67e22)
          .setDescription(lines.join("\n").slice(0, 4000))
          .setFooter({ text: `${rows.length} domain(s) matched` })
          .setTimestamp();

        await interaction.editReply({ embeds: [embed] });
        return;
      }

      if (subcommand === "rename") {
        const id = interaction.options.getInteger("id", true);
        const label = interaction.options.getString("label", true).trim();
        if (!label) {
          await interaction.editReply("Label cannot be blank.");
          return;
        }

        try {
          const result = await pool.query(
            `UPDATE scam_campaigns SET label = $2 WHERE id = $1 RETURNING id, label`,
            [id, label]
          );
          if (result.rows.length === 0) {
            await interaction.editReply(`Campaign #${id} not found.`);
            return;
          }
          await interaction.editReply(
            `Renamed **Campaign #${id}** to **${label}**.`
          );
        } catch (err: unknown) {
          const code =
            err && typeof err === "object" && "code" in err
              ? String((err as { code?: unknown }).code)
              : "";
          if (code === "23505") {
            await interaction.editReply(
              `A campaign named **${label}** already exists.`
            );
            return;
          }
          throw err;
        }
      }
    } catch (error) {
      console.error("Error executing /campaigns command:", error);
      await interaction.editReply("There was an error fetching campaign data.");
    }
  },
};
