import { CommandDefinition } from "./commands.js";
import {
  ActionRowBuilder,
  ButtonBuilder,
  ButtonInteraction,
  ButtonStyle,
  ChatInputCommandInteraction,
  EmbedBuilder,
  SlashCommandBuilder,
  StringSelectMenuBuilder,
  StringSelectMenuInteraction,
} from "discord.js";
import pool from "../dbPool.js";
import { normalizeNanpPhone } from "../services/takedowns/scamCampaignService.js";
import { EMOJI } from "../utils/discordFormatting.js";

const CAMPAIGNS_COMPONENT_PREFIX = "campaigns:";
const CAMPAIGN_URLS_PER_PAGE = 10;

export type CampaignUrlFilter = "all" | "live";

interface TopCampaignRow {
  id: number;
  label: string | null;
  last_seen: Date;
  domain_count: number;
  dns_down_count?: number;
  phones: string[] | null;
  cf_ns_pair: string | null;
  platform_env: string | null;
  top_registrar: string | null;
  sample_host: string | null;
}

interface CampaignSummaryRow {
  id: number;
  label: string | null;
  notes: string | null;
  first_seen: Date;
  last_seen: Date;
  total_count: number;
  primary_count: number;
  sibling_count: number;
  origin_ip_count: number;
  dns_down_count: number;
  netcraft_count: number;
  safebrowsing_count: number;
  smartscreen_count: number;
  cf_ns_pairs: string[] | null;
  platform_envs: string[] | null;
  url_templates: string[] | null;
  registrars: string[] | null;
  as_orgs: string[] | null;
  exposed_ips: string[] | null;
}

interface CampaignPhoneRow {
  phone_e164: string;
  dest_count: number;
  sources: string[] | null;
}

interface CampaignUrlRow {
  id: number;
  hostname: string;
  destination_url: string;
  discovery_source: string | null;
  last_seen: Date;
  dns_unresolvable_at: Date | null;
  netcraft_flagged_at: Date | null;
  safebrowsing_flagged_at: Date | null;
  smartscreen_flagged_at: Date | null;
  urlscan_uuid: string | null;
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

export function formatCampaignName(id: number, label: string | null): string {
  return label ? `**${label}** (\`#${id}\`)` : `**Campaign #${id}**`;
}

export function formatE164Display(e164: string): string {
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

function discordRelativeTime(date: Date): string {
  return `<t:${Math.floor(new Date(date).getTime() / 1000)}:R>`;
}

function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 3)}...` : value;
}

function discoverySourceIcon(source: string | null): string {
  if (source === "origin_ip") return "🖥️";
  if (source === "dom_sibling") return "🕸️";
  return "🎯";
}

function formatTakedownBadges(row: CampaignUrlRow): string {
  const badges: string[] = [];
  if (row.dns_unresolvable_at) badges.push(EMOJI.DNS);
  if (row.netcraft_flagged_at) badges.push(EMOJI.NETCRAFT);
  if (row.safebrowsing_flagged_at) badges.push(EMOJI.SAFEBROWSING);
  if (row.smartscreen_flagged_at) badges.push(EMOJI.SMARTSCREEN);
  return badges.join("");
}

export function isCampaignComponent(customId: string): boolean {
  return customId.startsWith(CAMPAIGNS_COMPONENT_PREFIX);
}

export type ParsedCampaignComponent =
  | { kind: "select"; days: number }
  | { kind: "top"; days: number }
  | { kind: "view"; campaignId: number; page: number; filter: CampaignUrlFilter };

export function parseCampaignComponentId(
  customId: string
): ParsedCampaignComponent | null {
  const selectMatch = customId.match(/^campaigns:select:(\d+)$/);
  if (selectMatch) {
    const days = Math.max(1, Math.min(365, Number(selectMatch[1])));
    return { kind: "select", days };
  }

  const topMatch = customId.match(/^campaigns:top:(\d+)$/);
  if (topMatch) {
    const days = Math.max(1, Math.min(365, Number(topMatch[1])));
    return { kind: "top", days };
  }

  const viewMatch = customId.match(
    /^campaigns:view:(\d+):(\d+):(all|live)(?::(?:prev|next|toggle|refresh))?$/
  );
  if (viewMatch) {
    const campaignId = Number(viewMatch[1]);
    const page = Math.max(1, Number(viewMatch[2]));
    const filter = viewMatch[3] as CampaignUrlFilter;
    if (!Number.isSafeInteger(campaignId) || campaignId <= 0) {
      return null;
    }
    return { kind: "view", campaignId, page, filter };
  }

  return null;
}

async function buildTopCampaignsPayload(days: number): Promise<{
  content?: string;
  embeds: EmbedBuilder[];
  components: Array<ActionRowBuilder<StringSelectMenuBuilder>>;
}> {
  const result = await pool.query(
    `SELECT sc.id,
            sc.label,
            sc.last_seen,
            COUNT(DISTINCT df.redirect_destination_id)::int AS domain_count,
            COUNT(DISTINCT df.redirect_destination_id) FILTER (WHERE ts.dns_unresolvable_at IS NOT NULL)::int AS dns_down_count,
            ARRAY_REMOVE(ARRAY_AGG(DISTINCT dp.phone_e164), NULL) AS phones,
            MAX(df.cloudflare_ns_pair) FILTER (WHERE df.cloudflare_ns_pair IS NOT NULL) AS cf_ns_pair,
            MAX(df.platform_env_key) FILTER (WHERE df.platform_env_key IS NOT NULL) AS platform_env,
            MAX(di.registrar) FILTER (WHERE di.registrar IS NOT NULL) AS top_registrar,
            MAX(rd.hostname) AS sample_host
     FROM scam_campaigns sc
     JOIN destination_fingerprints df ON df.campaign_id = sc.id
     JOIN redirect_destinations rd ON rd.id = df.redirect_destination_id
     LEFT JOIN takedown_status ts
       ON ts.redirect_destination_id = df.redirect_destination_id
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
    return {
      content: `No scam campaigns tracked in the last ${days} day(s).`,
      embeds: [],
      components: [],
    };
  }

  const lines: string[] = [];
  for (const row of rows) {
    const downCount = Number(row.dns_down_count ?? 0);
    const downSuffix = downCount > 0 ? ` (${downCount} DNS down)` : "";
    const header = `${formatCampaignName(row.id, row.label)} — **${row.domain_count}** domain(s)${downSuffix}, last seen ${relativeTime(row.last_seen)}`;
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
      text: `Top ${rows.length} campaign(s) · Select one below or run /campaigns view`,
    })
    .setTimestamp();

  const selectMenu = new StringSelectMenuBuilder()
    .setCustomId(`${CAMPAIGNS_COMPONENT_PREFIX}select:${days}`)
    .setPlaceholder("Inspect a campaign...")
    .addOptions(
      rows.map((row) => {
        const title = row.label
          ? `${row.label} (#${row.id})`
          : `Campaign #${row.id}`;
        const phonePreview =
          row.phones && row.phones.length > 0
            ? ` · ${formatE164Display(row.phones[0])}`
            : "";
        return {
          label: truncate(title, 100),
          description: truncate(
            `${row.domain_count} dest(s)${phonePreview} · ${relativeTime(row.last_seen)}`,
            100
          ),
          value: String(row.id),
        };
      })
    );

  const row = new ActionRowBuilder<StringSelectMenuBuilder>().addComponents(
    selectMenu
  );

  return { embeds: [embed], components: [row] };
}

export async function buildCampaignDetailPayload(
  campaignId: number,
  requestedPage: number = 1,
  filter: CampaignUrlFilter = "all"
): Promise<{
  content?: string;
  embeds: EmbedBuilder[];
  components: Array<ActionRowBuilder<ButtonBuilder>>;
}> {
  const [summaryRes, phonesRes] = await Promise.all([
    pool.query(
      `SELECT sc.id,
              sc.label,
              sc.notes,
              sc.first_seen,
              sc.last_seen,
              COUNT(DISTINCT df.redirect_destination_id)::int AS total_count,
              COUNT(DISTINCT df.redirect_destination_id) FILTER (WHERE rd.discovery_source = 'redirect')::int AS primary_count,
              COUNT(DISTINCT df.redirect_destination_id) FILTER (WHERE rd.discovery_source = 'dom_sibling')::int AS sibling_count,
              COUNT(DISTINCT df.redirect_destination_id) FILTER (WHERE rd.discovery_source = 'origin_ip')::int AS origin_ip_count,
              COUNT(DISTINCT df.redirect_destination_id) FILTER (WHERE ts.dns_unresolvable_at IS NOT NULL)::int AS dns_down_count,
              COUNT(DISTINCT df.redirect_destination_id) FILTER (WHERE ts.netcraft_flagged_at IS NOT NULL)::int AS netcraft_count,
              COUNT(DISTINCT df.redirect_destination_id) FILTER (WHERE ts.safebrowsing_flagged_at IS NOT NULL)::int AS safebrowsing_count,
              COUNT(DISTINCT df.redirect_destination_id) FILTER (WHERE ts.smartscreen_flagged_at IS NOT NULL)::int AS smartscreen_count,
              ARRAY_REMOVE(ARRAY_AGG(DISTINCT df.cloudflare_ns_pair), NULL) AS cf_ns_pairs,
              ARRAY_REMOVE(ARRAY_AGG(DISTINCT df.platform_env_key), NULL) AS platform_envs,
              ARRAY_REMOVE(ARRAY_AGG(DISTINCT df.url_path_template), NULL) AS url_templates,
              ARRAY_REMOVE(ARRAY_AGG(DISTINCT di.registrar), NULL) AS registrars,
              ARRAY_REMOVE(ARRAY_AGG(DISTINCT di.as_org), NULL) AS as_orgs,
              ARRAY_REMOVE(
                ARRAY_AGG(DISTINCT CASE WHEN di.edge_provider IS NULL AND di.primary_ip IS NOT NULL THEN di.primary_ip ELSE NULL END),
                NULL
              ) AS exposed_ips
       FROM scam_campaigns sc
       LEFT JOIN destination_fingerprints df ON df.campaign_id = sc.id
       LEFT JOIN redirect_destinations rd ON rd.id = df.redirect_destination_id
       LEFT JOIN takedown_status ts ON ts.redirect_destination_id = df.redirect_destination_id
       LEFT JOIN destination_infra_snapshots di
         ON di.redirect_destination_id = df.redirect_destination_id
        AND di.snapshot_kind = 'discovery'
       WHERE sc.id = $1
       GROUP BY sc.id, sc.label, sc.notes, sc.first_seen, sc.last_seen`,
      [campaignId]
    ),
    pool.query(
      `SELECT dp.phone_e164,
              COUNT(DISTINCT dp.redirect_destination_id)::int AS dest_count,
              ARRAY_REMOVE(ARRAY_AGG(DISTINCT dp.source), NULL) AS sources
       FROM destination_fingerprints df
       JOIN destination_phone_numbers dp
         ON dp.redirect_destination_id = df.redirect_destination_id
       WHERE df.campaign_id = $1
       GROUP BY dp.phone_e164
       ORDER BY dest_count DESC, dp.phone_e164 ASC
       LIMIT 8`,
      [campaignId]
    ),
  ]);

  const summary = summaryRes.rows[0] as CampaignSummaryRow | undefined;
  if (!summary) {
    return {
      content: `Campaign #${campaignId} not found.`,
      embeds: [],
      components: [],
    };
  }

  const totalCount = Number(summary.total_count ?? 0);
  const dnsDownCount = Number(summary.dns_down_count ?? 0);
  const liveCount = Math.max(0, totalCount - dnsDownCount);
  const filteredTotal = filter === "live" ? liveCount : totalCount;
  const totalPages = Math.max(
    1,
    Math.ceil(filteredTotal / CAMPAIGN_URLS_PER_PAGE)
  );
  const page = Math.max(1, Math.min(totalPages, requestedPage));
  const offset = (page - 1) * CAMPAIGN_URLS_PER_PAGE;

  const filterClause =
    filter === "live" ? "AND ts.dns_unresolvable_at IS NULL" : "";
  const urlsRes = await pool.query(
    `SELECT rd.id,
            rd.hostname,
            rd.destination_url,
            rd.discovery_source,
            rd.last_seen,
            ts.dns_unresolvable_at,
            ts.netcraft_flagged_at,
            ts.safebrowsing_flagged_at,
            ts.smartscreen_flagged_at,
            us.urlscan_uuid
     FROM destination_fingerprints df
     JOIN redirect_destinations rd ON rd.id = df.redirect_destination_id
     LEFT JOIN takedown_status ts ON ts.redirect_destination_id = rd.id
     LEFT JOIN LATERAL (
       SELECT rs.external_id AS urlscan_uuid
       FROM report_submissions rs
       WHERE rs.redirect_destination_id = rd.id
         AND rs.channel = 'urlscan'
         AND rs.external_id IS NOT NULL
       ORDER BY rs.id DESC
       LIMIT 1
     ) us ON TRUE
     WHERE df.campaign_id = $1
       ${filterClause}
     ORDER BY rd.last_seen DESC, rd.id DESC
     LIMIT $2 OFFSET $3`,
    [campaignId, CAMPAIGN_URLS_PER_PAGE, offset]
  );

  const urls = urlsRes.rows as CampaignUrlRow[];
  const phones = phonesRes.rows as CampaignPhoneRow[];

  // Overview description
  const breakdownParts: string[] = [];
  if (Number(summary.primary_count ?? 0) > 0) {
    breakdownParts.push(`🎯 ${summary.primary_count} primary`);
  }
  if (Number(summary.sibling_count ?? 0) > 0) {
    breakdownParts.push(`🕸️ ${summary.sibling_count} DOM sibling(s)`);
  }
  if (Number(summary.origin_ip_count ?? 0) > 0) {
    breakdownParts.push(`🖥️ ${summary.origin_ip_count} origin IP(s)`);
  }

  const takedownParts: string[] = [
    `${EMOJI.DNS} **${dnsDownCount}** down · **${liveCount}** resolving`,
  ];
  if (Number(summary.netcraft_count ?? 0) > 0) {
    takedownParts.push(`${EMOJI.NETCRAFT} ${summary.netcraft_count}`);
  }
  if (Number(summary.safebrowsing_count ?? 0) > 0) {
    takedownParts.push(`${EMOJI.SAFEBROWSING} ${summary.safebrowsing_count}`);
  }
  if (Number(summary.smartscreen_count ?? 0) > 0) {
    takedownParts.push(`${EMOJI.SMARTSCREEN} ${summary.smartscreen_count}`);
  }

  const descLines = [
    `**First seen:** ${discordRelativeTime(summary.first_seen)} · **Last seen:** ${discordRelativeTime(summary.last_seen)}`,
    `**Destinations:** **${totalCount}**${breakdownParts.length > 0 ? ` (${breakdownParts.join(" · ")})` : ""}`,
    `**Takedowns:** ${takedownParts.join(" · ")}`,
  ];
  if (summary.notes) {
    descLines.push(`**Notes:** ${truncate(summary.notes, 400)}`);
  }

  // Paginated URL list placed in description (4096-char limit vs 1024-char field
  // limit) so 10 rows with custom emoji IDs + URLScan links never truncate or skip.
  const descHeader = descLines.join("\n");
  const startNum = filteredTotal === 0 ? 0 : offset + 1;
  const urlLines: string[] = [];
  const urlsHeadingPrefix =
    filter === "live" ? "Live Scam URLs" : "Recent Scam URLs";
  let charBudget = Math.max(200, 4000 - descHeader.length - 64);

  for (const row of urls) {
    const icon = discoverySourceIcon(row.discovery_source);
    const badges = formatTakedownBadges(row);
    const badgePart = badges ? ` · ${badges}` : "";
    const urlscanPart = row.urlscan_uuid
      ? ` · [urlscan](https://urlscan.io/result/${row.urlscan_uuid}/)`
      : "";
    const line = `${icon} \`${truncate(row.hostname, 45)}\` · ${discordRelativeTime(row.last_seen)}${badgePart}${urlscanPart}`;
    if (line.length + 1 > charBudget) {
      break;
    }
    urlLines.push(line);
    charBudget -= line.length + 1;
  }

  const endNum = offset + urlLines.length;
  const urlsHeading = `**${urlsHeadingPrefix} (${startNum}–${endNum} of ${filteredTotal})**`;
  const urlsBody =
    urlLines.length > 0
      ? urlLines.join("\n")
      : filter === "live"
        ? "_All tracked destinations in this campaign are DNS-down._"
        : "_No destinations recorded yet._";

  const title = summary.label
    ? `🕵️ ${summary.label} (#${summary.id})`
    : `🕵️ Campaign #${summary.id}`;

  const embed = new EmbedBuilder()
    .setTitle(truncate(title, 256))
    .setColor(0xe67e22)
    .setDescription(`${descHeader}\n\n${urlsHeading}\n${urlsBody}`)
    .setTimestamp();

  // Phones field
  const phoneLines = phones.slice(0, 5).map((p) => {
    const srcTag =
      p.sources && p.sources.length > 0 ? ` (${p.sources.join(", ")})` : "";
    return `\`${formatE164Display(p.phone_e164)}\` — ${p.dest_count}x${srcTag}`;
  });
  if (phones.length > 5) {
    phoneLines.push(`_+${phones.length - 5} more_`);
  }
  embed.addFields({
    name: "Phones",
    value:
      phoneLines.length > 0
        ? truncate(phoneLines.join("\n"), 1024)
        : "None extracted",
    inline: true,
  });

  // Infrastructure field
  const infraLines: string[] = [];
  if (summary.registrars && summary.registrars.length > 0) {
    infraLines.push(
      `**Registrar:** ${summary.registrars.slice(0, 2).join(", ")}`
    );
  }
  if (summary.as_orgs && summary.as_orgs.length > 0) {
    infraLines.push(`**ASNs:** ${summary.as_orgs.slice(0, 2).join(", ")}`);
  }
  if (summary.exposed_ips && summary.exposed_ips.length > 0) {
    infraLines.push(
      `**Direct IPs:** \`${summary.exposed_ips.slice(0, 3).join("`, `")}\``
    );
  }
  if (summary.cf_ns_pairs && summary.cf_ns_pairs.length > 0) {
    infraLines.push(`**CF NS:** \`${summary.cf_ns_pairs[0]}\``);
  }
  if (summary.platform_envs && summary.platform_envs.length > 0) {
    infraLines.push(`**PaaS:** \`${summary.platform_envs[0]}\``);
  }
  if (summary.url_templates && summary.url_templates.length > 0) {
    infraLines.push(`**Path:** \`${truncate(summary.url_templates[0], 60)}\``);
  }
  embed.addFields({
    name: "Infrastructure",
    value:
      infraLines.length > 0
        ? truncate(infraLines.join("\n"), 1024)
        : "No infra snapshots yet",
    inline: true,
  });

  embed.setFooter({
    text: `Campaign #${summary.id} · Page ${page}/${totalPages} · Filter: ${filter === "live" ? "Live only" : "All"} · 🎯 primary 🕸️ sibling 🖥️ origin IP`,
  });

  const nextFilter: CampaignUrlFilter = filter === "live" ? "all" : "live";
  const prevPage = Math.max(1, page - 1);
  const nextPage = Math.min(totalPages, page + 1);

  const buttons = new ActionRowBuilder<ButtonBuilder>().addComponents(
    new ButtonBuilder()
      .setCustomId(
        `${CAMPAIGNS_COMPONENT_PREFIX}view:${summary.id}:${prevPage}:${filter}:prev`
      )
      .setLabel("Prev")
      .setEmoji("◀️")
      .setStyle(ButtonStyle.Secondary)
      .setDisabled(page <= 1),
    new ButtonBuilder()
      .setCustomId(
        `${CAMPAIGNS_COMPONENT_PREFIX}view:${summary.id}:${nextPage}:${filter}:next`
      )
      .setLabel("Next")
      .setEmoji("▶️")
      .setStyle(ButtonStyle.Secondary)
      .setDisabled(page >= totalPages),
    new ButtonBuilder()
      .setCustomId(
        `${CAMPAIGNS_COMPONENT_PREFIX}view:${summary.id}:1:${nextFilter}:toggle`
      )
      .setLabel(filter === "live" ? `Show All (${totalCount})` : `Live Only (${liveCount})`)
      .setEmoji(filter === "live" ? "📋" : "🟢")
      .setStyle(ButtonStyle.Primary),
    new ButtonBuilder()
      .setCustomId(
        `${CAMPAIGNS_COMPONENT_PREFIX}view:${summary.id}:${page}:${filter}:refresh`
      )
      .setLabel("Refresh")
      .setEmoji("🔄")
      .setStyle(ButtonStyle.Secondary),
    new ButtonBuilder()
      .setCustomId(`${CAMPAIGNS_COMPONENT_PREFIX}top:30`)
      .setLabel("Top Campaigns")
      .setEmoji("⬅️")
      .setStyle(ButtonStyle.Secondary)
  );

  return { embeds: [embed], components: [buttons] };
}

export async function handleCampaignComponent(
  interaction: ButtonInteraction | StringSelectMenuInteraction
): Promise<void> {
  const parsed = parseCampaignComponentId(interaction.customId);
  if (!parsed) {
    await interaction.reply({
      content: "Invalid campaign control.",
      flags: "Ephemeral",
    });
    return;
  }

  await interaction.deferUpdate();

  if (parsed.kind === "select") {
    if (!interaction.isStringSelectMenu()) return;
    const campaignId = Number(interaction.values[0]);
    if (!Number.isSafeInteger(campaignId) || campaignId <= 0) {
      await interaction.editReply({
        content: "Invalid campaign selection.",
        embeds: [],
        components: [],
      });
      return;
    }
    const payload = await buildCampaignDetailPayload(campaignId, 1, "all");
    await interaction.editReply({
      content: payload.content ?? "",
      embeds: payload.embeds,
      components: payload.components,
    });
    return;
  }

  if (parsed.kind === "top") {
    const payload = await buildTopCampaignsPayload(parsed.days);
    await interaction.editReply({
      content: payload.content ?? "",
      embeds: payload.embeds,
      components: payload.components,
    });
    return;
  }

  const payload = await buildCampaignDetailPayload(
    parsed.campaignId,
    parsed.page,
    parsed.filter
  );
  await interaction.editReply({
    content: payload.content ?? "",
    embeds: payload.embeds,
    components: payload.components,
  });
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
        .setName("view")
        .setDescription("Inspect a single campaign's URLs, phones, infra, and takedowns")
        .addIntegerOption((option) =>
          option
            .setName("id")
            .setDescription("Campaign ID (defaults to most recently active campaign)")
            .setRequired(false)
            .setMinValue(1)
        )
        .addStringOption((option) =>
          option
            .setName("filter")
            .setDescription("Filter listed scam URLs (default: all)")
            .setRequired(false)
            .addChoices(
              { name: "All destinations", value: "all" },
              { name: "Live only (DNS resolving)", value: "live" }
            )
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
        .setDescription("Set a campaign's human nickname and/or notes")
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
            .setRequired(false)
            .setMinLength(1)
            .setMaxLength(64)
        )
        .addStringOption((option) =>
          option
            .setName("notes")
            .setDescription("Optional notes about TTPs/actor (up to 500 chars)")
            .setRequired(false)
            .setMinLength(1)
            .setMaxLength(500)
        )
    )
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });
    const subcommand = interaction.options.getSubcommand();

    try {
      if (subcommand === "top") {
        const days = interaction.options.getInteger("days") ?? 30;
        const payload = await buildTopCampaignsPayload(days);
        if (payload.embeds.length === 0) {
          await interaction.editReply(payload.content ?? "No campaigns found.");
          return;
        }
        await interaction.editReply({
          embeds: payload.embeds,
          components: payload.components,
        });
        return;
      }

      if (subcommand === "view") {
        let id = interaction.options.getInteger("id");
        const filter =
          (interaction.options.getString("filter") as CampaignUrlFilter | null) ??
          "all";

        if (id == null) {
          const latest = await pool.query<{ id: number }>(
            `SELECT id FROM scam_campaigns ORDER BY last_seen DESC, id DESC LIMIT 1`
          );
          if (latest.rows.length === 0) {
            await interaction.editReply("No scam campaigns have been tracked yet.");
            return;
          }
          id = Number(latest.rows[0].id);
        }

        const payload = await buildCampaignDetailPayload(id, 1, filter);
        if (payload.embeds.length === 0) {
          await interaction.editReply(payload.content ?? `Campaign #${id} not found.`);
          return;
        }
        await interaction.editReply({
          embeds: payload.embeds,
          components: payload.components,
        });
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
        const rawLabel = interaction.options.getString("label");
        const rawNotes = interaction.options.getString("notes");
        const label = rawLabel != null ? rawLabel.trim() : null;
        const notes = rawNotes != null ? rawNotes.trim() : null;

        if (!label && !notes) {
          await interaction.editReply(
            "Provide at least a `label` or `notes` to update."
          );
          return;
        }

        try {
          let result;
          if (label && notes) {
            result = await pool.query(
              `UPDATE scam_campaigns SET label = $2, notes = $3 WHERE id = $1 RETURNING id, label, notes`,
              [id, label, notes]
            );
          } else if (label) {
            result = await pool.query(
              `UPDATE scam_campaigns SET label = $2 WHERE id = $1 RETURNING id, label`,
              [id, label]
            );
          } else {
            result = await pool.query(
              `UPDATE scam_campaigns SET notes = $2 WHERE id = $1 RETURNING id, label, notes`,
              [id, notes]
            );
          }

          if (result.rows.length === 0) {
            await interaction.editReply(`Campaign #${id} not found.`);
            return;
          }

          if (label && notes) {
            await interaction.editReply(
              `Updated **Campaign #${id}** — nickname: **${label}**, notes saved.`
            );
          } else if (label) {
            await interaction.editReply(
              `Renamed **Campaign #${id}** to **${label}**.`
            );
          } else {
            await interaction.editReply(
              `Updated notes for ${formatCampaignName(id, result.rows[0]?.label ?? null)}.`
            );
          }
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
