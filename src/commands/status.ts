import { CommandDefinition } from "./commands.js";
import {
  EMOJI,
  formatHostStatusIndicator,
  formatHostStatusReason,
  formatTimeDifference,
  formatUrl,
  formatSignals,
  formatConfidence,
  formatDecisionModelScore,
  SignalData,
  getSignalLegend,
} from "../utils/discordFormatting.js";
import { SlashCommandBuilder, EmbedBuilder, ChatInputCommandInteraction } from "discord.js";
import pool from "../dbPool.js";
import { getRedirectCheckerPacingStatus } from "../services/core/schedulerService.js";
import { webPushInboxService } from "../services/hunters/webPushInboxService.js";
import { formatPacingStatus } from "./proxy.js";

export function formatStatusDestinationScores(dest: {
  isScam: boolean;
  classifierIsScam: boolean | null;
  confidenceScore: number | null;
  signals: SignalData;
  decisionModelTargetProbability: number | null;
  decisionModelAction: string | null;
  decisionModelApplied: boolean | null;
}): string {
  const drexScore = formatDecisionModelScore(
    dest.decisionModelTargetProbability,
    dest.decisionModelAction,
    dest.decisionModelApplied
  );

  if (dest.isScam) {
    const signalEmojis = formatSignals(dest.signals);
    const confidence = formatConfidence(dest.confidenceScore);
    let scoreSummary: string;
    if (drexScore != null) {
      const onnxPart =
        dest.classifierIsScam === false
          ? `ONNX not scam ${confidence}`
          : `ONNX ${confidence}`;
      const drexInline = drexScore.replace(" (", " ").replace(")", "");
      scoreSummary = `(${onnxPart} · Drex ${drexInline})`;
    } else {
      scoreSummary = `(${confidence})`;
    }
    return signalEmojis
      ? `\n${signalEmojis} ${scoreSummary}`
      : `\n${scoreSummary}`;
  }

  if (
    dest.decisionModelApplied === true &&
    drexScore != null &&
    (dest.decisionModelAction === "veto" ||
      dest.decisionModelAction === "affiliate_suppression")
  ) {
    const drexInline = drexScore.replace(" (", " ").replace(")", "");
    return `\n(Drex ${drexInline})`;
  }

  return "";
}

export const statusCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("status")
    .setDescription("Displays all redirects and their current status")
    .toJSON(),

  async execute(interaction : ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });
    const client = await pool.connect();

    try {
      const query = `
        SELECT r.id AS redirect_id,
               r.source_url,
               r.type,
               d.id AS destination_id,
               d.destination_url,
               d.first_seen,
               d.last_seen,
               d.is_scam,
               d.classifier_is_scam,
               d.confidence_score,
               d.decision_model_target_probability,
               d.decision_model_action,
               d.decision_model_applied,
               d.signal_fullscreen,
               d.signal_keyboard_lock,
               d.signal_pointer_lock,
               d.signal_third_party_hosting,
               d.signal_ip_address,
               d.signal_page_frozen,
               d.signal_worker_bomb,
               ts.safebrowsing_flagged_at,
               ts.netcraft_flagged_at, 
               ts.smartscreen_flagged_at,
               ts.dns_unresolvable_at,
               ts.host_status_at,
               ts.host_status_kind,
               ts.host_status_provider,
               ts.host_status_reason,
               ts.host_status_url,
               CASE WHEN ts.id IS NULL THEN FALSE ELSE TRUE END AS has_takedown_status,
               COALESCE(sib.sibling_count, 0)::int AS sibling_count,
               COALESCE(sib.origin_ip_count, 0)::int AS origin_ip_count
        FROM redirects r
        LEFT JOIN (
          SELECT *, ROW_NUMBER() OVER (PARTITION BY redirect_id ORDER BY last_seen DESC) AS rn
          FROM redirect_destinations
          WHERE discovery_source = 'redirect'
        ) d ON r.id = d.redirect_id AND d.rn <= 8
        LEFT JOIN (
          SELECT redirect_id,
                 COUNT(*) FILTER (WHERE discovery_source = 'dom_sibling')::int AS sibling_count,
                 COUNT(*) FILTER (WHERE discovery_source = 'origin_ip')::int AS origin_ip_count
          FROM redirect_destinations
          WHERE discovery_source IN ('dom_sibling', 'origin_ip')
          GROUP BY redirect_id
        ) sib ON r.id = sib.redirect_id
        LEFT JOIN takedown_status ts ON d.id = ts.redirect_destination_id
        WHERE r.deleted_at IS NULL
        ORDER BY r.id, d.last_seen DESC;
      `;
      const result = await client.query(query);

      // Build Web Push metrics block (safe if tables are empty or not yet migrated)
      let webPushSummary: string | null = null;
      try {
        const [subStatsRes, notifStatsRes] = await Promise.all([
          client.query<{
            active: string;
            pending: string;
            failed: string;
            pruned: string;
          }>(
            `SELECT
               COUNT(*) FILTER (WHERE status = 'active')::text AS active,
               COUNT(*) FILTER (WHERE status = 'pending')::text AS pending,
               COUNT(*) FILTER (WHERE status = 'failed')::text AS failed,
               COUNT(*) FILTER (WHERE status = 'pruned')::text AS pruned
             FROM webpush_subscriptions`
          ),
          client.query<{
            total: string;
            last_24h: string;
            extracted: string;
            queued: string;
            processed: string;
            expired: string;
            scams: string;
          }>(
            `SELECT
               COUNT(*)::text AS total,
               COUNT(*) FILTER (WHERE received_at > NOW() - INTERVAL '24 hours')::text AS last_24h,
               COUNT(*) FILTER (WHERE click_url IS NOT NULL AND click_url <> '')::text AS extracted,
               COUNT(*) FILTER (WHERE status = 'queued')::text AS queued,
               COUNT(*) FILTER (WHERE status = 'processed')::text AS processed,
               COUNT(*) FILTER (WHERE status = 'expired')::text AS expired,
               COUNT(*) FILTER (WHERE is_scam IS TRUE)::text AS scams
             FROM webpush_notifications`
          ),
        ]);

        const sub = subStatsRes.rows[0];
        const notif = notifStatsRes.rows[0];
        const totalPushes = parseInt(notif?.total ?? "0", 10);
        const extractedPushes = parseInt(notif?.extracted ?? "0", 10);
        const extractionPct =
          totalPushes > 0
            ? `${((extractedPushes / totalPushes) * 100).toFixed(0)}%`
            : "n/a";
        const inboxStatus = webPushInboxService.isRunning()
          ? `Running (candidate queue: ${webPushInboxService.getQueueLength()})`
          : "Stopped";

        webPushSummary =
          `**Inbox:** ${inboxStatus}\n` +
          `**Subscriptions:** ${sub?.active ?? "0"} active · ${sub?.pending ?? "0"} pending · ${sub?.failed ?? "0"} failed · ${sub?.pruned ?? "0"} pruned\n` +
          `**Pushes:** ${notif?.last_24h ?? "0"} (24h) / ${totalPushes} total · **Click Extraction:** ${extractionPct}\n` +
          `**Queue:** ${notif?.queued ?? "0"} queued · ${notif?.processed ?? "0"} processed · ${notif?.expired ?? "0"} expired · **Scams:** ${notif?.scams ?? "0"}`;
      } catch {
        webPushSummary = null;
      }

      let siblingQueueSummary: string | null = null;
      try {
        const sibRes = await client.query<{
          pending: string;
          scam: string;
          clean: string;
          dead: string;
          promoted_24h: string;
        }>(
          `SELECT
             COUNT(*) FILTER (WHERE status = 'pending')::text AS pending,
             COUNT(*) FILTER (WHERE status = 'scam')::text AS scam,
             COUNT(*) FILTER (WHERE status = 'clean')::text AS clean,
             COUNT(*) FILTER (WHERE status = 'dead')::text AS dead,
             COUNT(*) FILTER (WHERE status = 'scam' AND checked_at > NOW() - INTERVAL '24 hours')::text AS promoted_24h
           FROM sibling_domain_candidates`
        );
        const s = sibRes.rows[0];
        const totalSib =
          parseInt(s?.pending ?? "0", 10) +
          parseInt(s?.scam ?? "0", 10) +
          parseInt(s?.clean ?? "0", 10) +
          parseInt(s?.dead ?? "0", 10);
        if (totalSib > 0) {
          siblingQueueSummary =
            `**Pending:** ${s?.pending ?? "0"} · **Promoted Scams:** ${s?.scam ?? "0"} (${s?.promoted_24h ?? "0"} in 24h) · **Clean:** ${s?.clean ?? "0"} · **Dead:** ${s?.dead ?? "0"}`;
        }
      } catch {
        siblingQueueSummary = null;
      }

      const summaryEmbed = new EmbedBuilder()
        .setTitle("System & Redirects Status")
        .setDescription(
          `Pacing: ${formatPacingStatus(getRedirectCheckerPacingStatus(), "Redirect checker")}`
        )
        .setColor(0x00ae86);

      if (webPushSummary) {
        summaryEmbed.addFields({
          name: "Web Push Hunter",
          value: webPushSummary,
          inline: false,
        });
      }

      if (siblingQueueSummary) {
        summaryEmbed.addFields({
          name: "DOM Sibling Queue",
          value: siblingQueueSummary,
          inline: false,
        });
      }

      if (result.rows.length === 0) {
        summaryEmbed.addFields({
          name: "Redirects",
          value: "No active redirects found.",
          inline: false,
        });
        await interaction.editReply({ embeds: [summaryEmbed] });
        return;
      }

      const embeds: EmbedBuilder[] = [];

      // Group rows by redirect_id
      const redirects = new Map<number, { 
        header: string; 
        destinations: Array<{
          url: string;
          firstSeen: string;
          lastSeen: string;
          isScam: boolean;
          classifierIsScam: boolean | null;
          confidenceScore: number | null;
          decisionModelTargetProbability: number | null;
          decisionModelAction: string | null;
          decisionModelApplied: boolean | null;
          signals: SignalData;
          firstSeenDate: Date;
          hasTakedownStatus: boolean;
          safebrowsingFlaggedAt: Date | null;
          netcraftFlaggedAt: Date | null;
          smartscreenFlaggedAt: Date | null;
          dnsUnresolvableAt: Date | null;
          hostStatusAt: Date | null;
          hostStatusKind: string | null;
          hostStatusProvider: string | null;
          hostStatusReason: string | null;
          hostStatusUrl: string | null;
        }>;
      }>();

      for (const row of result.rows) {
        const id = row.redirect_id;
        if (!redirects.has(id)) {
          const sourceUrl = formatUrl(row.source_url);
          const siblingCount = Number(row.sibling_count ?? 0);
          const originIpCount = Number(row.origin_ip_count ?? 0);
          const discoveryParts: string[] = [];
          if (siblingCount > 0) {
            discoveryParts.push(`**DOM Siblings Promoted:** ${siblingCount}`);
          }
          if (originIpCount > 0) {
            discoveryParts.push(`**Origin IPs Promoted:** ${originIpCount}`);
          }
          const siblingLine =
            discoveryParts.length > 0 ? `\n${discoveryParts.join(" · ")}` : "";
          const header = `**Source URL:** [${sourceUrl.display}](${sourceUrl.full})\n**Type:** ${row.type}${siblingLine}`;
          redirects.set(id, { header, destinations: [] });
        }
        if (row.destination_url) {
          // Use a compact timestamp format: relative time (<t:timestamp:R>)
          const firstSeen = `<t:${Math.floor(new Date(row.first_seen).getTime() / 1000)}:R>`;
          const lastSeen = `<t:${Math.floor(new Date(row.last_seen).getTime() / 1000)}:R>`;
          redirects.get(id)?.destinations.push({
            url: row.destination_url,
            firstSeen,
            lastSeen,
            isScam: row.is_scam,
            classifierIsScam: row.classifier_is_scam ?? null,
            confidenceScore: row.confidence_score,
            decisionModelTargetProbability:
              row.decision_model_target_probability ?? null,
            decisionModelAction: row.decision_model_action ?? null,
            decisionModelApplied: row.decision_model_applied ?? null,
            signals: {
              fullscreen: row.signal_fullscreen || false,
              keyboardLock: row.signal_keyboard_lock || false,
              pointerLock: row.signal_pointer_lock || false,
              thirdPartyHosting: row.signal_third_party_hosting || false,
              ipAddress: row.signal_ip_address || false,
              pageFrozen: row.signal_page_frozen || false,
              workerBomb: row.signal_worker_bomb || false,
            },
            firstSeenDate: new Date(row.first_seen),
            hasTakedownStatus: row.has_takedown_status,
            safebrowsingFlaggedAt: row.safebrowsing_flagged_at ? new Date(row.safebrowsing_flagged_at) : null,
            netcraftFlaggedAt: row.netcraft_flagged_at ? new Date(row.netcraft_flagged_at) : null, 
            smartscreenFlaggedAt: row.smartscreen_flagged_at ? new Date(row.smartscreen_flagged_at) : null,
            dnsUnresolvableAt: row.dns_unresolvable_at ? new Date(row.dns_unresolvable_at) : null,
            hostStatusAt: row.host_status_at ? new Date(row.host_status_at) : null,
            hostStatusKind: row.host_status_kind ?? null,
            hostStatusProvider: row.host_status_provider ?? null,
            hostStatusReason: row.host_status_reason ?? null,
            hostStatusUrl: row.host_status_url ?? null
          });
        }
      }

      // Create an embed for each redirect
      for (const [redirectId, info] of redirects.entries()) {
        const embed = new EmbedBuilder()
          .setTitle(`Redirect ID: ${redirectId}`)
          .setColor(0x00ae86);
        
        // Truncate the header if it's too long
        let header = info.header;
        if (header.length > 1000) {
          // Find the URL in the header
          const urlMatch = header.match(/\[.+?\]\((.+?)\)/);
          if (urlMatch && urlMatch[1].length > 100) {
            // Get the domain part of the URL
            let domain = "";
            try {
              domain = new URL(urlMatch[1]).hostname;
            } catch (e) {
              domain = urlMatch[1].split('/')[0];
            }
            
            // Replace the long URL with just the domain
            const truncatedUrl = `${domain}... (truncated)`;
            header = header.replace(urlMatch[1], truncatedUrl);
          }
        }
        
        embed.addFields({
          name: "Configuration",
          value: header.length > 1024 ? 
            header.substring(0, 1000) + "... (truncated)" : 
            header,
          inline: false
        });

        // Add destination fields (max 8 destinations = 24 fields)
        for (const dest of info.destinations) {
          const destUrl = formatUrl(dest.url);
          
          // Truncate long destination URLs to avoid exceeding Discord's 1024 character limit
          let destinationDisplay = destUrl.display;
          let destinationFull = destUrl.full;
          
          // If the full URL is too long, truncate it
          if (destinationFull.length > 100) {
            try {
              const urlObj = new URL(destinationFull);
              destinationFull = `${urlObj.origin}${urlObj.pathname.substring(0, 15)}... (truncated)`;
            } catch (e) {
              destinationFull = destinationFull.substring(0, 100) + "... (truncated)";
            }
          }
          
          // Build takedown status lines
          let takedownStatusLines = [];
          
          // Only show status for destinations that have been checked
          if (dest.isScam && dest.hasTakedownStatus) {
            if (dest.safebrowsingFlaggedAt) {
              const timeDiff = formatTimeDifference(dest.firstSeenDate, dest.safebrowsingFlaggedAt);
              takedownStatusLines.push(`${EMOJI.SAFEBROWSING} ${timeDiff}`);
            }
            
            if (dest.netcraftFlaggedAt) {
              const timeDiff = formatTimeDifference(dest.firstSeenDate, dest.netcraftFlaggedAt);
              takedownStatusLines.push(`${EMOJI.NETCRAFT} ${timeDiff}`);
            }
            
            if (dest.smartscreenFlaggedAt) {
              const timeDiff = formatTimeDifference(dest.firstSeenDate, dest.smartscreenFlaggedAt);
              takedownStatusLines.push(`${EMOJI.SMARTSCREEN} ${timeDiff}`);
            }
            
            if (dest.dnsUnresolvableAt) {
              const timeDiff = formatTimeDifference(dest.firstSeenDate, dest.dnsUnresolvableAt);
              takedownStatusLines.push(`${EMOJI.DNS} ${timeDiff}`);
            }

            if (dest.hostStatusAt) {
              const indicator = formatHostStatusIndicator(
                dest.hostStatusKind,
                dest.hostStatusProvider
              );
              const reason = formatHostStatusReason(
                dest.hostStatusKind,
                dest.hostStatusReason
              );
              const reasonSuffix = reason.length > 0 ? ` (${reason})` : "";
              const timeDiff = formatTimeDifference(dest.firstSeenDate, dest.hostStatusAt);
              takedownStatusLines.push(
                `${indicator.emoji} ${indicator.label}${reasonSuffix} ${timeDiff}`
              );
            }
          }
          
          let takedownStatus = takedownStatusLines.join(' | ');
          
          // Build signals and confidence/Drex display
          const signalsDisplay = formatStatusDestinationScores(dest);
          
          embed.addFields(
            {
              name: "Destination",
              value: `[${destinationDisplay}](${destinationFull})${signalsDisplay}\n${takedownStatus}`,
              inline: true
            },
            {
              name: "Timeline",
              value: `First: ${dest.firstSeen}\nLast: ${dest.lastSeen}`,
              inline: true
            },
            {
              name: "Scam",
              value: `${dest.isScam ? "Yes" : "No"}`,
              inline: true
            }
          );
        }

        embeds.push(embed);
      }

      // Add legend as footer to the last embed, or create a legend embed if we have scams
      if (embeds.length > 0) {
        // Check if any destinations are scams (to show signal legend)
        const hasScams = Array.from(redirects.values()).some(r => 
          r.destinations.some(d => d.isScam)
        );
        
        if (hasScams) {
          embeds[embeds.length - 1].setFooter({ 
            text: `Signal Legend: ${getSignalLegend()}` 
          });
        }
      }

      // Show summary embed (pacing + Web Push metrics) in the primary reply,
      // then follow up with individual redirect embeds.
      await interaction.editReply({ embeds: [summaryEmbed] });
      for (const embed of embeds) {
        await interaction.followUp({ embeds: [embed], flags: "Ephemeral"});
      }
    } catch (error) {
      console.error("Error fetching status:", error);
      await interaction.editReply("There was an error fetching the status.");
    } finally {
      client.release();
    }
  },
};