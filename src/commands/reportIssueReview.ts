import { CommandDefinition } from "./commands.js";
import {
  SlashCommandBuilder,
  EmbedBuilder,
  ChatInputCommandInteraction,
  PermissionFlagsBits,
} from "discord.js";
import pool from "../dbPool.js";
import {
  rejectNetcraftIssueCandidate,
  submitNetcraftIssue,
} from "../services/netcraftIssueService.js";
import { formatUrl } from "../utils/discordFormatting.js";

interface CandidateRow {
  id: number;
  followup_id: number;
  submission_uuid: string;
  url: string;
  status: string;
  reason: string | null;
  evidence: Record<string, unknown> | null;
  payload: Record<string, unknown> | null;
  response: Record<string, unknown> | null;
  created_at: Date;
  submitted_at: Date | null;
  origin: string;
  reported_at: Date;
  netcraft_url_state: string | null;
  screenshot_path: string | null;
}

export const reportIssueReviewCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("report_issue_review")
    .setDescription("Review Netcraft misclassification candidates")
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageGuild)
    .addIntegerOption((option) =>
      option
        .setName("id")
        .setDescription("Candidate ID to approve, reject, or inspect")
        .setRequired(false)
        .setMinValue(1)
    )
    .addStringOption((option) =>
      option
        .setName("action")
        .setDescription("Action for the selected candidate")
        .setRequired(false)
        .addChoices(
          { name: "approve", value: "approve" },
          { name: "reject", value: "reject" }
        )
    )
    .addIntegerOption((option) =>
      option
        .setName("limit")
        .setDescription("Number of candidates to list (default 5, max 10)")
        .setRequired(false)
        .setMinValue(1)
        .setMaxValue(10)
    )
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });

    const id = interaction.options.getInteger("id");
    const action = interaction.options.getString("action");
    const limit = interaction.options.getInteger("limit") ?? 5;

    try {
      if (id != null && action === "approve") {
        const result = await submitNetcraftIssue(id);
        await interaction.editReply(
          `${result.ok ? "✅" : "❌"} ${result.message} (HTTP ${result.status})`
        );
        return;
      }

      if (id != null && action === "reject") {
        const rejected = await rejectNetcraftIssueCandidate(id);
        await interaction.editReply(
          rejected
            ? `🗑️ Candidate ${id} rejected.`
            : `Candidate ${id} was not found or is no longer pending.`
        );
        return;
      }

      const result = await pool.query<CandidateRow>(
        `SELECT c.id, c.followup_id, c.submission_uuid, c.url, c.status,
                c.reason, c.evidence, c.payload, c.response, c.created_at,
                c.submitted_at, f.origin, f.reported_at,
                n.url_state AS netcraft_url_state,
                e.path AS screenshot_path
         FROM report_issue_candidates c
         JOIN report_followups f ON f.id = c.followup_id
         LEFT JOIN netcraft_report_followups n ON n.followup_id = c.followup_id
         LEFT JOIN report_evidence e
           ON e.report_submission_id = c.report_submission_id
          AND e.kind = 'screenshot'
         WHERE c.channel = 'netcraft'
           AND ($1::bigint IS NULL OR c.id = $1::bigint)
           AND ($1::bigint IS NOT NULL OR c.status = 'candidate')
         ORDER BY c.created_at ASC
         LIMIT $2`,
        [id, limit]
      );

      const rows = result.rows;
      if (rows.length === 0) {
        await interaction.editReply("No pending issue candidates.");
        return;
      }

      const embed = new EmbedBuilder()
        .setTitle("🧾 Netcraft Issue Candidates")
        .setColor(0xe67e22)
        .setTimestamp();

      for (const row of rows) {
        const evidence = asRecord(row.evidence);
        const links = asRecord(evidence.links);
        const classifier = asRecord(evidence.classifier);
        const decisionModel = asRecord(evidence.decision_model);
        const signals = asRecord(evidence.signals);
        const netcraft = asRecord(evidence.netcraft);
        const display = formatUrl(row.url);

        const signalNames = Object.entries(signals)
          .filter(([, value]) => value === true)
          .map(([name]) => name.replaceAll("_", " "));

        const lines = [
          `Status: \`${row.status}\``,
          `Netcraft: \`${row.netcraft_url_state ?? String(netcraft.url_state ?? "unknown")}\``,
          `Origin: \`${row.origin}\``,
          `Reason: \`${row.reason ?? "unknown"}\``,
          `Classifier: ${formatPercent(classifier.confidence)}`,
          `Decision model: ${formatPercent(decisionModel.target_probability)} target` +
            (decisionModel.action != null
              ? ` · ${String(decisionModel.action)}`
              : ""),
          `Signals: ${signalNames.length > 0 ? signalNames.join(", ") : "none"}`,
        ];

        if (typeof links.urlscan === "string") {
          lines.push(`[URLScan](${links.urlscan})`);
        }
        if (typeof links.cloudflare === "string") {
          lines.push(`[Cloudflare](${links.cloudflare})`);
        }
        if (typeof links.submission === "string") {
          lines.push(`[Netcraft submission](${links.submission})`);
        }
        if (row.screenshot_path != null) {
          lines.push(`Screenshot: \`${row.screenshot_path}\``);
        }

        embed.addFields({
          name: truncate(`#${row.id} · ${display.display}`, 256),
          value: truncate(lines.join("\n"), 1024),
          inline: false,
        });
      }

      embed.setFooter({
        text: id == null
          ? "Approve with /report_issue_review id:<id> action:approve"
          : "No action selected; showing candidate detail.",
      });

      await interaction.editReply({ embeds: [embed] });
    } catch (error) {
      console.error("Error reviewing Netcraft issue candidates:", error);
      await interaction.editReply("There was an error reviewing issue candidates.");
    }
  },
};

function asRecord(value: unknown): Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function formatPercent(value: unknown): string {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return "n/a";
  }
  return `${(value * 100).toFixed(1)}%`;
}

function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 3)}...` : value;
}
