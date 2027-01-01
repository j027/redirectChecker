import { promises as fs } from "fs";
import path from "path";
import { CommandDefinition } from "./commands.js";
import {
  ActionRowBuilder,
  AttachmentBuilder,
  ButtonBuilder,
  ButtonInteraction,
  ButtonStyle,
  ChatInputCommandInteraction,
  EmbedBuilder,
  PermissionFlagsBits,
  SlashCommandBuilder,
} from "discord.js";
import pool from "../dbPool.js";
import {
  rejectNetcraftIssueCandidate,
  submitNetcraftIssue,
} from "../services/followups/netcraftIssueService.js";
import {
  describeNetcraftEvidenceBasis,
  formatClassifierEvidence,
  formatDecisionModelEvidence,
  type NetcraftClassificationSummary,
} from "../services/reporting/netcraftReportPayload.js";

const MAX_INLINE_SCREENSHOT_BYTES = 8 * 1024 * 1024;
const NETCRAFT_ISSUE_BUTTON_PREFIX = "netcraft_issue:";

type ReviewButtonAction = "approve" | "reject" | "skip";

interface CandidateRow {
  id: number;
  followup_id: number;
  submission_uuid: string;
  url: string;
  status: string;
  reason: string | null;
  reviewer_type?: string | null;
  reviewer_notes?: string | null;
  evidence: Record<string, unknown> | null;
  payload: Record<string, unknown> | null;
  response: Record<string, unknown> | null;
  created_at: Date;
  submitted_at: Date | null;
  resolved_at?: Date | null;
  origin: string;
  reported_at: Date;
  netcraft_url_state: string | null;
  screenshot_path: string | null;
}

interface QueuePosition {
  position: number;
  total: number;
}

export function isNetcraftIssueButton(customId: string): boolean {
  return customId.startsWith(NETCRAFT_ISSUE_BUTTON_PREFIX);
}

function parseButtonCustomId(
  customId: string
): { action: ReviewButtonAction; candidateId: number } | null {
  const match = customId.match(/^netcraft_issue:(approve|reject|skip):(\d+)$/);
  if (match == null) {
    return null;
  }
  const candidateId = Number(match[2]);
  if (!Number.isSafeInteger(candidateId) || candidateId <= 0) {
    return null;
  }
  return {
    action: match[1] as ReviewButtonAction,
    candidateId,
  };
}

function buildReviewActionRow(
  candidateId: number
): ActionRowBuilder<ButtonBuilder> {
  return new ActionRowBuilder<ButtonBuilder>().addComponents(
    new ButtonBuilder()
      .setCustomId(`${NETCRAFT_ISSUE_BUTTON_PREFIX}approve:${candidateId}`)
      .setLabel("Approve")
      .setEmoji("✅")
      .setStyle(ButtonStyle.Success),
    new ButtonBuilder()
      .setCustomId(`${NETCRAFT_ISSUE_BUTTON_PREFIX}reject:${candidateId}`)
      .setLabel("Reject")
      .setEmoji("🗑️")
      .setStyle(ButtonStyle.Danger),
    new ButtonBuilder()
      .setCustomId(`${NETCRAFT_ISSUE_BUTTON_PREFIX}skip:${candidateId}`)
      .setLabel("Skip")
      .setEmoji("⏭️")
      .setStyle(ButtonStyle.Secondary)
  );
}

async function fetchPendingCandidateIds(): Promise<number[]> {
  const result = await pool.query<{ id: number }>(
    `SELECT c.id
     FROM report_issue_candidates c
     WHERE c.channel = 'netcraft'
       AND c.status = 'candidate'
     ORDER BY c.created_at DESC, c.id DESC`
  );
  return result.rows.map((row) => Number(row.id));
}

async function fetchCandidateById(
  candidateId: number
): Promise<CandidateRow | null> {
  const result = await pool.query<CandidateRow>(
    `SELECT c.id, c.followup_id, c.submission_uuid, c.url, c.status,
            c.reason, c.reviewer_type, c.reviewer_notes, c.evidence, c.payload,
            c.response, c.created_at,
            c.submitted_at, c.resolved_at, f.origin, f.reported_at,
            n.url_state AS netcraft_url_state,
            e.path AS screenshot_path
     FROM report_issue_candidates c
     JOIN report_followups f ON f.id = c.followup_id
     LEFT JOIN netcraft_report_followups n ON n.followup_id = c.followup_id
     LEFT JOIN report_evidence e
       ON e.report_submission_id = c.report_submission_id
      AND e.kind = 'screenshot'
     WHERE c.channel = 'netcraft'
       AND c.id = $1::bigint
     LIMIT 1`,
    [candidateId]
  );
  return result.rows[0] ?? null;
}

async function buildCandidateCardPayload(
  row: CandidateRow,
  queuePosition: QueuePosition | null,
  banner?: string
) {
  const embed = new EmbedBuilder()
    .setTitle(`🧾 Netcraft Issue Candidate #${row.id}`)
    .setColor(0xe67e22)
    .setTimestamp(row.created_at)
    .addFields(
      {
        name: "URL",
        value: truncate(row.url, 1024),
        inline: false,
      },
      {
        name: "Evidence",
        value: truncate(buildCandidateLines(row).join("\n"), 1024),
        inline: false,
      }
    );

  const additionalInfo = row.payload?.additional_info;
  if (typeof additionalInfo === "string" && additionalInfo.length > 0) {
    embed.addFields({
      name: "Proposed issue text",
      value: truncate(additionalInfo, 1024),
      inline: false,
    });
  }

  const files: AttachmentBuilder[] = [];
  const budget = { remainingBytes: MAX_INLINE_SCREENSHOT_BYTES };
  const imageUrl = await attachCandidateScreenshot(row, files, budget);
  if (imageUrl != null) {
    embed.setImage(imageUrl);
  } else {
    embed.addFields({
      name: "Screenshot",
      value: "No screenshot available for this candidate.",
      inline: false,
    });
  }

  embed.setFooter({
    text:
      queuePosition != null
        ? `Pending: ${queuePosition.position} of ${queuePosition.total}`
        : `Status: ${row.status}`,
  });

  const components =
    row.status === "candidate" ? [buildReviewActionRow(row.id)] : [];

  return {
    content: banner ?? "",
    embeds: [embed],
    files,
    attachments: [] as [],
    components,
  };
}

export async function handleNetcraftIssueButton(
  interaction: ButtonInteraction
): Promise<void> {
  if (!interaction.memberPermissions?.has(PermissionFlagsBits.ManageGuild)) {
    await interaction.reply({
      content:
        "You need Manage Server permission to review Netcraft issue candidates.",
      flags: "Ephemeral",
    });
    return;
  }

  const parsed = parseButtonCustomId(interaction.customId);
  if (parsed == null) {
    await interaction.reply({
      content: "Invalid review button.",
      flags: "Ephemeral",
    });
    return;
  }

  await interaction.deferUpdate();

  const beforeIds = await fetchPendingCandidateIds();
  const beforeIdx = beforeIds.indexOf(parsed.candidateId);

  let banner: string;
  if (parsed.action === "approve") {
    const result = await submitNetcraftIssue(parsed.candidateId, {
      reviewerType: "human",
    });
    banner = `${result.ok ? "✅" : "❌"} #${parsed.candidateId}: ${result.message} (HTTP ${result.status})`;
  } else if (parsed.action === "reject") {
    const rejected = await rejectNetcraftIssueCandidate(parsed.candidateId, {
      reviewerType: "human",
    });
    banner = rejected
      ? `🗑️ Rejected #${parsed.candidateId}.`
      : `Candidate #${parsed.candidateId} was already handled.`;
  } else {
    banner =
      beforeIds.length <= 1
        ? `⏭️ Skipped #${parsed.candidateId} (only pending candidate in queue).`
        : `⏭️ Skipped #${parsed.candidateId}.`;
  }

  const remainingIds =
    parsed.action === "skip" ? beforeIds : await fetchPendingCandidateIds();

  if (remainingIds.length === 0) {
    await interaction.editReply({
      content: `${banner}\n🎉 Queue empty — no more pending Netcraft issue candidates.`,
      embeds: [],
      files: [],
      attachments: [],
      components: [],
    });
    return;
  }

  let nextIdx = 0;
  if (parsed.action === "skip") {
    nextIdx = beforeIdx >= 0 ? (beforeIdx + 1) % remainingIds.length : 0;
  } else if (beforeIdx >= 0 && beforeIdx < remainingIds.length) {
    nextIdx = beforeIdx;
  }

  const nextId = remainingIds[nextIdx];
  const nextRow = await fetchCandidateById(nextId);
  if (nextRow == null) {
    await interaction.editReply({
      content: `${banner}\n🎉 Queue empty — no more pending Netcraft issue candidates.`,
      embeds: [],
      files: [],
      attachments: [],
      components: [],
    });
    return;
  }

  const payload = await buildCandidateCardPayload(
    nextRow,
    { position: nextIdx + 1, total: remainingIds.length },
    banner
  );
  await interaction.editReply(payload);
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
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });

    const id = interaction.options.getInteger("id");
    const action = interaction.options.getString("action");

    try {
      if (id != null && action === "approve") {
        const result = await submitNetcraftIssue(id, { reviewerType: "human" });
        await interaction.editReply(
          `${result.ok ? "✅" : "❌"} ${result.message} (HTTP ${result.status})`
        );
        return;
      }

      if (id != null && action === "reject") {
        const rejected = await rejectNetcraftIssueCandidate(id, {
          reviewerType: "human",
        });
        await interaction.editReply(
          rejected
            ? `🗑️ Candidate ${id} rejected.`
            : `Candidate ${id} was not found or is no longer pending.`
        );
        return;
      }

      if (id != null) {
        const row = await fetchCandidateById(id);
        if (row == null) {
          await interaction.editReply(`Candidate ${id} not found.`);
          return;
        }
        const pendingIds = await fetchPendingCandidateIds();
        const pendingIdx = pendingIds.indexOf(Number(row.id));
        const queuePosition =
          pendingIdx >= 0
            ? { position: pendingIdx + 1, total: pendingIds.length }
            : null;
        const payload = await buildCandidateCardPayload(row, queuePosition);
        await interaction.editReply(payload);
        return;
      }

      const pendingIds = await fetchPendingCandidateIds();
      if (pendingIds.length === 0) {
        await interaction.editReply("No pending issue candidates.");
        return;
      }

      const row = await fetchCandidateById(pendingIds[0]);
      if (row == null) {
        await interaction.editReply("No pending issue candidates.");
        return;
      }

      const payload = await buildCandidateCardPayload(row, {
        position: 1,
        total: pendingIds.length,
      });
      await interaction.editReply(payload);
    } catch (error) {
      console.error("Error reviewing Netcraft issue candidates:", error);
      await interaction.editReply("There was an error reviewing issue candidates.");
    }
  },
};

function formatReviewTimestamp(value: Date | string | null | undefined): string | null {
  if (value == null) {
    return null;
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return null;
  }
  return `<t:${Math.floor(date.getTime() / 1000)}:f>`;
}

function buildCandidateLines(row: CandidateRow): string[] {
  const evidence = asRecord(row.evidence);
  const links = asRecord(evidence.links);
  const classifier = asRecord(evidence.classifier);
  const decisionModel = asRecord(evidence.decision_model);
  const signals = asRecord(evidence.signals);
  const netcraft = asRecord(evidence.netcraft);

  const signalNames = Object.entries(signals)
    .filter(([, value]) => value === true)
    .map(([name]) => name.replaceAll("_", " "));

  const basisSummary: NetcraftClassificationSummary = {
    classifierIsScam:
      typeof classifier.is_scam === "boolean" ? classifier.is_scam : null,
    classifierConfidence:
      typeof classifier.confidence === "number"
        ? classifier.confidence
        : null,
    decisionModel: {
      targetProbability:
        typeof decisionModel.target_probability === "number"
          ? decisionModel.target_probability
          : null,
      action:
        typeof decisionModel.action === "string"
          ? decisionModel.action
          : null,
      applied:
        typeof decisionModel.applied === "boolean"
          ? decisionModel.applied
          : null,
    },
  };

  const lines = [
    `Status: \`${row.status}\``,
    `Netcraft: \`${row.netcraft_url_state ?? String(netcraft.url_state ?? "unknown")}\``,
    `Origin: \`${row.origin}\``,
    `Reason: \`${row.reason ?? "unknown"}\``,
    `Basis: ${describeNetcraftEvidenceBasis(basisSummary)}`,
    formatDecisionModelEvidence(
      decisionModel.target_probability,
      decisionModel.action
    ),
    formatClassifierEvidence(
      basisSummary.classifierIsScam,
      basisSummary.classifierConfidence
    ),
    `Signals: ${signalNames.length > 0 ? signalNames.join(", ") : "none"}`,
  ];

  if (typeof row.reviewer_type === "string" && row.reviewer_type.length > 0) {
    lines.push(`Reviewer: \`${row.reviewer_type}\``);
  }
  if (typeof row.reviewer_notes === "string" && row.reviewer_notes.length > 0) {
    lines.push(`Notes: ${truncate(row.reviewer_notes, 200)}`);
  }

  const submittedAt = formatReviewTimestamp(row.submitted_at);
  if (submittedAt != null) {
    lines.push(`Appeal submitted: ${submittedAt}`);
  }
  const resolvedAt = formatReviewTimestamp(row.resolved_at);
  if (resolvedAt != null) {
    const label =
      row.status === "no_effect"
        ? "Closed without effect"
        : row.status === "netcraft_declined"
          ? "Declined by Netcraft"
          : "Resolved";
    lines.push(`${label}: ${resolvedAt}`);
  }

  const linkParts: string[] = [];
  if (typeof links.urlscan === "string") {
    linkParts.push(`[URLScan](${links.urlscan})`);
  }
  if (typeof links.cloudflare === "string") {
    linkParts.push(`[Cloudflare](${links.cloudflare})`);
  }
  if (typeof links.submission === "string") {
    linkParts.push(`[Netcraft](${links.submission})`);
  }
  if (linkParts.length > 0) {
    lines.push(linkParts.join(" · "));
  }

  return lines;
}

async function attachCandidateScreenshot(
  row: CandidateRow,
  files: AttachmentBuilder[],
  budget: { remainingBytes: number }
): Promise<string | null> {
  if (row.screenshot_path != null) {
    try {
      const evidenceRoot = path.join(process.cwd(), "data", "evidence");
      const absolutePath = path.resolve(process.cwd(), row.screenshot_path);
      const relativeToRoot = path.relative(evidenceRoot, absolutePath);
      if (
        !relativeToRoot.startsWith("..") &&
        !path.isAbsolute(relativeToRoot)
      ) {
        const stats = await fs.stat(absolutePath);
        if (stats.size <= budget.remainingBytes) {
          const filename = `candidate-${row.id}.png`;
          files.push(
            new AttachmentBuilder(absolutePath, {
              name: filename,
              description: truncate(`Screenshot for ${row.url}`, 200),
            })
          );
          budget.remainingBytes -= stats.size;
          return `attachment://${filename}`;
        }
      }
    } catch (error) {
      console.error(
        `Could not attach screenshot for candidate ${row.id}: ${error}`
      );
    }
  }

  return urlscanScreenshotUrl(asRecord(asRecord(row.evidence).links));
}

function urlscanScreenshotUrl(
  links: Record<string, unknown>
): string | null {
  const result = links.urlscan;
  if (typeof result !== "string") {
    return null;
  }

  const match = result.match(/\/result\/([^/?#]+)/);
  return match != null
    ? `https://urlscan.io/screenshots/${match[1]}.png`
    : null;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function truncate(value: string, max: number): string {
  return value.length > max ? `${value.slice(0, max - 3)}...` : value;
}
