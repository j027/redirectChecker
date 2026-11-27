import {
  AttachmentBuilder,
  ChatInputCommandInteraction,
  EmbedBuilder,
  SlashCommandBuilder,
} from "discord.js";
import { promises as fs } from "fs";
import path from "path";
import { CommandDefinition } from "./commands.js";
import pool from "../dbPool.js";

const ACTION_EXPR = `
  COALESCE(
    d.decision_model_action,
    CASE d.review_reason
      WHEN 'drex_rescue' THEN 'rescue'
      WHEN 'affiliate_veto' THEN 'affiliate_suppression'
      WHEN 'drex_veto' THEN 'veto'
      WHEN 'drex_uncertain' THEN 'uncertain'
      ELSE NULL
    END
  )
`;

const CANDIDATE_ACTIONS = [
  "rescue",
  "affiliate_suppression",
  "veto",
  "uncertain",
] as const;

const LABELS = [
  "true_positive",
  "false_positive",
  "affiliate_scareware",
  "unclear",
] as const;

type CandidateAction = (typeof CANDIDATE_ACTIONS)[number];

function actionLabel(action: string | null): string {
  switch (action) {
    case "rescue":
      return "would rescue";
    case "affiliate_suppression":
      return "would suppress (affiliate)";
    case "veto":
      return "would veto";
    case "uncertain":
      return "uncertain";
    case "agree":
      return "agrees";
    default:
      return action ?? "none";
  }
}

function actionColor(action: string | null): number {
  switch (action) {
    case "rescue":
      return 0x57f287;
    case "affiliate_suppression":
      return 0x95a5a6;
    case "veto":
      return 0xed4245;
    case "uncertain":
      return 0xfee75c;
    default:
      return 0x5865f2;
  }
}

function formatProbability(value: number | null): string {
  return value == null ? "n/a" : Number(value).toFixed(4);
}

function truncate(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 3)}...`;
}

export const drexCommand: CommandDefinition = {
  command: new SlashCommandBuilder()
    .setName("drex")
    .setDescription("Review decision-model candidates")
    .addSubcommand((subcommand) =>
      subcommand
        .setName("list")
        .setDescription("List recent decision-model candidates")
        .addStringOption((option) =>
          option
            .setName("filter")
            .setDescription("Candidate type")
            .setRequired(false)
            .addChoices(
              { name: "All candidates", value: "all" },
              { name: "Rescue", value: "rescue" },
              { name: "Affiliate suppression", value: "affiliate_suppression" },
              { name: "Veto", value: "veto" },
              { name: "Uncertain", value: "uncertain" }
            )
        )
        .addStringOption((option) =>
          option
            .setName("reviewed")
            .setDescription("Review state")
            .setRequired(false)
            .addChoices(
              { name: "Unreviewed", value: "unreviewed" },
              { name: "Reviewed", value: "reviewed" },
              { name: "All", value: "all" }
            )
        )
        .addIntegerOption((option) =>
          option
            .setName("limit")
            .setDescription("Number of candidates (default 5, max 9)")
            .setRequired(false)
            .setMinValue(1)
            .setMaxValue(9)
        )
        .addStringOption((option) =>
          option
            .setName("url")
            .setDescription("Only candidates whose URL contains this text")
            .setRequired(false)
        )
    )
    .addSubcommand((subcommand) =>
      subcommand
        .setName("review")
        .setDescription("Label a decision-model candidate")
        .addIntegerOption((option) =>
          option
            .setName("id")
            .setDescription("Decision model check ID from /drex list")
            .setRequired(true)
            .setMinValue(1)
        )
        .addStringOption((option) =>
          option
            .setName("label")
            .setDescription("Review label")
            .setRequired(true)
            .addChoices(
              { name: "True positive", value: "true_positive" },
              { name: "False positive", value: "false_positive" },
              { name: "Affiliate scareware", value: "affiliate_scareware" },
              { name: "Unclear", value: "unclear" }
            )
        )
        .addStringOption((option) =>
          option
            .setName("notes")
            .setDescription("Optional notes")
            .setRequired(false)
            .setMaxLength(1000)
        )
    )
    .toJSON(),

  async execute(interaction: ChatInputCommandInteraction) {
    await interaction.deferReply({ flags: "Ephemeral" });
    const subcommand = interaction.options.getSubcommand();

    if (subcommand === "review") {
      await reviewCandidate(interaction);
      return;
    }

    await listCandidates(interaction);
  },
};

async function listCandidates(
  interaction: ChatInputCommandInteraction
): Promise<void> {
  const filter =
    (interaction.options.getString("filter") ?? "all") as
      | "all"
      | CandidateAction;
  const reviewed = interaction.options.getString("reviewed") ?? "unreviewed";
  const limit = interaction.options.getInteger("limit") ?? 5;
  const urlFilter = interaction.options.getString("url");

  const params: unknown[] = [];
  const where: string[] = [
    `d.created_at >= NOW() - INTERVAL '7 days'`,
    `${ACTION_EXPR} IN (${CANDIDATE_ACTIONS.map((_, i) => `$${params.length + i + 1}`).join(", ")})`,
  ];
  params.push(...CANDIDATE_ACTIONS);

  if (filter !== "all") {
    params.push(filter);
    where.push(`${ACTION_EXPR} = $${params.length}`);
  }

  if (reviewed === "unreviewed") {
    where.push("d.reviewed_at IS NULL");
  } else if (reviewed === "reviewed") {
    where.push("d.reviewed_at IS NOT NULL");
  }

  if (urlFilter) {
    params.push(`%${urlFilter}%`);
    where.push(`d.source_url ILIKE $${params.length}`);
  }

  const limitParam = params.length + 1;
  params.push(limit);

  const client = await pool.connect();
  try {
    const [summary, result] = await Promise.all([
      client.query<{
        total: string;
        rescue: string;
        affiliate: string;
        veto: string;
        uncertain: string;
        errors: string;
      }>(
        `SELECT
           COUNT(*)::text AS total,
           COUNT(*) FILTER (WHERE ${ACTION_EXPR} = 'rescue')::text AS rescue,
           COUNT(*) FILTER (WHERE ${ACTION_EXPR} = 'affiliate_suppression')::text AS affiliate,
           COUNT(*) FILTER (WHERE ${ACTION_EXPR} = 'veto')::text AS veto,
           COUNT(*) FILTER (WHERE ${ACTION_EXPR} = 'uncertain')::text AS uncertain,
           COUNT(*) FILTER (WHERE decision_model_error IS NOT NULL)::text AS errors
         FROM decision_model_checks d
         WHERE d.created_at >= NOW() - INTERVAL '24 hours'`
      ),
      client.query<{
        id: string;
        created_at: Date;
        source_type: string;
        source_id: string | null;
        source_url: string;
        target_probability: number | null;
        affiliate_probability: number | null;
        action: string | null;
        applied: boolean | null;
        mode: string | null;
        onnx_is_scam: boolean | null;
        onnx_effective_is_scam: boolean | null;
        onnx_confidence: number | null;
        review_reason: string | null;
        reviewed_at: Date | null;
        reviewed_label: string | null;
        notes: string | null;
        screenshot_path: string | null;
        ad_type: string | null;
      }>(
        `SELECT
           d.id::text,
           d.created_at,
           d.source_type,
           d.source_id,
           d.source_url,
           d.decision_model_target_probability AS target_probability,
           d.decision_model_affiliate_probability AS affiliate_probability,
           ${ACTION_EXPR} AS action,
           d.decision_model_applied AS applied,
           d.decision_model_mode AS mode,
           d.onnx_is_scam,
           d.onnx_effective_is_scam,
           d.onnx_confidence,
           d.review_reason,
           d.reviewed_at,
           d.reviewed_label,
           d.notes,
           i.screenshot_path,
           a.ad_type
         FROM decision_model_checks d
         LEFT JOIN decision_model_images i ON i.id = d.image_id
         LEFT JOIN ads a ON a.id = d.ad_id
         WHERE ${where.join(" AND ")}
         ORDER BY d.created_at DESC
         LIMIT $${limitParam}`,
        params
      ),
    ]);

    const counts = summary.rows[0];
    const mode = result.rows.find((row) => row.mode)?.mode ?? "advisory";
    const summaryEmbed = new EmbedBuilder()
      .setTitle("Drex — decision-model audit")
      .setColor(0x5865f2)
      .setDescription(
        `**Mode:** ${mode}\n` +
          `**Last 24h:** ${counts.rescue} rescue · ${counts.affiliate} affiliate · ` +
          `${counts.veto} veto · ${counts.uncertain} uncertain · ${counts.errors} errors\n` +
          `Showing ${result.rows.length} of ${counts.total} candidates ` +
          `(${filter}, ${reviewed})`
      );

    const embeds: EmbedBuilder[] = [summaryEmbed];
    const files: AttachmentBuilder[] = [];

    for (const row of result.rows) {
      const action = row.action;
      const embed = new EmbedBuilder()
        .setTitle(`Drex #${row.id} — ${actionLabel(action)}`)
        .setColor(actionColor(action))
        .addFields(
          {
            name: "URL",
            value: truncate(row.source_url, 1000),
            inline: false,
          },
          {
            name: "Probabilities",
            value:
              `Target: ${formatProbability(row.target_probability)}\n` +
              `Affiliate: ${formatProbability(row.affiliate_probability)}`,
            inline: true,
          },
          {
            name: "ONNX",
            value:
              `Raw: ${row.onnx_is_scam ? "scam" : "clean"}\n` +
              `Effective: ${row.onnx_effective_is_scam ? "scam" : "clean"}\n` +
              `Confidence: ${formatProbability(row.onnx_confidence)}`,
            inline: true,
          },
          {
            name: "Action",
            value:
              `${actionLabel(action)}\n` +
              `${row.applied ? "Applied" : "Advisory only"} (${row.mode ?? "advisory"})`,
            inline: true,
          },
          {
            name: "Review",
            value: row.reviewed_at
              ? `${row.reviewed_label ?? "reviewed"}${row.notes ? `\n${truncate(row.notes, 400)}` : ""}`
              : "Unreviewed",
            inline: false,
          }
        )
        .setFooter({
          text: `${row.source_type}${row.ad_type ? ` / ${row.ad_type}` : ""}${
            row.source_id ? ` / ${row.source_id}` : ""
          }`,
        });

      if (row.screenshot_path) {
        try {
          await fs.access(row.screenshot_path);
          const filename = path.basename(row.screenshot_path);
          files.push(new AttachmentBuilder(row.screenshot_path));
          embed.setImage(`attachment://${filename}`);
        } catch {
          // The image was pruned or the path is from another environment.
        }
      }

      embeds.push(embed);
    }

    await interaction.editReply({
      embeds: embeds.slice(0, 10),
      files: files.slice(0, 9),
    });

    if (result.rows.length === 0) {
      await interaction.editReply({
        embeds: [summaryEmbed],
        content: "No candidates matched those filters.",
      });
    }
  } catch (error) {
    console.error("Error listing Drex candidates:", error);
    await interaction.editReply("There was an error fetching Drex candidates.");
  } finally {
    client.release();
  }
}

async function reviewCandidate(
  interaction: ChatInputCommandInteraction
): Promise<void> {
  const id = interaction.options.getInteger("id", true);
  const label = interaction.options.getString("label", true);
  if (!LABELS.includes(label as (typeof LABELS)[number])) {
    await interaction.editReply("Unknown review label.");
    return;
  }
  const notes = interaction.options.getString("notes");

  const client = await pool.connect();
  try {
    const result = await client.query(
      `UPDATE decision_model_checks
       SET reviewed_at = NOW(),
           reviewed_label = $2,
           notes = COALESCE($3, notes)
       WHERE id = $1
       RETURNING id`,
      [id, label, notes]
    );

    if (result.rowCount === 0) {
      await interaction.editReply(`No decision-model check found with ID ${id}.`);
      return;
    }

    await interaction.editReply(
      `Marked Drex check **#${id}** as **${label}**.` +
        (notes ? `\nNotes: ${truncate(notes, 500)}` : "")
    );
  } catch (error) {
    console.error("Error reviewing Drex candidate:", error);
    await interaction.editReply("There was an error saving the review.");
  } finally {
    client.release();
  }
}
