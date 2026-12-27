import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  PermissionFlagsBits,
  type ButtonInteraction,
  type ChatInputCommandInteraction,
} from "discord.js";

const mockQuery = vi.fn();
const mockSubmitNetcraftIssue = vi.fn();
const mockRejectNetcraftIssueCandidate = vi.fn();

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: (...args: unknown[]) => mockQuery(...args),
  },
}));

vi.mock(
  "../../../src/services/followups/netcraftIssueService.js",
  async (importOriginal) => {
    const actual =
      await importOriginal<
    typeof import("../../../src/services/followups/netcraftIssueService.js")
  >();
  return {
    ...actual,
      submitNetcraftIssue: (...args: unknown[]) =>
        mockSubmitNetcraftIssue(...args),
    rejectNetcraftIssueCandidate: (...args: unknown[]) =>
      mockRejectNetcraftIssueCandidate(...args),
  };
  },
);

import {
  buildAdditionalInfo,
  classifyNetcraftIssueEligibility,
} from "../../../src/services/followups/netcraftIssueService.js";
import {
  handleNetcraftIssueButton,
  isNetcraftIssueButton,
  reportIssueReviewCommand,
} from "../../../src/commands/reportIssueReview.js";

function baseGateRow(overrides: Record<string, unknown> = {}) {
  return {
    is_scam: true,
    confidence_score: 0.95,
    signal_fullscreen: false,
    signal_keyboard_lock: true,
    signal_pointer_lock: false,
    signal_worker_bomb: false,
    decision_model_is_target: true,
    decision_model_target_probability: 0.99,
    decision_model_affiliate_is_scareware: false,
    decision_model_action: "agree",
    decision_model_applied: false,
    screenshot_path: "data/evidence/screenshots/example.png",
    ...overrides,
  };
}

function makeCandidateRow(id: number, overrides: Record<string, unknown> = {}) {
  return {
    id,
    followup_id: id + 100,
    submission_uuid: `uuid-${id}`,
    url: `https://scam-${id}.example/`,
    status: "candidate",
    reason: "netcraft_no_threats_strong_scam",
    evidence: {
      classifier: { is_scam: true, confidence: 0.99 },
      decision_model: { target_probability: 0.999, action: "agree" },
      signals: { keyboard_lock: true },
      netcraft: { url_state: "no threats" },
      links: {
        urlscan: `https://urlscan.io/result/scan-${id}/`,
        submission: `https://report.netcraft.com/submission/uuid-${id}`,
      },
    },
    payload: {
      additional_info: `Appeal text for ${id}`,
    },
    response: null,
    created_at: new Date("2026-12-18T12:00:00Z"),
    submitted_at: null,
    origin: "redirect_checker",
    reported_at: new Date("2026-12-18T11:50:00Z"),
    netcraft_url_state: "no threats",
    screenshot_path: null,
    ...overrides,
  };
}

describe("classifyNetcraftIssueEligibility", () => {
  it("qualifies strong classifier + signal + decision-model consensus scams with a stored screenshot", () => {
    const result = classifyNetcraftIssueEligibility(baseGateRow());
    expect(result).toEqual({
      eligible: true,
      reasonSuffix: "strong_scam",
      activeSignals: ["keyboard lock"],
    });
  });

  it("qualifies active Drex rescues even when ONNX confidence is below 85%", () => {
    const result = classifyNetcraftIssueEligibility(
      baseGateRow({
        confidence_score: 0.6228,
        signal_keyboard_lock: true,
        decision_model_target_probability: 0.9992,
        decision_model_action: "rescue",
        decision_model_applied: true,
      }),
    );
    expect(result).toEqual({
      eligible: true,
      reasonSuffix: "drex_rescue",
      activeSignals: ["keyboard lock"],
    });
  });

  it("qualifies active Drex rescues even when no lock signals fired", () => {
    const result = classifyNetcraftIssueEligibility(
      baseGateRow({
        confidence_score: 0.45,
        signal_keyboard_lock: false,
        decision_model_target_probability: 0.95,
        decision_model_action: "rescue",
        decision_model_applied: true,
      }),
    );
    expect(result).toEqual({
      eligible: true,
      reasonSuffix: "drex_rescue",
      activeSignals: [],
    });
  });

  it("rejects candidates without a stored screenshot", () => {
    expect(
      classifyNetcraftIssueEligibility(baseGateRow({ screenshot_path: null }))
        .eligible,
    ).toBe(false);
    expect(
      classifyNetcraftIssueEligibility(baseGateRow({ screenshot_path: "   " }))
        .eligible,
    ).toBe(false);
  });

  it("rejects advisory-only rescues when ONNX confidence is below 85%", () => {
    const result = classifyNetcraftIssueEligibility(
      baseGateRow({
        confidence_score: 0.62,
        decision_model_action: "rescue",
        decision_model_applied: false,
      }),
    );
    expect(result.eligible).toBe(false);
    expect(result.reasonSuffix).toBeNull();
  });

  it("rejects non-scams, vetoes, affiliate suppressions, and low Drex scores", () => {
    expect(
      classifyNetcraftIssueEligibility(baseGateRow({ is_scam: false }))
        .eligible,
    ).toBe(false);
    expect(
      classifyNetcraftIssueEligibility(
        baseGateRow({ decision_model_action: "veto" }),
      ).eligible,
    ).toBe(false);
    expect(
      classifyNetcraftIssueEligibility(
        baseGateRow({ decision_model_action: "affiliate_suppression" }),
      ).eligible,
    ).toBe(false);
    expect(
      classifyNetcraftIssueEligibility(
        baseGateRow({ decision_model_affiliate_is_scareware: true }),
      ).eligible,
    ).toBe(false);
    expect(
      classifyNetcraftIssueEligibility(
        baseGateRow({
          decision_model_is_target: false,
          decision_model_target_probability: 0.39,
        }),
      ).eligible,
    ).toBe(false);
  });
});

describe("buildAdditionalInfo", () => {
  it("formats concise analyst-focused appeal text without internal model percentages", () => {
    const text = buildAdditionalInfo({
      url: "https://scam.example/landers/01_ph_mp/",
      netcraftUrlState: "no threats",
      signals: ["keyboard lock"],
      links: {
        submission: "https://report.netcraft.com/submission/abc123",
        urlscan: "https://urlscan.io/result/u1/",
        cloudflare: "https://radar.cloudflare.com/scan/c1",
      },
      screenshotAvailable: true,
    });

    expect(text).toContain(
      "Misclassification report from a tech support scam hunter investigation.",
    );
    expect(text).toContain(
      "Note: This page is a tech support scam. These pages sometimes use cloaking (IP/browser/referer filtering) or require user interaction (such as clicking a fake consent or age-gate overlay) before showing the full scam alert, so automated scanners may see a benign, decoy, or incomplete page.",
    );
    expect(text).toContain("Observed browser signals: keyboard lock.");
    expect(text).toContain(
      "A screenshot captured live at report time is attached as evidence.",
    );
    expect(text).toContain("URLScan: https://urlscan.io/result/u1/");
    expect(text).toContain(
      "Cloudflare Radar: https://radar.cloudflare.com/scan/c1",
    );
    expect(text).not.toMatch(
      /Our classifier|Decision model|affiliate probability/i,
    );
  });

  it("omits optional links and screenshot sentence when unavailable", () => {
    const text = buildAdditionalInfo({
      url: "https://scam.example/",
      netcraftUrlState: "rejected",
      signals: [],
      links: {
        submission: "https://report.netcraft.com/submission/abc123",
      },
      screenshotAvailable: false,
    });

    expect(text).toContain("Observed browser signals: none.");
    expect(text).not.toContain("URLScan:");
    expect(text).not.toContain("Cloudflare Radar:");
    expect(text).not.toContain("screenshot captured live");
  });
});

describe("reportIssueReviewCommand 1-card queue and buttons", () => {
  beforeEach(() => {
    mockQuery.mockReset();
    mockSubmitNetcraftIssue.mockReset();
    mockRejectNetcraftIssueCandidate.mockReset();
  });

  it("exposes id and action options without limit", () => {
    const optionNames = (reportIssueReviewCommand.command.options ?? []).map(
      (o) => o.name,
    );
    expect(optionNames).toEqual(["id", "action"]);
    expect(isNetcraftIssueButton("netcraft_issue:approve:292")).toBe(true);
    expect(isNetcraftIssueButton("other_button")).toBe(false);
  });

  it("queries pending candidates newest-first and renders 1 card with Approve/Reject/Skip buttons", async () => {
    mockQuery
      .mockResolvedValueOnce({ rows: [{ id: 292 }, { id: 291 }] })
      .mockResolvedValueOnce({ rows: [makeCandidateRow(292)] });

    const editReply = vi.fn().mockResolvedValue(undefined);
    const interaction = {
      deferReply: vi.fn().mockResolvedValue(undefined),
      editReply,
      options: {
        getInteger: vi.fn().mockReturnValue(null),
        getString: vi.fn().mockReturnValue(null),
      },
    } as unknown as ChatInputCommandInteraction;

    await reportIssueReviewCommand.execute(interaction);

    const [firstSql] = mockQuery.mock.calls[0] as [string];
    expect(firstSql).toMatch(/ORDER BY c\.created_at DESC,\s*c\.id DESC/);

    const reply = editReply.mock.calls[0][0] as {
      embeds: Array<{
        toJSON: () => { title?: string; footer?: { text: string } };
      }>;
      components: Array<{
        toJSON: () => { components: Array<{ custom_id: string }> };
      }>;
    };
    expect(reply.embeds).toHaveLength(1);
    expect(reply.embeds[0].toJSON().title).toContain("#292");
    expect(reply.embeds[0].toJSON().footer?.text).toBe("Pending: 1 of 2");
    const evidence = (
      reply.embeds[0].toJSON() as {
        fields?: Array<{ name: string; value: string }>;
      }
    ).fields?.find((field) => field.name === "Evidence")?.value;
    expect(evidence).toContain("Basis: visual decision model agree");
    expect(evidence).toContain("Decision model: 99.9% target · agree");
    expect(evidence).toContain("Classifier: scam (99.0% confident)");
    expect(reply.components).toHaveLength(1);
    expect(
      reply.components[0].toJSON().components.map((c) => c.custom_id),
    ).toEqual([
      "netcraft_issue:approve:292",
      "netcraft_issue:reject:292",
      "netcraft_issue:skip:292",
    ]);
  });

  it("shows a rescue basis and appeal lifecycle timestamps when inspecting a candidate", async () => {
    const submittedAt = new Date("2026-12-18T12:05:00Z");
    const resolvedAt = new Date("2026-12-18T13:00:00Z");
    const row = makeCandidateRow(293, {
      status: "resolved",
      reason: "netcraft_no_threats_drex_rescue",
      reviewer_type: "agent",
      reviewer_notes: "Confirmed fake security warning popup in screenshot",
      submitted_at: submittedAt,
      resolved_at: resolvedAt,
      evidence: {
        classifier: { is_scam: false, confidence: 0.99 },
        decision_model: {
          target_probability: 0.98,
          action: "rescue",
          applied: true,
        },
        signals: { keyboard_lock: true },
        netcraft: { url_state: "no threats" },
      },
    });
    mockQuery
      .mockResolvedValueOnce({ rows: [row] })
      .mockResolvedValueOnce({ rows: [] });

    const editReply = vi.fn().mockResolvedValue(undefined);
    const interaction = {
      deferReply: vi.fn().mockResolvedValue(undefined),
      editReply,
      options: {
        getInteger: vi.fn().mockReturnValue(293),
        getString: vi.fn().mockReturnValue(null),
      },
    } as unknown as ChatInputCommandInteraction;

    await reportIssueReviewCommand.execute(interaction);

    const reply = editReply.mock.calls[0][0] as {
      embeds: Array<{
        toJSON: () => {
          fields?: Array<{ name: string; value: string }>;
          footer?: { text: string };
        };
      }>;
    };
    const evidence = reply.embeds[0]
      .toJSON()
      .fields?.find((field) => field.name === "Evidence")?.value;
    expect(evidence).toContain("Status: `resolved`");
    expect(evidence).toContain("Basis: visual decision model rescue");
    expect(evidence).toContain("Decision model: 98.0% target · rescue");
    expect(evidence).toContain("Classifier: non-scam (99.0% confident)");
    expect(evidence).toContain("Reviewer: `agent`");
    expect(evidence).toContain(
      "Notes: Confirmed fake security warning popup in screenshot",
    );
    expect(evidence).toContain("Appeal submitted:");
    expect(evidence).toContain("Resolved:");
    expect(reply.embeds[0].toJSON().footer?.text).toBe("Status: resolved");
  });

  it("denies button clicks without ManageGuild permission", async () => {
    const reply = vi.fn().mockResolvedValue(undefined);
    const interaction = {
      customId: "netcraft_issue:reject:292",
      memberPermissions: { has: vi.fn().mockReturnValue(false) },
      reply,
      deferUpdate: vi.fn(),
    } as unknown as ButtonInteraction;

    await handleNetcraftIssueButton(interaction);

    expect(interaction.memberPermissions?.has).toHaveBeenCalledWith(
      PermissionFlagsBits.ManageGuild,
    );
    expect(reply).toHaveBeenCalledWith(
      expect.objectContaining({ flags: "Ephemeral" }),
    );
    expect(interaction.deferUpdate).not.toHaveBeenCalled();
  });

  it("handles Reject button by rejecting current candidate and advancing to next", async () => {
    mockRejectNetcraftIssueCandidate.mockResolvedValueOnce(true);
    mockQuery
      .mockResolvedValueOnce({ rows: [{ id: 292 }, { id: 291 }] })
      .mockResolvedValueOnce({ rows: [{ id: 291 }] })
      .mockResolvedValueOnce({ rows: [makeCandidateRow(291)] });

    const editReply = vi.fn().mockResolvedValue(undefined);
    const interaction = {
      customId: "netcraft_issue:reject:292",
      memberPermissions: { has: vi.fn().mockReturnValue(true) },
      deferUpdate: vi.fn().mockResolvedValue(undefined),
      editReply,
    } as unknown as ButtonInteraction;

    await handleNetcraftIssueButton(interaction);

    expect(mockRejectNetcraftIssueCandidate).toHaveBeenCalledWith(292, {
      reviewerType: "human",
    });
    const reply = editReply.mock.calls[0][0] as {
      content: string;
      attachments: unknown[];
      embeds: Array<{
        toJSON: () => { title?: string; footer?: { text: string } };
      }>;
    };
    expect(reply.content).toContain("Rejected #292");
    expect(reply.attachments).toEqual([]);
    expect(reply.embeds[0].toJSON().title).toContain("#291");
    expect(reply.embeds[0].toJSON().footer?.text).toBe("Pending: 1 of 1");
  });

  it("handles Skip button with wrap-around without mutating candidate state", async () => {
    mockQuery
      .mockResolvedValueOnce({ rows: [{ id: 292 }, { id: 291 }] })
      .mockResolvedValueOnce({ rows: [makeCandidateRow(292)] });

    const editReply = vi.fn().mockResolvedValue(undefined);
    const interaction = {
      customId: "netcraft_issue:skip:291",
      memberPermissions: { has: vi.fn().mockReturnValue(true) },
      deferUpdate: vi.fn().mockResolvedValue(undefined),
      editReply,
    } as unknown as ButtonInteraction;

    await handleNetcraftIssueButton(interaction);

    expect(mockSubmitNetcraftIssue).not.toHaveBeenCalled();
    expect(mockRejectNetcraftIssueCandidate).not.toHaveBeenCalled();
    const reply = editReply.mock.calls[0][0] as {
      content: string;
      embeds: Array<{
        toJSON: () => { title?: string; footer?: { text: string } };
      }>;
    };
    expect(reply.content).toContain("Skipped #291");
    expect(reply.embeds[0].toJSON().title).toContain("#292");
    expect(reply.embeds[0].toJSON().footer?.text).toBe("Pending: 1 of 2");
  });

  it("handles Approve button on last candidate and clears queue UI", async () => {
    mockSubmitNetcraftIssue.mockResolvedValueOnce({
      ok: true,
      status: 200,
      message: "Issue submitted",
    });
    mockQuery
      .mockResolvedValueOnce({ rows: [{ id: 292 }] })
      .mockResolvedValueOnce({ rows: [] });

    const editReply = vi.fn().mockResolvedValue(undefined);
    const interaction = {
      customId: "netcraft_issue:approve:292",
      memberPermissions: { has: vi.fn().mockReturnValue(true) },
      deferUpdate: vi.fn().mockResolvedValue(undefined),
      editReply,
    } as unknown as ButtonInteraction;

    await handleNetcraftIssueButton(interaction);

    expect(mockSubmitNetcraftIssue).toHaveBeenCalledWith(292, {
      reviewerType: "human",
    });
    const reply = editReply.mock.calls[0][0] as {
      content: string;
      embeds: unknown[];
      components: unknown[];
      attachments: unknown[];
    };
    expect(reply.content).toContain("#292: Issue submitted (HTTP 200)");
    expect(reply.content).toContain("Queue empty");
    expect(reply.embeds).toEqual([]);
    expect(reply.components).toEqual([]);
    expect(reply.attachments).toEqual([]);
  });
});
