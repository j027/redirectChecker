import { promises as fs } from "fs";
import path from "path";
import { setTimeout as sleep } from "timers/promises";
import { fetch } from "undici";
import {
  readConfig,
  resolveNetcraftIssueReviewConfig,
  type Config,
  type ResolvedNetcraftIssueReviewConfig,
} from "../../config.js";
import { computeRetryDelayMs } from "../classification/decisionModelService.js";
import { NETCRAFT_SCREENSHOT_MAX_BYTES } from "../reporting/netcraftReportPayload.js";
import {
  claimNetcraftIssueCandidate,
  deferNetcraftIssueToManualReview,
  listNetcraftIssueCandidates,
  MANUAL_REVIEW_MARKER,
  reclaimStaleNetcraftIssueClaims,
  rejectNetcraftIssueCandidate,
  releaseNetcraftIssueCandidate,
  submitNetcraftIssue,
  type EnrichedNetcraftIssueCandidate,
} from "./netcraftIssueService.js";

const OPENROUTER_DECISIONS_URL = "https://openrouter.ai/api/v1/decisions";
const APPEAL_REVIEW_MAX_RETRIES = 2;
const APPEAL_REVIEW_STALE_CLAIM_MINUTES = 45;

export const ALLOWED_APPEAL_REJECT_TAGS = [
  "affiliate_scareware",
  "benign_or_decoy",
  "blank_or_broken",
  "not_tech_support",
  "ambiguous",
] as const;

export type AppealRejectTag = (typeof ALLOWED_APPEAL_REJECT_TAGS)[number];

export const APPEAL_REVIEW_QUESTIONS = {
  appeal_category: {
    type: "choice",
    instructions:
      "Review this webpage screenshot and context to decide whether it should be appealed to Netcraft " +
      "as a tech-support scam false negative, or rejected under one of the false-positive categories. " +
      "Base your judgment primarily on what is actually visible in the screenshot — do not trust prior " +
      "automated scores or suspicious URLs if the screenshot shows a decoy, blank screen, or non-scam.",
    criteria: {
      tech_support_scam:
        "The screenshot clearly and unmistakably shows a tech-support scam that a human Netcraft analyst " +
        "can verify: fake Microsoft/Windows Defender, Windows Security Center, Apple/iCloud, or browser " +
        "virus/infection/ransomware/device-locked scare warning, fake BSOD or fake system scan overlay, " +
        "or coercive 'call support' / helpline popup (in any language, even if the phone number has not " +
        "fully faded in or rendered as 'null').",
      affiliate_scareware:
        "Antivirus, VPN, privacy, PC cleaner, or browser-extension affiliate / download / SMS / renewal " +
        "lead-gen scareware (e.g., McAfee/Norton renewals, IP/privacy scare ads, mobile antivirus SMS " +
        "subscription lures, extension download quizzes) with no remote-support phone scam workflow.",
      benign_or_decoy:
        "Legitimate brand, software, utility, or business website (including real security companies or " +
        "utilities), parked/404 page, Cloudflare challenge, or a cloaked harmless decoy page (e.g., " +
        "harmless business or blog content even on a suspicious domain) showing no tech-support scam.",
      blank_or_broken:
        "Solid-color blank screen, empty canvas, or broken load with no visible webpage content.",
      not_tech_support:
        "Unrelated adult/cam site, gambling/casino promo, gaming, or ad-network redirect outside " +
        "tech-support scam scope.",
      ambiguous:
        "Half-rendered or mid-animation fragment (such as only a plain terminal/CMD window with no " +
        "Microsoft/Apple security alert, scare message, or support helpline) lacking clear standalone " +
        "visual proof for a human Netcraft analyst.",
    },
  },
  is_analyst_verifiable_tech_support_scam: {
    type: "noul",
    instructions:
      "Would a human Netcraft analyst looking at this screenshot immediately see clear, unmistakable visual " +
      "proof of a Microsoft/Windows/Apple tech-support scareware scam?",
    criteria: {
      true:
        "The screenshot clearly displays fake virus/malware/ransomware warnings, fake Windows/Microsoft/Apple " +
        "Security Center or Defender alerts, fake helpline/call-support popups, or coercive lock scares " +
        "(in any language) suitable as appeal proof.",
      false:
        "The screenshot shows an affiliate/VPN/cleaner/SMS lead-gen lander, legitimate site, cloaked benign " +
        "decoy page, blank screen, adult/casino page, or only an ambiguous partial fragment without clear " +
        "security warning or helpline proof.",
    },
  },
  is_affiliate_scareware: {
    type: "noul",
    instructions:
      "Is this an antivirus, VPN, privacy, cleaner, or browser-extension affiliate/lead-gen scareware page " +
      "(buying, renewing, downloading, or texting SMS) rather than a remote-support tech-support scam?",
    criteria: {
      true: "Affiliate/lead-gen security, VPN, antivirus SMS, or browser-extension download scare/quiz lander.",
      false:
        "Either a genuine tech-support scam or an unrelated benign/blank/adult/casino/ambiguous page.",
    },
  },
} as const;

export interface AppealDecisionModelAnswer {
  choice: string;
  probabilities: Record<string, number>;
  scamProb: number;
  affiliateProb: number;
  requestedModel: string;
  resolvedModel: string;
  latencyMs: number;
  inputTokens: number;
  costUsd: number;
}

export type AppealReviewOutcome = "submit" | "reject" | "manual_review";

export interface EvaluatedAppealReview {
  outcome: AppealReviewOutcome;
  rejectTag: AppealRejectTag | null;
  notes: string;
}

export interface AutoReviewItemResult {
  id: number;
  url: string;
  action:
    | "submitted"
    | "rejected"
    | "deferred_manual"
    | "dry_run_submit"
    | "dry_run_reject"
    | "dry_run_manual"
    | "failed_transient"
    | "skipped";
  model?: string;
  scamProb?: number;
  affiliateProb?: number;
  choice?: string;
  rejectTag?: AppealRejectTag | null;
  notes?: string;
  costUsd?: number;
  error?: string;
}

export interface AutoReviewBatchSummary {
  enabled: boolean;
  reclaimedStale: number;
  scanned: number;
  reviewed: number;
  submitted: number;
  rejected: number;
  deferredManual: number;
  transientErrors: number;
  stoppedOnRateLimit: boolean;
  totalCostUsd: number;
  items: AutoReviewItemResult[];
}

export interface AutoReviewOptions {
  limit?: number;
  dryRun?: boolean;
  includeManualDeferred?: boolean;
  delayMs?: number;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
}

const SUFFIX_STRIP_PATTERN =
  /-(?:latest|decider|max|pro|flash|ultra|turbo|omni|fast|preview|v?\d+(?:\.\d+)*)$/;

/**
 * Normalizes an OpenRouter decision model identifier (including `~` router
 * aliases and `:free` tags) to its canonical slug and `provider/family` key so
 * second-pass review can guarantee it never uses the same model family that
 * originally classified a candidate.
 */
export function normalizeDecisionModelFamily(rawModel: string): {
  slug: string;
  family: string;
} {
  const cleaned = rawModel
    .trim()
    .toLowerCase()
    .replace(/^~+/, "")
    .replace(/:[^/]+$/, "");

  const slashIdx = cleaned.indexOf("/");
  if (slashIdx === -1) {
    return { slug: cleaned, family: stripFamilySuffixes(cleaned) };
  }

  const provider = cleaned.slice(0, slashIdx);
  const name = cleaned.slice(slashIdx + 1);
  return {
    slug: `${provider}/${name}`,
    family: `${provider}/${stripFamilySuffixes(name)}`,
  };
}

function stripFamilySuffixes(name: string): string {
  let current = name;
  for (let i = 0; i < 6; i++) {
    const next = current.replace(SUFFIX_STRIP_PATTERN, "");
    if (next === current || next.length === 0) {
      break;
    }
    current = next;
  }
  // Collapse minor version suffixes attached directly to a token (e.g., d1.3 -> d1)
  current = current.replace(/(\d+)\.\d+$/, "$1");
  return current;
}

/**
 * Extracts all known model identifiers that originally classified this
 * candidate. Falls back to `config.decisionModel.model` for legacy candidates
 * recorded before `evidence.decision_model.model` was persisted.
 */
export function extractOriginalDecisionModels(
  candidate: Pick<
    EnrichedNetcraftIssueCandidate,
    "evidence" | "destination_decision_model"
  >,
  primaryConfigModel?: string | null,
): string[] {
  const found: string[] = [];
  const dm =
    candidate.evidence?.decision_model != null &&
    typeof candidate.evidence.decision_model === "object"
      ? (candidate.evidence.decision_model as Record<string, unknown>)
      : null;

  if (typeof dm?.model === "string" && dm.model.trim() !== "") {
    found.push(dm.model.trim());
  }
  if (
    typeof candidate.destination_decision_model === "string" &&
    candidate.destination_decision_model.trim() !== ""
  ) {
    found.push(candidate.destination_decision_model.trim());
  }
  if (
    found.length === 0 &&
    typeof primaryConfigModel === "string" &&
    primaryConfigModel.trim() !== ""
  ) {
    found.push(primaryConfigModel.trim());
  }

  return [...new Set(found)];
}

/**
 * Filters `configuredModels` to guarantee every returned model is strictly
 * distinct (both exact slug and canonical `provider/family`) from every model
 * in `originalModels`.
 */
export function selectDistinctAppealReviewModels(
  configuredModels: readonly string[],
  originalModels: readonly (string | null | undefined)[],
): string[] {
  const excludedSlugs = new Set<string>();
  const excludedFamilies = new Set<string>();

  for (const orig of originalModels) {
    if (typeof orig !== "string" || orig.trim() === "") continue;
    const norm = normalizeDecisionModelFamily(orig);
    if (norm.slug) excludedSlugs.add(norm.slug);
    if (norm.family) excludedFamilies.add(norm.family);
  }

  const result: string[] = [];
  const seen = new Set<string>();
  for (const model of configuredModels) {
    const trimmed = model.trim();
    if (!trimmed || seen.has(trimmed)) continue;
    const norm = normalizeDecisionModelFamily(trimmed);
    if (excludedSlugs.has(norm.slug) || excludedFamilies.has(norm.family)) {
      continue;
    }
    seen.add(trimmed);
    result.push(trimmed);
  }

  return result;
}

function normalizeRejectTag(
  choice: string,
  probabilities: Record<string, number>,
): AppealRejectTag {
  const normalized = choice.trim().toLowerCase();
  if (
    (ALLOWED_APPEAL_REJECT_TAGS as readonly string[]).includes(normalized)
  ) {
    return normalized as AppealRejectTag;
  }

  let bestTag: AppealRejectTag = "ambiguous";
  let bestProb = -1;
  for (const tag of ALLOWED_APPEAL_REJECT_TAGS) {
    const p = probabilities[tag];
    if (typeof p === "number" && Number.isFinite(p) && p > bestProb) {
      bestProb = p;
      bestTag = tag;
    }
  }
  return bestTag;
}

function fmtPct(prob: number): string {
  return `${(prob * 100).toFixed(1)}%`;
}

/**
 * Applies the 3-way appeal-review safety band:
 * - High-confidence tech-support scam (`submit`)
 * - High-confidence affiliate / false positive (`reject` with `[tag]`)
 * - Uncertain gray zone (`manual_review` with `[needs_manual_review]`)
 */
export function evaluateAppealReviewDecision(
  answer: AppealDecisionModelAnswer,
  cfg: Pick<
    ResolvedNetcraftIssueReviewConfig,
    | "submitThreshold"
    | "rejectThreshold"
    | "maxAffiliateForSubmit"
    | "affiliateRejectThreshold"
  >,
): EvaluatedAppealReview {
  const choice = answer.choice.trim().toLowerCase();
  const metrics = `[decision-model: ${answer.resolvedModel}] scam=${fmtPct(answer.scamProb)}, affiliate=${fmtPct(answer.affiliateProb)}, cat=${choice || "unknown"}`;

  if (
    choice === "tech_support_scam" &&
    answer.scamProb >= cfg.submitThreshold &&
    answer.affiliateProb < cfg.maxAffiliateForSubmit
  ) {
    return {
      outcome: "submit",
      rejectTag: null,
      notes: metrics,
    };
  }

  if (answer.affiliateProb >= cfg.affiliateRejectThreshold) {
    return {
      outcome: "reject",
      rejectTag: "affiliate_scareware",
      notes: `[affiliate_scareware] ${metrics}`,
    };
  }

  if (answer.scamProb <= cfg.rejectThreshold) {
    const tag = normalizeRejectTag(choice, answer.probabilities);
    return {
      outcome: "reject",
      rejectTag: tag,
      notes: `[${tag}] ${metrics}`,
    };
  }

  return {
    outcome: "manual_review",
    rejectTag: null,
    notes: `${MANUAL_REVIEW_MARKER} ${metrics}`,
  };
}

export function buildAppealReviewStateText(
  candidate: EnrichedNetcraftIssueCandidate,
): string {
  const signalsObj =
    candidate.evidence?.signals != null &&
    typeof candidate.evidence.signals === "object"
      ? (candidate.evidence.signals as Record<string, unknown>)
      : {};
  const activeSignals = Object.entries(signalsObj)
    .filter(([, val]) => val === true)
    .map(([key]) => key);

  const lines = [
    `URL: ${candidate.url}`,
    `Netcraft state: ${candidate.netcraft_url_state ?? "no threats"}`,
    `Discovery source: ${candidate.discovery_source ?? "unknown"}`,
    `Observed browser signals: ${activeSignals.length > 0 ? activeSignals.join(", ") : "none"}`,
    `Extracted phone numbers: ${candidate.phones.length > 0 ? candidate.phones.join(", ") : "none"}`,
  ];
  if (candidate.campaign_id != null) {
    lines.push(`Matched campaign ID: #${candidate.campaign_id}`);
  }
  return lines.join("\n");
}

async function readCandidateScreenshotBuffer(
  screenshotPath: string,
): Promise<Buffer | null> {
  const evidenceRoot = path.join(process.cwd(), "data", "evidence");
  const absolutePath = path.resolve(process.cwd(), screenshotPath);
  const relativeToRoot = path.relative(evidenceRoot, absolutePath);
  if (relativeToRoot.startsWith("..") || path.isAbsolute(relativeToRoot)) {
    throw new Error("evidence screenshot path escaped data/evidence");
  }
  const stats = await fs.stat(absolutePath);
  if (stats.size <= 0 || stats.size > NETCRAFT_SCREENSHOT_MAX_BYTES) {
    return null;
  }
  return fs.readFile(absolutePath);
}

interface DecisionsApiPayload {
  model?: string;
  answers?: {
    appeal_category?: {
      choice?: string;
      probabilities?: Record<string, number>;
    };
    is_analyst_verifiable_tech_support_scam?: {
      noul?: number;
      predicate?: number;
    };
    is_affiliate_scareware?: {
      noul?: number;
      predicate?: number;
    };
  };
  usage?: {
    input_tokens?: number;
    cost?: number;
  };
}

async function callDecisionModelOnce(params: {
  model: string;
  apiKey: string;
  stateText: string;
  screenshotBase64: string;
  timeoutMs: number;
  fetchImpl: typeof fetch;
  sleepImpl: (ms: number) => Promise<void>;
}): Promise<
  | { ok: true; answer: AppealDecisionModelAnswer }
  | { ok: false; error: string }
> {
  const body = JSON.stringify({
    model: params.model,
    state: [
      params.stateText,
      {
        type: "image_url",
        image_url: {
          url: `data:image/png;base64,${params.screenshotBase64}`,
        },
      },
    ],
    questions: APPEAL_REVIEW_QUESTIONS,
  });

  const startedAt = Date.now();
  let lastError = "unknown error";

  for (let attempt = 0; attempt <= APPEAL_REVIEW_MAX_RETRIES; attempt++) {
    try {
      const response = await params.fetchImpl(OPENROUTER_DECISIONS_URL, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${params.apiKey}`,
          "Content-Type": "application/json",
        },
        body,
        signal: AbortSignal.timeout(params.timeoutMs),
      });

      if (!response.ok) {
        const text = (await response.text().catch(() => "")).slice(0, 300);
        lastError = `HTTP ${response.status}: ${text}`;
        if (
          (response.status === 429 || response.status >= 500) &&
          attempt < APPEAL_REVIEW_MAX_RETRIES
        ) {
          const delayMs = computeRetryDelayMs(
            attempt,
            response.headers?.get?.("retry-after") ?? null,
          );
          await params.sleepImpl(delayMs);
          continue;
        }
        return { ok: false, error: lastError };
      }

      const data = (await response.json()) as DecisionsApiPayload;
      const cat = data.answers?.appeal_category;
      const scamRaw = data.answers?.is_analyst_verifiable_tech_support_scam;
      const affRaw = data.answers?.is_affiliate_scareware;

      const scamProb = scamRaw?.noul ?? scamRaw?.predicate;
      const affiliateProb = affRaw?.noul ?? affRaw?.predicate;
      const choice = cat?.choice;

      if (
        typeof choice !== "string" ||
        choice.trim() === "" ||
        typeof scamProb !== "number" ||
        !Number.isFinite(scamProb) ||
        typeof affiliateProb !== "number" ||
        !Number.isFinite(affiliateProb)
      ) {
        return {
          ok: false,
          error: "response missing required appeal_category/scam/affiliate fields",
        };
      }

      return {
        ok: true,
        answer: {
          choice: choice.trim(),
          probabilities: cat?.probabilities ?? {},
          scamProb,
          affiliateProb,
          requestedModel: params.model,
          resolvedModel:
            typeof data.model === "string" && data.model.trim() !== ""
              ? data.model.trim()
              : params.model,
          latencyMs: Date.now() - startedAt,
          inputTokens: Number(data.usage?.input_tokens ?? 0) || 0,
          costUsd: Number(data.usage?.cost ?? 0) || 0,
        },
      };
    } catch (error) {
      lastError = error instanceof Error ? error.message : String(error);
      if (attempt < APPEAL_REVIEW_MAX_RETRIES) {
        await params.sleepImpl(computeRetryDelayMs(attempt, null));
        continue;
      }
    }
  }

  return { ok: false, error: lastError };
}

/**
 * Calls the first working OpenRouter decision model in `models` that is
 * guaranteed to differ (in both slug and canonical model family) from the
 * candidate's original classifying model.
 */
export async function reviewCandidateWithDecisionModel(params: {
  candidate: EnrichedNetcraftIssueCandidate;
  screenshotBuffer: Buffer;
  config: Pick<Config, "openRouterApiKey" | "decisionModel" | "netcraftIssueReview">;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
}): Promise<
  | {
      ok: true;
      answer: AppealDecisionModelAnswer;
      evaluation: EvaluatedAppealReview;
    }
  | { ok: false; noDistinctModel?: boolean; error: string }
> {
  const apiKey = params.config.openRouterApiKey?.trim();
  if (!apiKey) {
    return { ok: false, error: "openRouterApiKey is not configured" };
  }

  const reviewCfg = resolveNetcraftIssueReviewConfig(
    params.config.netcraftIssueReview,
  );
  const originalModels = extractOriginalDecisionModels(
    params.candidate,
    params.config.decisionModel?.model,
  );
  const distinctModels = selectDistinctAppealReviewModels(
    reviewCfg.models,
    originalModels,
  );

  if (distinctModels.length === 0) {
    return {
      ok: false,
      noDistinctModel: true,
      error: `No distinct second-pass decision model available (original=${originalModels.join(", ") || "unknown"})`,
    };
  }

  const excludedFamilies = new Set(
    originalModels.map((m) => normalizeDecisionModelFamily(m).family),
  );
  const stateText = buildAppealReviewStateText(params.candidate);
  const screenshotBase64 = params.screenshotBuffer.toString("base64");
  const fetchImpl = params.fetchImpl ?? fetch;
  const sleepImpl =
    params.sleepImpl ?? ((ms: number) => sleep(ms).then(() => undefined));

  const errors: string[] = [];
  for (const model of distinctModels) {
    const res = await callDecisionModelOnce({
      model,
      apiKey,
      stateText,
      screenshotBase64,
      timeoutMs: reviewCfg.timeoutMs,
      fetchImpl,
      sleepImpl,
    });
    if (!res.ok) {
      errors.push(`${model}: ${res.error}`);
      continue;
    }

    // Belt-and-suspenders check: ensure a router alias did not resolve to the
    // exact same model family that originally classified this candidate.
    const resolvedFamily = normalizeDecisionModelFamily(
      res.answer.resolvedModel,
    ).family;
    if (excludedFamilies.has(resolvedFamily)) {
      errors.push(
        `${model}: resolved to original model family (${res.answer.resolvedModel})`,
      );
      continue;
    }

    const evaluation = evaluateAppealReviewDecision(res.answer, reviewCfg);
    return { ok: true, answer: res.answer, evaluation };
  }

  return {
    ok: false,
    error: errors.join(" | ") || "All distinct appeal review models failed",
  };
}

let inFlightAutoReview = false;

/**
 * In-process batch auto-reviewer for pending Netcraft issue candidates.
 * Uses a guaranteed-independent second-pass vision decision model per candidate
 * with a 3-way safety band: high-confidence submit, high-confidence reject, or
 * gray-zone deferral to manual `/report_issue_review`.
 */
export async function autoReviewPendingNetcraftIssues(
  options?: AutoReviewOptions,
): Promise<AutoReviewBatchSummary> {
  const empty: AutoReviewBatchSummary = {
    enabled: false,
    reclaimedStale: 0,
    scanned: 0,
    reviewed: 0,
    submitted: 0,
    rejected: 0,
    deferredManual: 0,
    transientErrors: 0,
    stoppedOnRateLimit: false,
    totalCostUsd: 0,
    items: [],
  };

  if (inFlightAutoReview) {
    return empty;
  }

  let config: Config;
  try {
    config = await readConfig();
  } catch (error) {
    console.error(`[netcraft-auto-review] Could not read config: ${error}`);
    return empty;
  }

  const reviewCfg = resolveNetcraftIssueReviewConfig(
    config.netcraftIssueReview,
  );
  if (!reviewCfg.enabled || !config.openRouterApiKey?.trim()) {
    return empty;
  }

  inFlightAutoReview = true;
  const summary: AutoReviewBatchSummary = { ...empty, enabled: true };
  const sleepImpl =
    options?.sleepImpl ?? ((ms: number) => sleep(ms).then(() => undefined));
  const limit = Math.max(
    1,
    Math.min(50, Math.floor(options?.limit ?? reviewCfg.batchLimit)),
  );
  const submitDelayMs = options?.delayMs ?? reviewCfg.submitDelayMs;
  const dryRun = options?.dryRun === true;

  try {
    summary.reclaimedStale = await reclaimStaleNetcraftIssueClaims(
      APPEAL_REVIEW_STALE_CLAIM_MINUTES,
    );

    const candidates = await listNetcraftIssueCandidates({
      status: "candidate",
      limit,
      excludeManualReviewDeferred: options?.includeManualDeferred !== true,
    });
    summary.scanned = candidates.length;
    if (candidates.length === 0) {
      return summary;
    }

    let submittedThisRun = 0;

    for (const candidate of candidates) {
      const claimed = await claimNetcraftIssueCandidate(candidate.id, "agent");
      if (!claimed) {
        summary.items.push({
          id: candidate.id,
          url: candidate.url,
          action: "skipped",
          error: "Could not claim candidate",
        });
        continue;
      }

      if (!candidate.screenshot_path) {
        const note = `${MANUAL_REVIEW_MARKER} Missing stored report-time screenshot`;
        if (dryRun) {
          await releaseNetcraftIssueCandidate(candidate.id);
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "dry_run_manual",
            notes: note,
          });
        } else {
          await deferNetcraftIssueToManualReview(candidate.id, note);
          summary.deferredManual++;
          summary.reviewed++;
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "deferred_manual",
            notes: note,
          });
        }
        continue;
      }

      let screenshotBuffer: Buffer | null = null;
      try {
        screenshotBuffer = await readCandidateScreenshotBuffer(
          candidate.screenshot_path,
        );
      } catch (error) {
        const note = `${MANUAL_REVIEW_MARKER} Could not read stored screenshot: ${error instanceof Error ? error.message : String(error)}`;
        if (dryRun) {
          await releaseNetcraftIssueCandidate(candidate.id);
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "dry_run_manual",
            notes: note,
          });
        } else {
          await deferNetcraftIssueToManualReview(candidate.id, note);
          summary.deferredManual++;
          summary.reviewed++;
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "deferred_manual",
            notes: note,
          });
        }
        continue;
      }

      if (screenshotBuffer == null) {
        const note = `${MANUAL_REVIEW_MARKER} Stored screenshot empty or exceeds max size`;
        if (dryRun) {
          await releaseNetcraftIssueCandidate(candidate.id);
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "dry_run_manual",
            notes: note,
          });
        } else {
          await deferNetcraftIssueToManualReview(candidate.id, note);
          summary.deferredManual++;
          summary.reviewed++;
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "deferred_manual",
            notes: note,
          });
        }
        continue;
      }

      const verdict = await reviewCandidateWithDecisionModel({
        candidate,
        screenshotBuffer,
        config,
        fetchImpl: options?.fetchImpl,
        sleepImpl,
      });

      if (!verdict.ok) {
        if (verdict.noDistinctModel) {
          const note = `${MANUAL_REVIEW_MARKER} ${verdict.error}`;
          if (dryRun) {
            await releaseNetcraftIssueCandidate(candidate.id);
            summary.items.push({
              id: candidate.id,
              url: candidate.url,
              action: "dry_run_manual",
              notes: note,
            });
          } else {
            await deferNetcraftIssueToManualReview(candidate.id, note);
            summary.deferredManual++;
            summary.reviewed++;
            summary.items.push({
              id: candidate.id,
              url: candidate.url,
              action: "deferred_manual",
              notes: note,
            });
          }
        } else {
          // Transient API error: release back to candidate without marking manual
          // so the next scheduler sweep retries cleanly.
          await releaseNetcraftIssueCandidate(candidate.id);
          summary.transientErrors++;
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "failed_transient",
            error: verdict.error,
          });
        }
        continue;
      }

      const { answer, evaluation } = verdict;
      summary.totalCostUsd += answer.costUsd;
      summary.reviewed++;

      if (dryRun) {
        await releaseNetcraftIssueCandidate(candidate.id);
        summary.items.push({
          id: candidate.id,
          url: candidate.url,
          action:
            evaluation.outcome === "submit"
              ? "dry_run_submit"
              : evaluation.outcome === "reject"
                ? "dry_run_reject"
                : "dry_run_manual",
          model: answer.resolvedModel,
          scamProb: answer.scamProb,
          affiliateProb: answer.affiliateProb,
          choice: answer.choice,
          rejectTag: evaluation.rejectTag,
          notes: evaluation.notes,
          costUsd: answer.costUsd,
        });
        continue;
      }

      if (evaluation.outcome === "submit") {
        if (submittedThisRun > 0 && submitDelayMs > 0) {
          await sleepImpl(submitDelayMs);
        }
        const submitRes = await submitNetcraftIssue(candidate.id, {
          reviewerType: "agent",
          reviewerNotes: evaluation.notes,
        });
        if (submitRes.ok) {
          submittedThisRun++;
          summary.submitted++;
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "submitted",
            model: answer.resolvedModel,
            scamProb: answer.scamProb,
            affiliateProb: answer.affiliateProb,
            choice: answer.choice,
            notes: evaluation.notes,
            costUsd: answer.costUsd,
          });
        } else if (submitRes.status === 429) {
          // Rate-limited by Netcraft: stop batch immediately so remaining
          // candidates stay untouched until the next sweep.
          summary.stoppedOnRateLimit = true;
          summary.transientErrors++;
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "failed_transient",
            model: answer.resolvedModel,
            scamProb: answer.scamProb,
            affiliateProb: answer.affiliateProb,
            choice: answer.choice,
            notes: evaluation.notes,
            costUsd: answer.costUsd,
            error: `Netcraft HTTP 429: ${submitRes.message}`,
          });
          break;
        } else {
          summary.transientErrors++;
          summary.items.push({
            id: candidate.id,
            url: candidate.url,
            action: "failed_transient",
            model: answer.resolvedModel,
            scamProb: answer.scamProb,
            affiliateProb: answer.affiliateProb,
            choice: answer.choice,
            notes: evaluation.notes,
            costUsd: answer.costUsd,
            error: `Netcraft HTTP ${submitRes.status}: ${submitRes.message}`,
          });
        }
      } else if (evaluation.outcome === "reject") {
        await rejectNetcraftIssueCandidate(candidate.id, {
          reviewerType: "agent",
          reviewerNotes: evaluation.notes,
        });
        summary.rejected++;
        summary.items.push({
          id: candidate.id,
          url: candidate.url,
          action: "rejected",
          model: answer.resolvedModel,
          scamProb: answer.scamProb,
          affiliateProb: answer.affiliateProb,
          choice: answer.choice,
          rejectTag: evaluation.rejectTag,
          notes: evaluation.notes,
          costUsd: answer.costUsd,
        });
      } else {
        await deferNetcraftIssueToManualReview(candidate.id, evaluation.notes);
        summary.deferredManual++;
        summary.items.push({
          id: candidate.id,
          url: candidate.url,
          action: "deferred_manual",
          model: answer.resolvedModel,
          scamProb: answer.scamProb,
          affiliateProb: answer.affiliateProb,
          choice: answer.choice,
          notes: evaluation.notes,
          costUsd: answer.costUsd,
        });
      }
    }

    return summary;
  } finally {
    inFlightAutoReview = false;
  }
}
