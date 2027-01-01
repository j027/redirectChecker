import { promises as fs } from "fs";
import path from "path";
import { setTimeout as sleep } from "timers/promises";
import { fetch } from "undici";
import { readConfig } from "../../config.js";
import pool from "../../dbPool.js";
import { userAgentService } from "../browser/userAgentService.js";
import {
  encodeNetcraftScreenshot,
  NETCRAFT_SCREENSHOT_MAX_BYTES,
} from "../reporting/netcraftReportPayload.js";

const NETCRAFT_ISSUE_URL = "https://report.netcraft.com/api/v3/submission";

export const NETCRAFT_APPEAL_WINDOW_DAYS = 7;
export const NETCRAFT_APPEAL_FIRST_CHECK_DELAY_MINUTES = 1;

interface IssueGateRow {
  redirect_destination_id: number | null;
  metadata: Record<string, unknown> | null;
  is_scam: boolean | null;
  classifier_is_scam: boolean | null;
  confidence_score: number | null;
  signal_fullscreen: boolean | null;
  signal_keyboard_lock: boolean | null;
  signal_pointer_lock: boolean | null;
  signal_third_party_hosting: boolean | null;
  signal_ip_address: boolean | null;
  signal_page_frozen: boolean | null;
  signal_worker_bomb: boolean | null;
  decision_model_target_probability: number | null;
  decision_model_is_target: boolean | null;
  decision_model_affiliate_probability: number | null;
  decision_model_affiliate_is_scareware: boolean | null;
  decision_model_threshold: number | null;
  decision_model_action: string | null;
  decision_model_applied: boolean | null;
  decision_model_mode: string | null;
  decision_model_model: string | null;
  screenshot_path: string | null;
  screenshot_sha256: string | null;
}

export const MANUAL_REVIEW_MARKER = "[needs_manual_review]";

export type NetcraftIssueCandidateStatus =
  | "candidate"
  | "in_review"
  | "submitted"
  | "rejected"
  | "failed"
  | "resolved"
  | "no_effect"
  | "netcraft_declined";

export type NetcraftIssueReviewerType = "agent" | "human";

export interface NetcraftIssueUrlEntry {
  url: string;
  url_state?: string | null;
  type?: string | null;
  reason?: string | null;
  has_screenshot?: number;
}

export interface NetcraftSubmissionIssue {
  date?: string;
  locked?: number;
  messages?: unknown[];
  reason?: string;
  resolution?: {
    date?: string;
    [key: string]: unknown;
  } | null;
  urls?: NetcraftIssueUrlEntry[];
}

export interface CompactNetcraftIssue {
  date: string | null;
  locked: number;
  resolution: Record<string, unknown> | null;
  messages: unknown[];
  urls: NetcraftIssueUrlEntry[];
}

export interface FetchNetcraftSubmissionIssuesResult {
  ok: boolean;
  status: number;
  rateLimited: boolean;
  issues: NetcraftSubmissionIssue[];
  error?: string;
}

export type SyncNetcraftCandidateIssueOutcome =
  | "open"
  | "resolved"
  | "netcraft_declined"
  | "not_found"
  | "rate_limited"
  | "error";

export interface SyncNetcraftCandidateIssueResult {
  outcome: SyncNetcraftCandidateIssueOutcome;
  httpStatus: number;
  resolvedAt?: Date | null;
  urlState?: string | null;
  error?: string;
}

export interface SyncOpenSubmittedNetcraftIssuesOptions {
  limit?: number;
  delayMs?: number;
  minAgeMinutes?: number;
  recheckMinutes?: number;
  fetchImpl?: typeof fetch;
  sleepImpl?: (ms: number) => Promise<void>;
}

export interface SyncOpenSubmittedNetcraftIssuesResult {
  checked: number;
  stillOpen: number;
  resolved: number;
  declined: number;
  notFound: number;
  errors: number;
  stoppedOnRateLimit: boolean;
}

export interface NetcraftIssueCandidate {
  id: number;
  channel: string;
  followup_id: number;
  report_submission_id: number;
  submission_uuid: string;
  url: string;
  status: string;
  reason: string | null;
  reviewer_type: NetcraftIssueReviewerType | null;
  reviewer_notes: string | null;
  evidence: Record<string, unknown>;
  payload: Record<string, unknown> | null;
  response: Record<string, unknown> | null;
  submitted_at: Date | null;
  resolved_at: Date | null;
  netcraft_issue_checked_at: Date | null;
  netcraft_issue_resolved_at: Date | null;
  netcraft_issue_url_state: string | null;
  netcraft_issue: CompactNetcraftIssue | null;
  created_at: Date;
  updated_at?: Date;
}

export interface EnrichedNetcraftIssueCandidate extends NetcraftIssueCandidate {
  screenshot_path: string | null;
  screenshot_sha256: string | null;
  origin: string | null;
  reported_at: Date | null;
  netcraft_url_state: string | null;
  discovery_source: string | null;
  destination_decision_model: string | null;
  campaign_id: number | null;
  phones: string[];
  infra: {
    primary_ip: string | null;
    asn: number | null;
    as_org: string | null;
    edge_provider: string | null;
    registrar: string | null;
  } | null;
}

export interface SubmitNetcraftIssueOptions {
  reviewerType?: NetcraftIssueReviewerType;
  reviewerNotes?: string;
}

export interface RejectNetcraftIssueOptions {
  reviewerType?: NetcraftIssueReviewerType;
  reviewerNotes?: string;
}

export interface NetcraftIssueQueueStats {
  candidate: number;
  inReview: number;
  submitted: number;
  resolved: number;
  netcraftDeclined: number;
  noEffect: number;
  rejected: number;
  failed: number;
  total: number;
  byReviewer: {
    agent: number;
    human: number;
    unattributed: number;
  };
}

export interface UrlscanInvestigationDetails {
  verdictScore?: number;
  verdictCategories?: string[];
  detectedBrands?: string[];
  pageUrl?: string;
  pageDomain?: string;
  pageTitle?: string;
  httpStatus?: string;
  server?: string;
  country?: string;
  tlsAgeDays?: number;
  tlsIssuer?: string;
  redirected?: boolean;
  externalLinks: string[];
  domSnippet: string | null;
}

interface SubmitIssueResult {
  ok: boolean;
  status: number;
  message: string;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function buildEvidenceLinks(
  submissionUuid: string,
  metadata: Record<string, unknown>,
): Record<string, string> {
  const links: Record<string, string> = {
    submission: `https://report.netcraft.com/submission/${submissionUuid}`,
  };

  const urlscanUuid = metadata.urlscan_uuid;
  if (typeof urlscanUuid === "string" && urlscanUuid.length > 0) {
    links.urlscan = `https://urlscan.io/result/${urlscanUuid}/`;
  }

  const cloudflareScanId = metadata.cloudflare_scan_id;
  if (typeof cloudflareScanId === "string" && cloudflareScanId.length > 0) {
    links.cloudflare = `https://radar.cloudflare.com/scan/${cloudflareScanId}`;
  }

  return links;
}

export function buildAdditionalInfo(params: {
  url: string;
  netcraftUrlState: string;
  signals: string[];
  links: Record<string, string>;
  screenshotAvailable: boolean;
}): string {
  const lines = [
    "Misclassification report from a tech support scam hunter investigation.",
    `URL: ${params.url}`,
    `Netcraft classified this URL as "${params.netcraftUrlState}".`,
    "Note: This page is a tech support scam. These pages sometimes use cloaking (IP/browser/referer filtering) or require user interaction (such as clicking a fake consent or age-gate overlay) before showing the full scam alert, so automated scanners may see a benign, decoy, or incomplete page.",
    `Observed browser signals: ${params.signals.length > 0 ? params.signals.join(", ") : "none"}.`,
  ];

  if (params.links.urlscan) {
    lines.push(`URLScan: ${params.links.urlscan}`);
  }
  if (params.links.cloudflare) {
    lines.push(`Cloudflare Radar: ${params.links.cloudflare}`);
  }
  if (params.screenshotAvailable) {
    lines.push(
      "A screenshot captured live at report time is attached as evidence.",
    );
  }
  lines.push(`Netcraft submission: ${params.links.submission}`);

  return lines.join("\n").slice(0, 4000);
}

export interface NetcraftIssueEligibility {
  eligible: boolean;
  reasonSuffix: "strong_scam" | "drex_rescue" | null;
  activeSignals: string[];
}

export function classifyNetcraftIssueEligibility(
  row: Pick<
    IssueGateRow,
    | "is_scam"
    | "confidence_score"
    | "signal_fullscreen"
    | "signal_keyboard_lock"
    | "signal_pointer_lock"
    | "signal_worker_bomb"
    | "decision_model_is_target"
    | "decision_model_target_probability"
    | "decision_model_affiliate_is_scareware"
    | "decision_model_action"
    | "decision_model_applied"
    | "screenshot_path"
  >,
): NetcraftIssueEligibility {
  const activeSignals = [
    row.signal_fullscreen === true ? "fullscreen" : null,
    row.signal_keyboard_lock === true ? "keyboard lock" : null,
    row.signal_pointer_lock === true ? "pointer lock" : null,
    row.signal_worker_bomb === true ? "worker flood" : null,
  ].filter((value): value is string => value != null);

  const hasStoredScreenshot =
    typeof row.screenshot_path === "string" &&
    row.screenshot_path.trim().length > 0;

  if (row.is_scam !== true || !hasStoredScreenshot) {
    return { eligible: false, reasonSuffix: null, activeSignals };
  }

  const targetProbability = row.decision_model_target_probability;
  const decisionModelAgrees =
    row.decision_model_is_target === true &&
    targetProbability != null &&
    targetProbability >= 0.8 &&
    row.decision_model_affiliate_is_scareware !== true &&
    row.decision_model_action !== "affiliate_suppression" &&
    row.decision_model_action !== "veto";

  if (!decisionModelAgrees) {
    return { eligible: false, reasonSuffix: null, activeSignals };
  }

  const confidence = row.confidence_score ?? 0;
  if (confidence >= 0.85 && activeSignals.length > 0) {
    return { eligible: true, reasonSuffix: "strong_scam", activeSignals };
  }

  const isDrexRescue =
    row.decision_model_action === "rescue" &&
    row.decision_model_applied === true;
  if (isDrexRescue) {
    return { eligible: true, reasonSuffix: "drex_rescue", activeSignals };
  }

  return { eligible: false, reasonSuffix: null, activeSignals };
}

async function recordIssueEvent(params: {
  followupId: number;
  eventType: string;
  fromValue?: string | null;
  toValue: string;
  occurredAt?: Date | null;
  details?: Record<string, unknown>;
}): Promise<void> {
  try {
    const now = new Date();
    await pool.query(
      `INSERT INTO report_followup_events
         (followup_id, channel, event_type, from_value, to_value,
          occurred_at, observed_at, dedupe_key, details)
       VALUES ($1, 'netcraft', $2, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (followup_id, dedupe_key) DO NOTHING`,
      [
        params.followupId,
        params.eventType,
        params.fromValue ?? null,
        params.toValue,
        params.occurredAt ?? null,
        now,
        `${params.eventType}:${params.toValue}`,
        JSON.stringify(params.details ?? {}),
      ],
    );
  } catch (error) {
    console.error(`Failed to record issue event: ${error}`);
  }
}

function asDate(value: unknown): Date | null {
  if (value == null) {
    return null;
  }
  const date = value instanceof Date ? value : new Date(String(value));
  return Number.isNaN(date.getTime()) ? null : date;
}

/**
 * Creates a review candidate for a Netcraft false negative. This only runs for
 * redirect-checker reports and qualifies either strong classifier+signal+model
 * consensus scams or active Drex rescues.
 */
export async function maybeCreateNetcraftIssueCandidate(params: {
  followupId: number;
  reportSubmissionId: number;
  submissionUuid: string;
  url: string;
  netcraftUrlState: string;
  tagNames: string[];
}): Promise<void> {
  try {
    const state = params.netcraftUrlState.toLowerCase();
    if (state !== "no threats" && state !== "rejected") {
      return;
    }

    const result = await pool.query<IssueGateRow>(
      `SELECT rs.redirect_destination_id,
              rs.metadata,
              rd.is_scam,
              rd.classifier_is_scam,
              rd.confidence_score,
              rd.signal_fullscreen,
              rd.signal_keyboard_lock,
              rd.signal_pointer_lock,
              rd.signal_third_party_hosting,
              rd.signal_ip_address,
              rd.signal_page_frozen,
              rd.signal_worker_bomb,
              rd.decision_model_target_probability,
              rd.decision_model_is_target,
              rd.decision_model_affiliate_probability,
              rd.decision_model_affiliate_is_scareware,
              rd.decision_model_threshold,
              rd.decision_model_action,
              rd.decision_model_applied,
              rd.decision_model_mode,
              rd.decision_model_model,
              evidence.path AS screenshot_path,
              evidence.sha256 AS screenshot_sha256
       FROM report_submissions rs
       JOIN redirect_destinations rd ON rd.id = rs.redirect_destination_id
       LEFT JOIN report_evidence evidence
         ON evidence.report_submission_id = rs.id
        AND evidence.kind = 'screenshot'
       WHERE rs.id = $1
         AND rs.redirect_destination_id IS NOT NULL`,
      [params.reportSubmissionId],
    );

    const row = result.rows[0];
    if (row == null) {
      return;
    }

    const eligibility = classifyNetcraftIssueEligibility(row);
    if (!eligibility.eligible || eligibility.reasonSuffix == null) {
      return;
    }

    const metadata = asRecord(row.metadata);
    const links = buildEvidenceLinks(params.submissionUuid, metadata);
    const screenshotAvailable = row.screenshot_path != null;
    const additionalInfo = buildAdditionalInfo({
      url: params.url,
      netcraftUrlState: params.netcraftUrlState,
      signals: eligibility.activeSignals,
      links,
      screenshotAvailable,
    });

    const evidence = {
      classifier: {
        is_scam: row.classifier_is_scam,
        confidence: row.confidence_score,
      },
      signals: {
        fullscreen: row.signal_fullscreen === true,
        keyboard_lock: row.signal_keyboard_lock === true,
        pointer_lock: row.signal_pointer_lock === true,
        third_party_hosting: row.signal_third_party_hosting === true,
        ip_address: row.signal_ip_address === true,
        page_frozen: row.signal_page_frozen === true,
        worker_bomb: row.signal_worker_bomb === true,
      },
      decision_model: {
        target_probability: row.decision_model_target_probability,
        is_target: row.decision_model_is_target,
        affiliate_probability: row.decision_model_affiliate_probability,
        affiliate_is_scareware: row.decision_model_affiliate_is_scareware,
        threshold: row.decision_model_threshold,
        action: row.decision_model_action,
        applied: row.decision_model_applied,
        mode: row.decision_model_mode,
        model: row.decision_model_model,
      },
      netcraft: {
        url_state: params.netcraftUrlState,
        tags: params.tagNames,
      },
      links,
      screenshot: row.screenshot_path
        ? { path: row.screenshot_path, sha256: row.screenshot_sha256 }
        : null,
    };

    const payload = {
      additional_info: additionalInfo,
      url_misclassifications: [{ url: params.url }],
    };

    const inserted = await pool.query<{ id: number }>(
      `INSERT INTO report_issue_candidates
         (channel, followup_id, report_submission_id, submission_uuid,
          url, status, reason, evidence, payload)
       VALUES ('netcraft', $1, $2, $3, $4, 'candidate', $5, $6, $7)
       ON CONFLICT (channel, submission_uuid, url) DO NOTHING
       RETURNING id`,
      [
        params.followupId,
        params.reportSubmissionId,
        params.submissionUuid,
        params.url,
        `netcraft_${state.replace(/\s+/g, "_")}_${eligibility.reasonSuffix}`,
        JSON.stringify(evidence),
        JSON.stringify(payload),
      ],
    );

    const candidateId = inserted.rows[0]?.id;
    if (candidateId != null) {
      console.log(
        `[netcraft-issue] candidate ${candidateId} for ${params.url}`,
      );
      await recordIssueEvent({
        followupId: params.followupId,
        eventType: "issue_candidate",
        toValue: String(candidateId),
        details: { url: params.url, reason: evidence.netcraft },
      });
    }
  } catch (error) {
    console.error(
      `Failed to create Netcraft issue candidate for ${params.url}: ${error}`,
    );
  }
}

export async function resolveNetcraftIssueCandidates(
  followupId: number,
  urlState: string,
  transitionAt: Date = new Date(),
): Promise<void> {
  try {
    const result = await pool.query<{
      id: number;
      submitted_at: Date | string | null;
    }>(
      `UPDATE report_issue_candidates
       SET status = 'resolved',
           resolved_at = COALESCE(resolved_at, $2::timestamptz),
           updated_at = now()
       WHERE followup_id = $1
         AND status IN ('candidate', 'in_review', 'submitted', 'netcraft_declined')
       RETURNING id, submitted_at`,
      [followupId, transitionAt],
    );

    for (const row of result.rows) {
      const appealSubmittedAt = asDate(row.submitted_at);
      const occurredAt = asDate(transitionAt) ?? new Date();
      await recordIssueEvent({
        followupId,
        eventType: "issue_resolved",
        fromValue: appealSubmittedAt != null ? "submitted" : "candidate",
        toValue: String(row.id),
        occurredAt,
        details: {
          url_state: urlState,
          transition_at: occurredAt.toISOString(),
          appeal_submitted_at: appealSubmittedAt?.toISOString() ?? null,
          after_appeal:
            appealSubmittedAt != null &&
            occurredAt.getTime() >= appealSubmittedAt.getTime(),
        },
      });
    }
  } catch (error) {
    console.error(`Failed to resolve Netcraft issue candidates: ${error}`);
  }
}

export async function getUnresolvedNetcraftAppealSubmittedAt(
  followupId: number,
): Promise<Date | null> {
  const result = await pool.query<{ submitted_at: Date | string | null }>(
    `SELECT MIN(submitted_at) AS submitted_at
     FROM report_issue_candidates
     WHERE followup_id = $1
       AND status = 'submitted'
       AND submitted_at IS NOT NULL`,
    [followupId],
  );
  return asDate(result.rows[0]?.submitted_at);
}

/**
 * Closes submitted appeals whose window elapsed without an observed URL-state
 * transition. Pending candidates that were never sent remain untouched.
 */
export async function finalizeExpiredNetcraftIssues(
  followupId: number,
  closedAt: Date = new Date(),
): Promise<number> {
  try {
    const result = await pool.query<{
      id: number;
      submitted_at: Date | string | null;
    }>(
      `UPDATE report_issue_candidates
       SET status = 'no_effect',
           resolved_at = COALESCE(resolved_at, $2::timestamptz),
           updated_at = now()
       WHERE followup_id = $1
         AND status = 'submitted'
       RETURNING id, submitted_at`,
      [followupId, closedAt],
    );

    for (const row of result.rows) {
      const appealSubmittedAt = asDate(row.submitted_at);
      await recordIssueEvent({
        followupId,
        eventType: "issue_no_effect",
        fromValue: "submitted",
        toValue: String(row.id),
        occurredAt: closedAt,
        details: {
          appeal_submitted_at: appealSubmittedAt?.toISOString() ?? null,
          window_closed_at: closedAt.toISOString(),
        },
      });
    }
    return result.rowCount ?? result.rows.length;
  } catch (error) {
    console.error(`Failed to finalize Netcraft issue candidates: ${error}`);
    return 0;
  }
}

function normalizeReviewerType(value: unknown): NetcraftIssueReviewerType | null {
  return value === "agent" || value === "human" ? value : null;
}

function hydrateEnrichedCandidate(
  row: Record<string, unknown>,
): EnrichedNetcraftIssueCandidate {
  const hasInfra =
    row.primary_ip != null ||
    row.asn != null ||
    row.as_org != null ||
    row.edge_provider != null ||
    row.registrar != null;

  const rawPhones = Array.isArray(row.phones) ? row.phones : [];
  const phones = rawPhones.filter(
    (p): p is string => typeof p === "string" && p.length > 0,
  );

  return {
    id: Number(row.id),
    channel: String(row.channel),
    followup_id: Number(row.followup_id),
    report_submission_id: Number(row.report_submission_id),
    submission_uuid: String(row.submission_uuid),
    url: String(row.url),
    status: String(row.status),
    reason: typeof row.reason === "string" ? row.reason : null,
    reviewer_type: normalizeReviewerType(row.reviewer_type),
    reviewer_notes:
      typeof row.reviewer_notes === "string" ? row.reviewer_notes : null,
    evidence: asRecord(row.evidence),
    payload: row.payload == null ? null : asRecord(row.payload),
    response: row.response == null ? null : asRecord(row.response),
    submitted_at: asDate(row.submitted_at),
    resolved_at: asDate(row.resolved_at),
    netcraft_issue_checked_at: asDate(row.netcraft_issue_checked_at),
    netcraft_issue_resolved_at: asDate(row.netcraft_issue_resolved_at),
    netcraft_issue_url_state:
      typeof row.netcraft_issue_url_state === "string"
        ? row.netcraft_issue_url_state
        : null,
    netcraft_issue:
      row.netcraft_issue != null && typeof row.netcraft_issue === "object"
        ? (row.netcraft_issue as CompactNetcraftIssue)
        : null,
    created_at: asDate(row.created_at) ?? new Date(0),
    updated_at: asDate(row.updated_at) ?? undefined,
    screenshot_path:
      typeof row.screenshot_path === "string" ? row.screenshot_path : null,
    screenshot_sha256:
      typeof row.screenshot_sha256 === "string" ? row.screenshot_sha256 : null,
    origin: typeof row.origin === "string" ? row.origin : null,
    reported_at: asDate(row.reported_at),
    netcraft_url_state:
      typeof row.netcraft_url_state === "string"
        ? row.netcraft_url_state
        : null,
    discovery_source:
      typeof row.discovery_source === "string" ? row.discovery_source : null,
    destination_decision_model:
      typeof row.destination_decision_model === "string"
        ? row.destination_decision_model
        : null,
    campaign_id: row.campaign_id != null ? Number(row.campaign_id) : null,
    phones,
    infra: hasInfra
      ? {
          primary_ip:
            typeof row.primary_ip === "string" ? row.primary_ip : null,
          asn: row.asn != null ? Number(row.asn) : null,
          as_org: typeof row.as_org === "string" ? row.as_org : null,
          edge_provider:
            typeof row.edge_provider === "string" ? row.edge_provider : null,
          registrar: typeof row.registrar === "string" ? row.registrar : null,
        }
      : null,
  };
}

const ENRICHED_CANDIDATE_SELECT = `
  SELECT candidate.*,
         evidence.path AS screenshot_path,
         evidence.sha256 AS screenshot_sha256,
         followup.origin,
         followup.reported_at,
         netcraft.url_state AS netcraft_url_state,
         dest.discovery_source,
         dest.decision_model_model AS destination_decision_model,
         fp.campaign_id,
         COALESCE(phones.phone_list, ARRAY[]::text[]) AS phones,
         infra.primary_ip,
         infra.asn,
         infra.as_org,
         infra.edge_provider,
         infra.registrar
  FROM report_issue_candidates candidate
  LEFT JOIN report_evidence evidence
    ON evidence.report_submission_id = candidate.report_submission_id
   AND evidence.kind = 'screenshot'
  LEFT JOIN report_followups followup
    ON followup.id = candidate.followup_id
  LEFT JOIN netcraft_report_followups netcraft
    ON netcraft.followup_id = candidate.followup_id
  LEFT JOIN report_submissions submission
    ON submission.id = candidate.report_submission_id
  LEFT JOIN redirect_destinations dest
    ON dest.id = submission.redirect_destination_id
  LEFT JOIN destination_fingerprints fp
    ON fp.redirect_destination_id = submission.redirect_destination_id
  LEFT JOIN LATERAL (
    SELECT ARRAY_AGG(DISTINCT dpn.phone_e164 ORDER BY dpn.phone_e164) AS phone_list
    FROM destination_phone_numbers dpn
    WHERE dpn.redirect_destination_id = submission.redirect_destination_id
  ) phones ON TRUE
  LEFT JOIN LATERAL (
    SELECT dis.primary_ip, dis.asn, dis.as_org, dis.edge_provider, dis.registrar
    FROM destination_infra_snapshots dis
    WHERE dis.redirect_destination_id = submission.redirect_destination_id
    ORDER BY (dis.snapshot_kind = 'discovery') DESC, dis.captured_at DESC
    LIMIT 1
  ) infra ON TRUE
`;

export async function listNetcraftIssueCandidates(options?: {
  status?: NetcraftIssueCandidateStatus | "all";
  limit?: number;
  excludeManualReviewDeferred?: boolean;
}): Promise<EnrichedNetcraftIssueCandidate[]> {
  const status = options?.status ?? "candidate";
  const limit = Math.max(1, Math.min(200, Math.floor(options?.limit ?? 20)));
  const excludeManual = options?.excludeManualReviewDeferred === true;

  const manualFilterSql = excludeManual
    ? `AND COALESCE(candidate.reviewer_notes, '') NOT LIKE '${MANUAL_REVIEW_MARKER}%'`
    : "";

  const result =
    status === "all"
      ? await pool.query(
          `${ENRICHED_CANDIDATE_SELECT}
           WHERE candidate.channel = 'netcraft'
             ${manualFilterSql}
           ORDER BY candidate.created_at DESC, candidate.id DESC
           LIMIT $1`,
          [limit],
        )
      : await pool.query(
          `${ENRICHED_CANDIDATE_SELECT}
           WHERE candidate.channel = 'netcraft'
             AND candidate.status = $1
             ${manualFilterSql}
           ORDER BY candidate.created_at ASC, candidate.id ASC
           LIMIT $2`,
          [status, limit],
        );

  return result.rows.map((row) =>
    hydrateEnrichedCandidate(row as Record<string, unknown>),
  );
}

export async function getNetcraftIssueCandidate(
  candidateId: number,
): Promise<EnrichedNetcraftIssueCandidate | null> {
  const result = await pool.query(
    `${ENRICHED_CANDIDATE_SELECT}
     WHERE candidate.channel = 'netcraft'
       AND candidate.id = $1::bigint
     LIMIT 1`,
    [candidateId],
  );
  const row = result.rows[0];
  return row == null
    ? null
    : hydrateEnrichedCandidate(row as Record<string, unknown>);
}

/**
 * Resets orphaned `in_review` claims back to `candidate` after `maxAgeMinutes`
 * so a crashed or timed-out review run cannot leave candidates stuck forever.
 */
export async function reclaimStaleNetcraftIssueClaims(
  maxAgeMinutes: number = 45,
): Promise<number> {
  const safeMinutes = Math.max(1, Math.floor(maxAgeMinutes));
  const result = await pool.query<{ id: number }>(
    `UPDATE report_issue_candidates
     SET status = 'candidate',
         reviewer_type = NULL,
         updated_at = now()
     WHERE channel = 'netcraft'
       AND status = 'in_review'
       AND updated_at < now() - make_interval(mins => $1::int)
     RETURNING id`,
    [safeMinutes],
  );
  return result.rowCount ?? result.rows.length;
}

export async function claimNetcraftIssueCandidate(
  candidateId: number,
  reviewerType: NetcraftIssueReviewerType = "agent",
): Promise<boolean> {
  const result = await pool.query<{ id: number }>(
    `UPDATE report_issue_candidates
     SET status = 'in_review',
         reviewer_type = $2,
         updated_at = now()
     WHERE id = $1
       AND channel = 'netcraft'
       AND status IN ('candidate', 'failed')
     RETURNING id`,
    [candidateId, reviewerType],
  );
  return (result.rowCount ?? result.rows.length) > 0;
}

/**
 * Releases an `in_review` claim back to `candidate` without marking it for
 * manual deferral (used on transient API failures, rate limits, or dry runs).
 */
export async function releaseNetcraftIssueCandidate(
  candidateId: number,
): Promise<boolean> {
  const result = await pool.query<{ id: number }>(
    `UPDATE report_issue_candidates
     SET status = 'candidate',
         reviewer_type = NULL,
         updated_at = now()
     WHERE id = $1
       AND channel = 'netcraft'
       AND status = 'in_review'
     RETURNING id`,
    [candidateId],
  );
  return (result.rowCount ?? result.rows.length) > 0;
}

/**
 * Releases a gray-zone or unreviewable candidate back to `candidate` with a
 * leading `[needs_manual_review]` audit note so automated sweeps skip it while
 * human reviewers in Discord `/report_issue_review` see the second-pass details.
 */
export async function deferNetcraftIssueToManualReview(
  candidateId: number,
  notes: string,
): Promise<boolean> {
  const trimmed = notes.trim();
  const taggedNotes = trimmed.startsWith(MANUAL_REVIEW_MARKER)
    ? trimmed
    : `${MANUAL_REVIEW_MARKER} ${trimmed}`.trim();

  const result = await pool.query<{ id: number; followup_id: number }>(
    `UPDATE report_issue_candidates
     SET status = 'candidate',
         reviewer_type = NULL,
         reviewer_notes = $2,
         updated_at = now()
     WHERE id = $1
       AND channel = 'netcraft'
       AND status IN ('candidate', 'in_review')
     RETURNING id, followup_id`,
    [candidateId, taggedNotes],
  );
  const row = result.rows[0];
  if (row == null) {
    return false;
  }

  await recordIssueEvent({
    followupId: Number(row.followup_id),
    eventType: "issue_deferred_manual",
    toValue: String(candidateId),
    details: { reviewer_notes: taggedNotes },
  });
  return true;
}

export async function getNetcraftIssueQueueStats(): Promise<NetcraftIssueQueueStats> {
  const [statusRes, reviewerRes] = await Promise.all([
    pool.query<{ status: string; count: string }>(
      `SELECT status, COUNT(*)::text AS count
       FROM report_issue_candidates
       WHERE channel = 'netcraft'
       GROUP BY status`,
    ),
    pool.query<{ reviewer_type: string | null; count: string }>(
      `SELECT reviewer_type, COUNT(*)::text AS count
       FROM report_issue_candidates
       WHERE channel = 'netcraft'
         AND status IN ('submitted', 'resolved', 'netcraft_declined', 'no_effect', 'rejected')
       GROUP BY reviewer_type`,
    ),
  ]);

  const counts: Record<NetcraftIssueCandidateStatus, number> = {
    candidate: 0,
    in_review: 0,
    submitted: 0,
    resolved: 0,
    netcraft_declined: 0,
    no_effect: 0,
    rejected: 0,
    failed: 0,
  };
  let total = 0;
  for (const row of statusRes.rows) {
    const n = parseInt(row.count, 10) || 0;
    if (row.status in counts) {
      counts[row.status as NetcraftIssueCandidateStatus] = n;
    }
    total += n;
  }

  const byReviewer = { agent: 0, human: 0, unattributed: 0 };
  for (const row of reviewerRes.rows) {
    const n = parseInt(row.count, 10) || 0;
    if (row.reviewer_type === "agent") {
      byReviewer.agent += n;
    } else if (row.reviewer_type === "human") {
      byReviewer.human += n;
    } else {
      byReviewer.unattributed += n;
    }
  }

  return {
    candidate: counts.candidate,
    inReview: counts.in_review,
    submitted: counts.submitted,
    resolved: counts.resolved,
    netcraftDeclined: counts.netcraft_declined,
    noEffect: counts.no_effect,
    rejected: counts.rejected,
    failed: counts.failed,
    total,
    byReviewer,
  };
}

export function summarizeHtmlDom(rawHtml: string): string {
  const withoutScripts = rawHtml
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ");

  const formMatches = [...withoutScripts.matchAll(/<form[^>]*>/gi)]
    .slice(0, 5)
    .map((m) => m[0].replace(/\s+/g, " ").trim());
  const inputMatches = [...withoutScripts.matchAll(/<input[^>]*>/gi)]
    .slice(0, 15)
    .map((m) => m[0].replace(/\s+/g, " ").trim());

  const visibleText = withoutScripts
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 1500);

  const sections: string[] = [];
  if (formMatches.length > 0) {
    sections.push(`Forms (${formMatches.length}): ${formMatches.join(" | ")}`);
  }
  if (inputMatches.length > 0) {
    sections.push(`Inputs (${inputMatches.length}): ${inputMatches.join(" | ")}`);
  }
  if (visibleText) {
    sections.push(`Visible text: ${visibleText}`);
  }
  return sections.join("\n");
}

interface UrlscanResultPayload {
  page?: {
    url?: string;
    domain?: string;
    title?: string;
    status?: string;
    server?: string;
    country?: string;
    tlsAgeDays?: number;
    tlsIssuer?: string;
    redirected?: boolean;
  };
  verdicts?: {
    urlscan?: {
      score?: number;
      categories?: string[];
      brands?: Array<{ name?: string }>;
    };
  };
  data?: {
    links?: Array<{ url?: string }>;
  };
}

export async function fetchUrlscanInvestigationDetails(
  urlscanUuid: string,
): Promise<UrlscanInvestigationDetails | null> {
  const config = await readConfig();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (config.urlscanApiKey) {
    headers["API-Key"] = config.urlscanApiKey;
  }

  let resultData: UrlscanResultPayload | null = null;
  try {
    const resp = await fetch(
      `https://urlscan.io/api/v1/result/${encodeURIComponent(urlscanUuid)}/`,
      { headers, signal: AbortSignal.timeout(15_000) },
    );
    if (resp.ok) {
      resultData = (await resp.json()) as UrlscanResultPayload;
    }
  } catch (error) {
    console.warn(
      `[netcraft-issue] Failed to fetch urlscan result ${urlscanUuid}: ${error}`,
    );
  }

  let domSnippet: string | null = null;
  try {
    const domResp = await fetch(
      `https://urlscan.io/dom/${encodeURIComponent(urlscanUuid)}/`,
      {
        headers: config.urlscanApiKey
          ? { "API-Key": config.urlscanApiKey }
          : undefined,
        signal: AbortSignal.timeout(15_000),
      },
    );
    if (domResp.ok) {
      const html = (await domResp.text()).slice(0, 120_000);
      domSnippet = summarizeHtmlDom(html);
    }
  } catch (error) {
    console.warn(
      `[netcraft-issue] Failed to fetch urlscan DOM ${urlscanUuid}: ${error}`,
    );
  }

  if (!resultData && !domSnippet) {
    return null;
  }

  const pageDomain = resultData?.page?.domain ?? "";
  const externalLinks = (resultData?.data?.links ?? [])
    .map((l) => l.url)
    .filter(
      (u): u is string =>
        Boolean(u) &&
        (u!.startsWith("http://") || u!.startsWith("https://")) &&
        (!pageDomain || !u!.includes(pageDomain)),
    )
    .slice(0, 12);

  return {
    verdictScore: resultData?.verdicts?.urlscan?.score,
    verdictCategories: resultData?.verdicts?.urlscan?.categories,
    detectedBrands: resultData?.verdicts?.urlscan?.brands
      ?.map((b) => b.name)
      .filter((n): n is string => Boolean(n)),
    pageUrl: resultData?.page?.url,
    pageDomain: resultData?.page?.domain,
    pageTitle: resultData?.page?.title,
    httpStatus: resultData?.page?.status,
    server: resultData?.page?.server,
    country: resultData?.page?.country,
    tlsAgeDays: resultData?.page?.tlsAgeDays,
    tlsIssuer: resultData?.page?.tlsIssuer,
    redirected: resultData?.page?.redirected,
    externalLinks,
    domSnippet,
  };
}

async function loadCandidate(candidateId: number): Promise<
  | (NetcraftIssueCandidate & {
      screenshot_path: string | null;
      screenshot_sha256: string | null;
    })
  | null
> {
  const result = await pool.query(
    `SELECT candidate.*, evidence.path AS screenshot_path,
            evidence.sha256 AS screenshot_sha256
     FROM report_issue_candidates candidate
     LEFT JOIN report_evidence evidence
       ON evidence.report_submission_id = candidate.report_submission_id
      AND evidence.kind = 'screenshot'
     WHERE candidate.id = $1
       AND candidate.channel = 'netcraft'`,
    [candidateId],
  );

  const row = result.rows[0];
  if (row == null) {
    return null;
  }

  return {
    ...row,
    reviewer_type: normalizeReviewerType(row.reviewer_type),
    reviewer_notes:
      typeof row.reviewer_notes === "string" ? row.reviewer_notes : null,
    evidence: asRecord(row.evidence),
    payload: row.payload == null ? null : asRecord(row.payload),
    response: row.response == null ? null : asRecord(row.response),
  };
}

export async function submitNetcraftIssue(
  candidateId: number,
  options?: SubmitNetcraftIssueOptions,
): Promise<SubmitIssueResult> {
  const candidate = await loadCandidate(candidateId);
  if (candidate == null) {
    return { ok: false, status: 404, message: "Candidate not found" };
  }
  if (
    candidate.status !== "candidate" &&
    candidate.status !== "in_review" &&
    candidate.status !== "failed"
  ) {
    return {
      ok: false,
      status: 409,
      message: `Candidate is already ${candidate.status}`,
    };
  }
  if (candidate.payload == null) {
    return { ok: false, status: 400, message: "Candidate has no payload" };
  }

  const reviewerType: NetcraftIssueReviewerType =
    options?.reviewerType ?? candidate.reviewer_type ?? "human";
  const reviewerNotes: string | null =
    options?.reviewerNotes !== undefined
      ? options.reviewerNotes.trim() || null
      : candidate.reviewer_notes;

  const payload = { ...candidate.payload };
  const urlMisclassifications = Array.isArray(payload.url_misclassifications)
    ? [...(payload.url_misclassifications as Array<Record<string, unknown>>)]
    : [];
  const first = urlMisclassifications[0]
    ? { ...urlMisclassifications[0] }
    : undefined;
  if (first == null) {
    return { ok: false, status: 400, message: "Candidate has no URL payload" };
  }

  if (candidate.screenshot_path != null) {
    try {
      const evidenceRoot = path.join(process.cwd(), "data", "evidence");
      const absolutePath = path.resolve(
        process.cwd(),
        candidate.screenshot_path,
      );
      const relativeToRoot = path.relative(evidenceRoot, absolutePath);
      if (relativeToRoot.startsWith("..") || path.isAbsolute(relativeToRoot)) {
        throw new Error("evidence path escaped the evidence directory");
      }
      const stats = await fs.stat(absolutePath);
      if (stats.size <= NETCRAFT_SCREENSHOT_MAX_BYTES) {
        const screenshot = await fs.readFile(absolutePath);
        const encoded = encodeNetcraftScreenshot(screenshot).screenshot;
        if (encoded != null) {
          first.screenshot = encoded;
        }
      }
    } catch (error) {
      console.error(
        `Could not attach screenshot to issue candidate ${candidateId}: ${error}`,
      );
    }
  }

  urlMisclassifications[0] = first;
  payload.url_misclassifications = urlMisclassifications;

  const userAgent = await userAgentService.getUserAgent();
  if (userAgent == null) {
    return { ok: false, status: 0, message: "Failed to get user agent" };
  }

  let response: Awaited<ReturnType<typeof fetch>>;
  let text: string;
  let parsed: Record<string, unknown> = {};
  try {
    response = await fetch(
      `${NETCRAFT_ISSUE_URL}/${candidate.submission_uuid}/report_issue`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          "User-Agent": userAgent,
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(30_000),
      },
    );
    text = (await response.text()).slice(0, 4000);
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = { body: text };
    }
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    await pool.query(
      `UPDATE report_issue_candidates
       SET status = 'failed',
           response = $2,
           reviewer_type = $3,
           reviewer_notes = $4,
           updated_at = now()
       WHERE id = $1`,
      [
        candidateId,
        JSON.stringify({ error: message }),
        reviewerType,
        reviewerNotes,
      ],
    );
    return { ok: false, status: 0, message };
  }

  const responseJson = {
    status: response.status,
    ...parsed,
  };

  const candidateStatus = response.ok ? "submitted" : "failed";
  const client = await pool.connect();
  let followupTransition: Record<string, unknown> | null = null;
  try {
    await client.query("BEGIN");
    const updatedCandidate = await client.query<{ followup_id: number }>(
      `UPDATE report_issue_candidates
       SET status = $2,
           response = $3,
           submitted_at = CASE WHEN $4 THEN now() ELSE submitted_at END,
           reviewer_type = $5,
           reviewer_notes = $6,
           updated_at = now()
       WHERE id = $1
       RETURNING followup_id`,
      [
        candidateId,
        candidateStatus,
        JSON.stringify(responseJson),
        response.ok,
        reviewerType,
        reviewerNotes,
      ],
    );
    const followupId = Number(
      updatedCandidate.rows[0]?.followup_id ?? candidate.followup_id,
    );

    if (response.ok) {
      const before = await client.query<{ status: string }>(
        `SELECT status
         FROM report_followups
         WHERE id = $1
         FOR UPDATE`,
        [followupId],
      );
      const after = await client.query<{
        status: string;
        expires_at: Date | string | null;
        next_check_at: Date | string | null;
      }>(
        `UPDATE report_followups
         SET status = CASE
               WHEN status = 'expired' THEN 'active'
               ELSE status
             END,
             expires_at = CASE
               WHEN status IN ('active', 'expired')
                 THEN GREATEST(
                   expires_at,
                   now() + make_interval(days => $2::int)
                 )
               ELSE expires_at
             END,
             next_check_at = CASE
               WHEN status = 'expired'
                 THEN now() + make_interval(mins => $3::int)
               WHEN status = 'active'
                 THEN LEAST(
                   next_check_at,
                   now() + make_interval(mins => $3::int)
                 )
               ELSE next_check_at
             END,
             updated_at = now()
         WHERE id = $1
         RETURNING status, expires_at, next_check_at`,
        [
          followupId,
          NETCRAFT_APPEAL_WINDOW_DAYS,
          NETCRAFT_APPEAL_FIRST_CHECK_DELAY_MINUTES,
        ],
      );
      const next = after.rows[0];
      followupTransition = {
        status_before: before.rows[0]?.status ?? null,
        status_after: next?.status ?? null,
        expires_at: asDate(next?.expires_at)?.toISOString() ?? null,
        next_check_at: asDate(next?.next_check_at)?.toISOString() ?? null,
      };
    }
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => {});
    throw error;
  } finally {
    client.release();
  }

  await recordIssueEvent({
    followupId: candidate.followup_id,
    eventType: response.ok ? "issue_submitted" : "issue_failed",
    toValue: String(candidateId),
    details: {
      ...responseJson,
      reviewer_type: reviewerType,
      ...(reviewerNotes != null ? { reviewer_notes: reviewerNotes } : {}),
      ...(followupTransition != null
        ? { appeal_followup: followupTransition }
        : {}),
    },
  });

  return {
    ok: response.ok,
    status: response.status,
    message: response.ok
      ? "Issue submitted"
      : `Issue submission failed (${response.status})`,
  };
}

export async function rejectNetcraftIssueCandidate(
  candidateId: number,
  options?: RejectNetcraftIssueOptions,
): Promise<boolean> {
  const reviewerType: NetcraftIssueReviewerType =
    options?.reviewerType ?? "human";
  const reviewerNotes: string | null = options?.reviewerNotes?.trim() || null;

  const result = await pool.query<{ id: number; followup_id: number }>(
    `UPDATE report_issue_candidates
     SET status = 'rejected',
         reviewer_type = $2,
         reviewer_notes = COALESCE($3, reviewer_notes),
         updated_at = now()
     WHERE id = $1
       AND channel = 'netcraft'
       AND status IN ('candidate', 'in_review', 'failed')
     RETURNING id, followup_id`,
    [candidateId, reviewerType, reviewerNotes],
  );
  const row = result.rows[0];
  if (row == null) {
    return false;
  }

  await recordIssueEvent({
    followupId: Number(row.followup_id),
    eventType: "issue_rejected",
    toValue: String(candidateId),
    details: {
      reviewer_type: reviewerType,
      ...(reviewerNotes != null ? { reviewer_notes: reviewerNotes } : {}),
    },
  });
  return true;
}

const POSITIVE_NETCRAFT_ISSUE_STATES = new Set(["malicious", "suspicious"]);

export function buildCompactNetcraftIssue(
  issue: NetcraftSubmissionIssue,
): CompactNetcraftIssue {
  return {
    date: typeof issue.date === "string" ? issue.date : null,
    locked: typeof issue.locked === "number" ? issue.locked : 0,
    resolution:
      issue.resolution != null && typeof issue.resolution === "object"
        ? { ...issue.resolution }
        : null,
    messages: Array.isArray(issue.messages) ? issue.messages : [],
    urls: Array.isArray(issue.urls)
      ? issue.urls.map((u) => ({
          url: u.url,
          url_state: u.url_state ?? null,
          type: u.type ?? null,
          reason: u.reason ?? null,
          ...(typeof u.has_screenshot === "number"
            ? { has_screenshot: u.has_screenshot }
            : {}),
        }))
      : [],
  };
}

export function selectMatchingSubmissionIssue(
  issues: NetcraftSubmissionIssue[],
  candidateUrl: string,
): {
  issue: NetcraftSubmissionIssue;
  urlEntry: NetcraftIssueUrlEntry | null;
} | null {
  if (!Array.isArray(issues) || issues.length === 0) {
    return null;
  }

  // Prefer the newest issue (by issue.date DESC) that explicitly references candidateUrl
  const sorted = [...issues].sort((a, b) =>
    (b.date ?? "").localeCompare(a.date ?? ""),
  );
  for (const issue of sorted) {
    const matchUrl = (issue.urls ?? []).find((u) => u.url === candidateUrl);
    if (matchUrl != null) {
      return { issue, urlEntry: matchUrl };
    }
  }

  const latest = sorted[0];
  return { issue: latest, urlEntry: latest.urls?.[0] ?? null };
}

export async function fetchNetcraftSubmissionIssues(
  submissionUuid: string,
  options?: { fetchImpl?: typeof fetch; userAgent?: string },
): Promise<FetchNetcraftSubmissionIssuesResult> {
  const endpoint = `${NETCRAFT_ISSUE_URL}/${submissionUuid}/issues`;
  const fetchImpl = options?.fetchImpl ?? fetch;

  let userAgent = options?.userAgent;
  if (!userAgent) {
    try {
      userAgent = (await userAgentService.getUserAgent()) ?? undefined;
    } catch {
      userAgent = undefined;
    }
  }

  try {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (userAgent) {
      headers["User-Agent"] = userAgent;
    }

    const response = await fetchImpl(endpoint, {
      method: "GET",
      headers,
      signal: AbortSignal.timeout(15_000),
    });

    if (response.status === 429) {
      return {
        ok: false,
        status: 429,
        rateLimited: true,
        issues: [],
        error: "Rate limited (HTTP 429)",
      };
    }

    if (!response.ok) {
      return {
        ok: false,
        status: response.status,
        rateLimited: false,
        issues: [],
        error: `HTTP ${response.status}`,
      };
    }

    const data = (await response.json()) as {
      issues?: NetcraftSubmissionIssue[];
    };
    return {
      ok: true,
      status: response.status,
      rateLimited: false,
      issues: Array.isArray(data?.issues) ? data.issues : [],
    };
  } catch (error) {
    return {
      ok: false,
      status: 0,
      rateLimited: false,
      issues: [],
      error: error instanceof Error ? error.message : String(error),
    };
  }
}

/**
 * Syncs one submitted appeal candidate directly against Netcraft's
 * `GET /api/v3/submission/{uuid}/issues` endpoint, updating `status` to
 * `resolved` (overturned) or `netcraft_declined` once Netcraft closes the issue.
 */
export async function syncNetcraftCandidateIssue(
  candidateId: number,
  options?: { fetchImpl?: typeof fetch; userAgent?: string },
): Promise<SyncNetcraftCandidateIssueResult> {
  const rowRes = await pool.query<{
    id: number;
    followup_id: number;
    submission_uuid: string;
    url: string;
    status: string;
    submitted_at: Date | string | null;
    followup_url_state: string | null;
    followup_credited: boolean | null;
  }>(
    `SELECT c.id, c.followup_id, c.submission_uuid, c.url, c.status, c.submitted_at,
            n.url_state AS followup_url_state,
            n.credited AS followup_credited
     FROM report_issue_candidates c
     LEFT JOIN netcraft_report_followups n ON n.followup_id = c.followup_id
     WHERE c.id = $1::bigint
       AND c.channel = 'netcraft'
     LIMIT 1`,
    [candidateId],
  );

  const row = rowRes.rows[0];
  if (row == null) {
    return { outcome: "not_found", httpStatus: 404, error: "Candidate not found" };
  }

  const fetched = await fetchNetcraftSubmissionIssues(row.submission_uuid, {
    fetchImpl: options?.fetchImpl,
    userAgent: options?.userAgent,
  });

  if (fetched.rateLimited) {
    return { outcome: "rate_limited", httpStatus: 429, error: fetched.error };
  }

  if (!fetched.ok) {
    return { outcome: "error", httpStatus: fetched.status, error: fetched.error };
  }

  const matched = selectMatchingSubmissionIssue(fetched.issues, row.url);
  if (matched == null) {
    await pool.query(
      `UPDATE report_issue_candidates
       SET netcraft_issue_checked_at = now(),
           updated_at = now()
       WHERE id = $1::bigint`,
      [candidateId],
    );
    return { outcome: "not_found", httpStatus: fetched.status };
  }

  const compact = buildCompactNetcraftIssue(matched.issue);
  const compactJson = JSON.stringify(compact);
  const resolutionDate = asDate(matched.issue.resolution?.date);
  const issueUrlState = matched.urlEntry?.url_state?.trim() || null;

  if (resolutionDate == null) {
    await pool.query(
      `UPDATE report_issue_candidates
       SET netcraft_issue_checked_at = now(),
           netcraft_issue_url_state = COALESCE($2, netcraft_issue_url_state),
           netcraft_issue = $3::jsonb,
           updated_at = now()
       WHERE id = $1::bigint`,
      [candidateId, issueUrlState, compactJson],
    );
    return {
      outcome: "open",
      httpStatus: fetched.status,
      resolvedAt: null,
      urlState: issueUrlState,
    };
  }

  const isOverturned =
    (issueUrlState != null &&
      POSITIVE_NETCRAFT_ISSUE_STATES.has(issueUrlState.toLowerCase())) ||
    (row.followup_url_state != null &&
      POSITIVE_NETCRAFT_ISSUE_STATES.has(row.followup_url_state.toLowerCase())) ||
    row.followup_credited === true;

  if (isOverturned) {
    const resolvedState = issueUrlState ?? row.followup_url_state ?? "malicious";
    await pool.query(
      `UPDATE report_issue_candidates
       SET status = 'resolved',
           netcraft_issue_checked_at = now(),
           netcraft_issue_resolved_at = $2::timestamptz,
           netcraft_issue_url_state = $3,
           netcraft_issue = $4::jsonb,
           resolved_at = COALESCE(resolved_at, $2::timestamptz),
           updated_at = now()
       WHERE id = $1::bigint`,
      [candidateId, resolutionDate, resolvedState, compactJson],
    );

    const appealSubmittedAt = asDate(row.submitted_at);
    await recordIssueEvent({
      followupId: Number(row.followup_id),
      eventType: "issue_resolved",
      fromValue: row.status,
      toValue: String(candidateId),
      occurredAt: resolutionDate,
      details: {
        source: "netcraft_issues_api",
        url_state: resolvedState,
        resolved_at: resolutionDate.toISOString(),
        appeal_submitted_at: appealSubmittedAt?.toISOString() ?? null,
        after_appeal:
          appealSubmittedAt != null &&
          resolutionDate.getTime() >= appealSubmittedAt.getTime(),
      },
    });

    console.log(
      `[netcraft-issue] Candidate #${candidateId} overturned via /issues (state="${resolvedState}", resolved_at=${resolutionDate.toISOString()}) for ${row.url}`,
    );

    return {
      outcome: "resolved",
      httpStatus: fetched.status,
      resolvedAt: resolutionDate,
      urlState: resolvedState,
    };
  }

  const declinedState = issueUrlState ?? row.followup_url_state ?? null;
  await pool.query(
    `UPDATE report_issue_candidates
     SET status = 'netcraft_declined',
         netcraft_issue_checked_at = now(),
         netcraft_issue_resolved_at = $2::timestamptz,
         netcraft_issue_url_state = COALESCE($3, netcraft_issue_url_state),
         netcraft_issue = $4::jsonb,
         resolved_at = COALESCE(resolved_at, $2::timestamptz),
         updated_at = now()
     WHERE id = $1::bigint`,
    [candidateId, resolutionDate, declinedState, compactJson],
  );

  await recordIssueEvent({
    followupId: Number(row.followup_id),
    eventType: "issue_declined",
    fromValue: row.status,
    toValue: String(candidateId),
    occurredAt: resolutionDate,
    details: {
      source: "netcraft_issues_api",
      url_state: declinedState,
      resolved_at: resolutionDate.toISOString(),
      resolution: compact.resolution,
    },
  });

  console.log(
    `[netcraft-issue] Candidate #${candidateId} declined by Netcraft via /issues (state="${declinedState ?? "unknown"}", resolved_at=${resolutionDate.toISOString()}) for ${row.url}`,
  );

  return {
    outcome: "netcraft_declined",
    httpStatus: fetched.status,
    resolvedAt: resolutionDate,
    urlState: declinedState,
  };
}

export async function syncOpenSubmittedNetcraftIssues(
  options: SyncOpenSubmittedNetcraftIssuesOptions = {},
): Promise<SyncOpenSubmittedNetcraftIssuesResult> {
  const limit = Math.max(1, Math.min(200, Math.trunc(options.limit ?? 50)));
  const delayMs = Math.max(0, options.delayMs ?? 300);
  const minAgeMinutes = Math.max(0, Math.trunc(options.minAgeMinutes ?? 0));
  const recheckMinutes = Math.max(0, Math.trunc(options.recheckMinutes ?? 0));
  const sleepImpl =
    options.sleepImpl ?? ((ms: number) => sleep(ms).then(() => undefined));

  const res = await pool.query<{ id: number }>(
    `SELECT id
     FROM report_issue_candidates
     WHERE channel = 'netcraft'
       AND status = 'submitted'
       AND ($1::int = 0 OR submitted_at IS NULL OR submitted_at <= now() - make_interval(mins => $1::int))
       AND ($2::int = 0 OR netcraft_issue_checked_at IS NULL OR netcraft_issue_checked_at <= now() - make_interval(mins => $2::int))
     ORDER BY netcraft_issue_checked_at ASC NULLS FIRST, id ASC
     LIMIT $3`,
    [minAgeMinutes, recheckMinutes, limit],
  );

  const summary: SyncOpenSubmittedNetcraftIssuesResult = {
    checked: 0,
    stillOpen: 0,
    resolved: 0,
    declined: 0,
    notFound: 0,
    errors: 0,
    stoppedOnRateLimit: false,
  };

  for (let i = 0; i < res.rows.length; i++) {
    if (i > 0 && delayMs > 0) {
      await sleepImpl(delayMs);
    }

    const item = await syncNetcraftCandidateIssue(Number(res.rows[i].id), {
      fetchImpl: options.fetchImpl,
    });

    if (item.outcome === "rate_limited") {
      summary.stoppedOnRateLimit = true;
      break;
    }

    summary.checked++;
    if (item.outcome === "open") {
      summary.stillOpen++;
    } else if (item.outcome === "resolved") {
      summary.resolved++;
    } else if (item.outcome === "netcraft_declined") {
      summary.declined++;
    } else if (item.outcome === "not_found") {
      summary.notFound++;
    } else {
      summary.errors++;
    }
  }

  return summary;
}
