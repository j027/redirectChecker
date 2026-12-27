import { promises as fs } from "fs";
import path from "path";
import { fetch } from "undici";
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
  screenshot_path: string | null;
  screenshot_sha256: string | null;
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
  evidence: Record<string, unknown>;
  payload: Record<string, unknown> | null;
  response: Record<string, unknown> | null;
  submitted_at: Date | null;
  resolved_at: Date | null;
  created_at: Date;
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
         AND status IN ('candidate', 'submitted')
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
    evidence: asRecord(row.evidence),
    payload: row.payload == null ? null : asRecord(row.payload),
    response: row.response == null ? null : asRecord(row.response),
  };
}

export async function submitNetcraftIssue(
  candidateId: number,
): Promise<SubmitIssueResult> {
  const candidate = await loadCandidate(candidateId);
  if (candidate == null) {
    return { ok: false, status: 404, message: "Candidate not found" };
  }
  if (candidate.status !== "candidate" && candidate.status !== "failed") {
    return {
      ok: false,
      status: 409,
      message: `Candidate is already ${candidate.status}`,
    };
  }
  if (candidate.payload == null) {
    return { ok: false, status: 400, message: "Candidate has no payload" };
  }

  const payload = { ...candidate.payload };
  const urlMisclassifications = Array.isArray(payload.url_misclassifications)
    ? [...(payload.url_misclassifications as Array<Record<string, unknown>>)]
    : [];
  const first = urlMisclassifications[0];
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
           updated_at = now()
       WHERE id = $1`,
      [candidateId, JSON.stringify({ error: message })],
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
           updated_at = now()
       WHERE id = $1
       RETURNING followup_id`,
      [candidateId, candidateStatus, JSON.stringify(responseJson), response.ok],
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
): Promise<boolean> {
  const result = await pool.query(
    `UPDATE report_issue_candidates
     SET status = 'rejected',
         updated_at = now()
     WHERE id = $1
       AND channel = 'netcraft'
       AND status = 'candidate'
     RETURNING id`,
    [candidateId],
  );
  return (result.rowCount ?? 0) > 0;
}
