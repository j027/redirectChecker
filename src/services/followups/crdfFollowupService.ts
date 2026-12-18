import { setTimeout as sleep } from "timers/promises";
import { fetch } from "undici";
import { readConfig } from "../../config.js";
import pool from "../../dbPool.js";
import {
  asDate,
  createParentFollowup,
  normalizeUrlForMatch,
  parseRetryAfterMs,
  recordFollowupEvent,
  sameHostname,
  updateParentFollowupState,
  type FollowupPollResult,
  type ReportFollowupRow,
} from "./followupHelpers.js";

export const CRDF_V2_SUBMISSIONS_URL = "https://threatcenter.crdf.fr/api/v2/submissions";
const REQUEST_TIMEOUT_MS = 15_000;
// Default CRDF API key limit is 2 req/min and 200 req/day. Spacing requests by
// >= 31s keeps both live submissions and background polls safely under 2/min.
export const CRDF_MIN_SPACING_MS = 31_000;
const CRDF_MAX_SUBMIT_WAIT_MS = 35_000;

let lastCrdfRequestAtMs = 0;
let crdfCooldownUntilMs = 0;

export function resetCrdfRateLimitState(): void {
  lastCrdfRequestAtMs = 0;
  crdfCooldownUntilMs = 0;
}

export function nextCrdfSlotWaitMs(nowMs: number = Date.now()): number {
  const earliest = Math.max(
    lastCrdfRequestAtMs > 0 ? lastCrdfRequestAtMs + CRDF_MIN_SPACING_MS : 0,
    crdfCooldownUntilMs
  );
  return Math.max(0, earliest - nowMs);
}

export function noteCrdfRequest(nowMs: number = Date.now()): void {
  lastCrdfRequestAtMs = Math.max(lastCrdfRequestAtMs, nowMs);
}

export function noteCrdfCooldown(
  retryAfterMs: number,
  nowMs: number = Date.now()
): void {
  if (Number.isFinite(retryAfterMs) && retryAfterMs > 0) {
    crdfCooldownUntilMs = Math.max(crdfCooldownUntilMs, nowMs + retryAfterMs);
  }
}

/**
 * Reserves a slot for a live CRDF v2 submission. Live submissions always take
 * priority over background polls (polls defer cleanly rather than sleeping).
 * Returns false if CRDF is currently in a long cooldown (e.g. 5-minute ban) so
 * live reporting never stalls a redirect-checker transaction.
 */
export async function reserveCrdfSubmitSlot(
  maxWaitMs: number = CRDF_MAX_SUBMIT_WAIT_MS
): Promise<boolean> {
  const nowMs = Date.now();
  const waitMs = nextCrdfSlotWaitMs(nowMs);
  if (waitMs > maxWaitMs) {
    return false;
  }

  const slotAtMs = nowMs + waitMs;
  noteCrdfRequest(slotAtMs);
  if (waitMs > 0) {
    await sleep(waitMs);
  }
  return true;
}

export interface CrdfUrlEntry {
  url?: string;
  domain_name?: string;
  state?: string | null;
  verdict?: string | null;
  description?: string | null;
  [key: string]: unknown;
}

export interface CrdfSubmissionStatusData {
  msg?: string;
  ref?: string;
  report_url?: string | null;
  timestamp?: number | null;
  state?: boolean | string | null;
  urls?: string[];
  urls_added?: string[];
  urls_arr?: CrdfUrlEntry[];
  urls_accepted?: number | null;
  urls_rejected?: number | null;
  urls_error?: number | null;
  urls_total?: number | null;
}

export interface CrdfApiEnvelope<T> {
  error?: boolean;
  error_code?: string | null;
  message?: string | null;
  data?: T | null;
}

interface CrdfDetailRow {
  followup_id: number;
  submission_ref: string;
  api_version: string;
  report_url: string | null;
  submission_state: string | null;
  url_state: string | null;
  verdict: string | null;
  added_to_database: boolean;
  urls_accepted: number | null;
  urls_rejected: number | null;
  urls_error: number | null;
  urls_total: number | null;
  provider_submitted_at: Date | null;
  first_flagged_at: Date | null;
  completed_at: Date | null;
  last_payload: unknown;
}

export function normalizeCrdfSubmissionState(
  state: boolean | string | null | undefined
): string | null {
  if (state === true) {
    return "end";
  }
  if (state === false) {
    return "processing";
  }
  if (typeof state === "string") {
    const normalized = state.trim().toLowerCase();
    return normalized.length > 0 ? normalized : null;
  }
  return null;
}

function hostnameOf(value: string): string | null {
  try {
    return new URL(value).hostname.toLowerCase();
  } catch {
    return null;
  }
}

export function findCrdfUrlEntry(
  entries: CrdfUrlEntry[] | undefined,
  reportedUrl: string
): CrdfUrlEntry | null {
  if (!entries || entries.length === 0) {
    return null;
  }

  const exact = entries.find((entry) => entry.url === reportedUrl);
  if (exact != null) {
    return exact;
  }

  const normalized = normalizeUrlForMatch(reportedUrl);
  const normalizedMatch = entries.find(
    (entry) => entry.url != null && normalizeUrlForMatch(entry.url) === normalized
  );
  if (normalizedMatch != null) {
    return normalizedMatch;
  }

  const withoutQuery = normalized.split("?")[0];
  const pathMatch = entries.find((entry) => {
    if (entry.url == null) return false;
    return normalizeUrlForMatch(entry.url).split("?")[0] === withoutQuery;
  });
  if (pathMatch != null) {
    return pathMatch;
  }

  if (entries.length === 1) {
    const single = entries[0];
    const reportedHost = hostnameOf(reportedUrl);
    if (
      (single.url != null && sameHostname(single.url, reportedUrl)) ||
      (reportedHost != null &&
        typeof single.domain_name === "string" &&
        single.domain_name.toLowerCase() === reportedHost)
    ) {
      return single;
    }
  }

  return null;
}

export function isUrlAddedByCrdf(
  urlsAdded: string[] | undefined,
  reportedUrl: string
): boolean {
  if (!urlsAdded || urlsAdded.length === 0) {
    return false;
  }

  const normalized = normalizeUrlForMatch(reportedUrl);
  const reportedHost = hostnameOf(reportedUrl);

  return urlsAdded.some((candidate) => {
    if (typeof candidate !== "string") return false;
    if (candidate === reportedUrl) return true;
    if (normalizeUrlForMatch(candidate) === normalized) return true;
    if (reportedHost != null && candidate.trim().toLowerCase() === reportedHost) {
      return true;
    }
    return false;
  });
}

/**
 * Quota-friendly schedule for CRDF's default 200 req/day limit.
 * Initial check is scheduled at +30m; subsequent checks back off quickly and
 * stop immediately once CRDF marks the URL accepted/rejected/error or state='end'.
 */
export function nextCrdfCheckDelayMs(
  reportedAt: Date,
  now: Date,
  consecutiveErrors: number
): number {
  const ageMs = Math.max(0, now.getTime() - reportedAt.getTime());
  let delayMs: number;

  if (ageMs < 6 * 60 * 60 * 1000) {
    delayMs = 2 * 60 * 60 * 1000;
  } else if (ageMs < 24 * 60 * 60 * 1000) {
    delayMs = 6 * 60 * 60 * 1000;
  } else {
    delayMs = 24 * 60 * 60 * 1000;
  }

  if (consecutiveErrors > 0) {
    delayMs = Math.min(
      delayMs * 2 ** Math.min(consecutiveErrors, 3),
      24 * 60 * 60 * 1000
    );
  }

  return delayMs;
}

export async function createCrdfFollowup(input: {
  reportSubmissionId: number;
  submissionRef: string;
  apiVersion?: string;
  reportUrl?: string | null;
}): Promise<number | null> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const existing = await client.query<{ followup_id: number }>(
      `SELECT followup_id FROM crdf_report_followups WHERE submission_ref = $1`,
      [input.submissionRef]
    );
    if (existing.rows[0] != null) {
      await client.query("COMMIT");
      return Number(existing.rows[0].followup_id);
    }

    const followupId = await createParentFollowup(client, {
      reportSubmissionId: input.reportSubmissionId,
      windowInterval: "7 days",
      initialDelayInterval: "30 minutes",
    });

    if (followupId == null) {
      await client.query("ROLLBACK");
      console.error(
        `Could not create CRDF follow-up for submission ${input.reportSubmissionId}`
      );
      return null;
    }

    await client.query(
      `INSERT INTO crdf_report_followups
         (followup_id, submission_ref, api_version, report_url)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (submission_ref) DO NOTHING`,
      [
        followupId,
        input.submissionRef,
        input.apiVersion ?? "v2",
        input.reportUrl ?? null,
      ]
    );

    await client.query("COMMIT");
    return followupId;
  } catch (error) {
    await client.query("ROLLBACK");
    console.error(
      `Failed to create CRDF follow-up for ${input.submissionRef}: ${error}`
    );
    return null;
  } finally {
    client.release();
  }
}

/**
 * Backfills recent CRDF reports (including recent v1 refs, which GET
 * /api/v2/submissions/{ref} also serves for the same API key).
 */
export async function backfillCrdfFollowups(
  lookbackDays: number = 7
): Promise<number> {
  try {
    const result = await pool.query(
      `WITH inserted AS (
         INSERT INTO report_followups
           (report_submission_id, channel, origin, url, reported_at,
            expires_at, next_check_at)
         SELECT rs.id,
                rs.channel,
                CASE
                  WHEN rs.redirect_destination_id IS NOT NULL THEN 'redirect_checker'
                  WHEN rs.ad_id IS NOT NULL THEN 'hunter'
                  ELSE 'other'
                END,
                rs.url,
                COALESCE(rs.completed_at, rs.submitted_at),
                COALESCE(rs.completed_at, rs.submitted_at) + interval '7 days',
                GREATEST(
                  COALESCE(rs.completed_at, rs.submitted_at) + interval '30 minutes',
                  now() + (random() * interval '15 minutes')
                )
         FROM report_submissions rs
         WHERE rs.channel = 'crdf'
           AND rs.status IN ('success', 'submitted')
           AND rs.external_id IS NOT NULL
           AND COALESCE(rs.completed_at, rs.submitted_at)
               > now() - make_interval(days => $1::int)
           AND COALESCE(rs.completed_at, rs.submitted_at) + interval '7 days'
               > now()
           AND NOT EXISTS (
             SELECT 1 FROM report_followups f
             WHERE f.report_submission_id = rs.id
           )
         ON CONFLICT (report_submission_id) DO NOTHING
         RETURNING id, report_submission_id
       )
       INSERT INTO crdf_report_followups
         (followup_id, submission_ref, api_version, report_url)
       SELECT inserted.id,
              rs.external_id,
              COALESCE(rs.metadata ->> 'api_version', 'v1'),
              rs.external_url
       FROM inserted
       JOIN report_submissions rs ON rs.id = inserted.report_submission_id
       ON CONFLICT (submission_ref) DO NOTHING`,
      [lookbackDays]
    );

    await pool.query(
      `INSERT INTO crdf_report_followups
         (followup_id, submission_ref, api_version, report_url)
       SELECT f.id,
              rs.external_id,
              COALESCE(rs.metadata ->> 'api_version', 'v1'),
              rs.external_url
       FROM report_followups f
       JOIN report_submissions rs ON rs.id = f.report_submission_id
       LEFT JOIN crdf_report_followups c ON c.followup_id = f.id
       WHERE f.channel = 'crdf'
         AND rs.external_id IS NOT NULL
         AND c.followup_id IS NULL
       ON CONFLICT (submission_ref) DO NOTHING`
    );

    return result.rowCount ?? 0;
  } catch (error) {
    console.error(`Failed to backfill CRDF follow-ups: ${error}`);
    return 0;
  }
}

async function loadCrdfDetail(followupId: number): Promise<CrdfDetailRow | null> {
  const result = await pool.query<CrdfDetailRow>(
    `SELECT * FROM crdf_report_followups WHERE followup_id = $1`,
    [followupId]
  );
  return result.rows[0] ?? null;
}

async function updateCrdfDetail(
  followupId: number,
  detail: {
    reportUrl: string | null;
    submissionState: string | null;
    urlState: string | null;
    verdict: string | null;
    addedToDatabase: boolean;
    urlsAccepted: number | null;
    urlsRejected: number | null;
    urlsError: number | null;
    urlsTotal: number | null;
    providerSubmittedAt: Date | null;
    firstFlaggedAt: Date | null;
    completedAt: Date | null;
    lastPayload: unknown;
  }
): Promise<void> {
  await pool.query(
    `UPDATE crdf_report_followups
     SET report_url = COALESCE($2, report_url),
         submission_state = $3,
         url_state = $4,
         verdict = $5,
         added_to_database = added_to_database OR $6,
         urls_accepted = $7,
         urls_rejected = $8,
         urls_error = $9,
         urls_total = $10,
         provider_submitted_at = COALESCE(provider_submitted_at, $11),
         first_flagged_at = COALESCE(first_flagged_at, $12),
         completed_at = COALESCE(completed_at, $13),
         last_payload = $14
     WHERE followup_id = $1`,
    [
      followupId,
      detail.reportUrl,
      detail.submissionState,
      detail.urlState,
      detail.verdict,
      detail.addedToDatabase,
      detail.urlsAccepted,
      detail.urlsRejected,
      detail.urlsError,
      detail.urlsTotal,
      detail.providerSubmittedAt,
      detail.firstFlaggedAt,
      detail.completedAt,
      detail.lastPayload == null ? null : JSON.stringify(detail.lastPayload),
    ]
  );
}

function defaultCrdfCooldownMs(status: number, errorCode: string | null | undefined): number {
  if (errorCode === "IPBlacklisted" || errorCode === "KeyBlacklisted") {
    return 5 * 60 * 1000;
  }
  if (status === 429) {
    return 65_000;
  }
  return 60_000;
}

export async function pollCrdfFollowup(
  followup: ReportFollowupRow,
  signal?: AbortSignal
): Promise<FollowupPollResult> {
  const detail = await loadCrdfDetail(followup.id);
  if (detail == null) {
    return { ok: false, fatal: true, error: "missing_crdf_detail" };
  }

  const { crdfLabsApiKey } = await readConfig();
  if (!crdfLabsApiKey) {
    return { ok: false, fatal: true, error: "missing_crdf_api_key" };
  }

  const now = new Date();
  const waitMs = nextCrdfSlotWaitMs(now.getTime());
  if (waitMs > 0) {
    return {
      ok: true,
      deferred: true,
      retryAfterMs: waitMs + 1000,
    };
  }

  noteCrdfRequest(now.getTime());

  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const combined =
    signal == null ? timeout : AbortSignal.any([signal, timeout]);
  const url = `${CRDF_V2_SUBMISSIONS_URL}/${encodeURIComponent(detail.submission_ref)}`;

  const response = await fetch(url, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${crdfLabsApiKey}`,
      Accept: "application/json",
    },
    signal: combined,
  });

  const text = await response.text();
  let envelope: CrdfApiEnvelope<CrdfSubmissionStatusData> | null = null;
  try {
    envelope = JSON.parse(text) as CrdfApiEnvelope<CrdfSubmissionStatusData>;
  } catch {
    envelope = null;
  }

  const retryAfterHeader = parseRetryAfterMs(response.headers.get("retry-after"));

  if (response.status === 401 || envelope?.error_code === "InvalidToken") {
    return {
      ok: false,
      fatal: true,
      error: envelope?.error_code ?? `http_${response.status}`,
    };
  }

  if (
    response.status === 404 ||
    envelope?.error_code === "InvalidSubmitReference"
  ) {
    return {
      ok: false,
      notFound: true,
      error: envelope?.error_code ?? "submission_not_found",
    };
  }

  if (response.status === 429 || response.status === 503) {
    const cooldownMs =
      retryAfterHeader ??
      defaultCrdfCooldownMs(response.status, envelope?.error_code);
    noteCrdfCooldown(cooldownMs);
    return {
      ok: false,
      retryAfterMs: cooldownMs,
      error: envelope?.error_code ?? `http_${response.status}`,
    };
  }

  if (!response.ok) {
    return {
      ok: false,
      error: envelope?.error_code ?? `http_${response.status}`,
      retryAfterMs: retryAfterHeader,
    };
  }

  if (envelope == null || envelope.error === true || envelope.data == null) {
    return {
      ok: false,
      error: envelope?.error_code ?? envelope?.message ?? "invalid_crdf_response",
    };
  }

  const data = envelope.data;
  const observedAt = new Date();
  const submissionState = normalizeCrdfSubmissionState(data.state);
  const entry = findCrdfUrlEntry(data.urls_arr, followup.url);
  const urlState =
    typeof entry?.state === "string" && entry.state.trim().length > 0
      ? entry.state.trim().toLowerCase()
      : detail.url_state;
  const verdict =
    typeof entry?.verdict === "string" && entry.verdict.trim().length > 0
      ? entry.verdict.trim().toLowerCase()
      : detail.verdict;
  const addedToDatabase =
    detail.added_to_database || isUrlAddedByCrdf(data.urls_added, followup.url);
  const providerSubmittedAt =
    data.timestamp != null && Number.isFinite(data.timestamp)
      ? new Date(data.timestamp * 1000)
      : asDate(detail.provider_submitted_at);

  const flagged =
    verdict === "malicious" ||
    verdict === "suspicious" ||
    urlState === "accepted" ||
    addedToDatabase;
  const firstFlaggedAt =
    asDate(detail.first_flagged_at) ?? (flagged ? observedAt : null);

  const isTerminal =
    (urlState != null && ["accepted", "rejected", "error"].includes(urlState)) ||
    submissionState === "end";
  const completedAt =
    asDate(detail.completed_at) ?? (isTerminal ? observedAt : null);

  await updateCrdfDetail(followup.id, {
    reportUrl: data.report_url ?? detail.report_url,
    submissionState,
    urlState,
    verdict,
    addedToDatabase,
    urlsAccepted: data.urls_accepted ?? detail.urls_accepted,
    urlsRejected: data.urls_rejected ?? detail.urls_rejected,
    urlsError: data.urls_error ?? detail.urls_error,
    urlsTotal: data.urls_total ?? detail.urls_total,
    providerSubmittedAt,
    firstFlaggedAt,
    completedAt,
    lastPayload: data,
  });

  const parentState = verdict ?? urlState ?? submissionState;
  await updateParentFollowupState(
    followup.id,
    parentState,
    observedAt,
    firstFlaggedAt
  );

  if (detail.submission_state !== submissionState && submissionState != null) {
    await recordFollowupEvent({
      followupId: followup.id,
      channel: "crdf",
      eventType: "submission_state",
      fromValue: detail.submission_state,
      toValue: submissionState,
      occurredAt: null,
      observedAt,
      dedupeKey: `submission_state:${detail.submission_state ?? "null"}:${submissionState}:${observedAt.getTime()}`,
    });
  }

  if (detail.url_state !== urlState && urlState != null) {
    await recordFollowupEvent({
      followupId: followup.id,
      channel: "crdf",
      eventType: "url_state",
      fromValue: detail.url_state,
      toValue: urlState,
      occurredAt: null,
      observedAt,
      dedupeKey: `url_state:${detail.url_state ?? "null"}:${urlState}:${observedAt.getTime()}`,
    });
  }

  if (detail.verdict !== verdict && verdict != null) {
    await recordFollowupEvent({
      followupId: followup.id,
      channel: "crdf",
      eventType: "verdict",
      fromValue: detail.verdict,
      toValue: verdict,
      occurredAt: null,
      observedAt,
      dedupeKey: `verdict:${detail.verdict ?? "null"}:${verdict}:${observedAt.getTime()}`,
      details: { addedToDatabase, urlState },
    });
  }

  return { ok: true, completed: isTerminal };
}
