import type { PoolClient } from "pg";
import pool from "../../dbPool.js";

export interface ReportFollowupRow {
  id: number;
  report_submission_id: number;
  channel: string;
  origin: string;
  url: string;
  status: string;
  reported_at: Date;
  expires_at: Date;
  next_check_at: Date;
  check_count: number;
  consecutive_errors: number;
}

export interface FollowupPollResult {
  ok: boolean;
  /** Terminal outcome reached (provider finished processing this submission). */
  completed?: boolean;
  /** Rate limiter slot busy; reschedule next_check_at without counting an error or poll. */
  deferred?: boolean;
  archived?: boolean;
  notFound?: boolean;
  fatal?: boolean;
  retryAfterMs?: number;
  /** Channel-specific base cadence overriding the adapter's normal schedule. */
  nextDelayMs?: number;
  error?: string;
}

export function asDate(value: Date | string | null | undefined): Date | null {
  if (value == null) {
    return null;
  }
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function parseRetryAfterMs(headerValue: string | null | undefined): number | undefined {
  if (!headerValue) {
    return undefined;
  }
  const seconds = Number(headerValue.trim());
  if (Number.isFinite(seconds) && seconds > 0) {
    return Math.ceil(seconds * 1000);
  }
  const dateMs = Date.parse(headerValue);
  if (Number.isFinite(dateMs)) {
    const delta = dateMs - Date.now();
    return delta > 0 ? delta : undefined;
  }
  return undefined;
}

export function normalizeUrlForMatch(value: string): string {
  try {
    const url = new URL(value);
    const path = url.pathname.replace(/\/+$/, "");
    return `${url.protocol}//${url.hostname.toLowerCase()}${path}${url.search}`;
  } catch {
    return value.trim().toLowerCase();
  }
}

export function sameHostname(left: string, right: string): boolean {
  try {
    return new URL(left).hostname.toLowerCase() === new URL(right).hostname.toLowerCase();
  } catch {
    return false;
  }
}

/**
 * Inserts (or fetches existing) parent report_followups row for a report_submissions id.
 */
export async function createParentFollowup(
  client: PoolClient,
  input: {
    reportSubmissionId: number;
    windowInterval: string;
    initialDelayInterval: string;
  }
): Promise<number | null> {
  const parent = await client.query<{ id: number }>(
    `INSERT INTO report_followups
       (report_submission_id, channel, origin, url, reported_at,
        expires_at, next_check_at)
     SELECT id,
            channel,
            CASE
              WHEN redirect_destination_id IS NOT NULL THEN 'redirect_checker'
              WHEN ad_id IS NOT NULL THEN 'hunter'
              ELSE 'other'
            END,
            url,
            COALESCE(completed_at, submitted_at),
            COALESCE(completed_at, submitted_at) + $2::interval,
            now() + $3::interval
     FROM report_submissions
     WHERE id = $1
     ON CONFLICT (report_submission_id) DO NOTHING
     RETURNING id`,
    [input.reportSubmissionId, input.windowInterval, input.initialDelayInterval]
  );

  let followupId = parent.rows[0]?.id;
  if (followupId == null) {
    const existingParent = await client.query<{ id: number }>(
      `SELECT id FROM report_followups WHERE report_submission_id = $1`,
      [input.reportSubmissionId]
    );
    followupId = existingParent.rows[0]?.id;
  }

  return followupId != null ? Number(followupId) : null;
}

export async function updateParentFollowupState(
  followupId: number,
  state: string | null,
  stateAt: Date | null,
  firstFlaggedAt: Date | null
): Promise<void> {
  await pool.query(
    `UPDATE report_followups
     SET last_state = $2,
         last_state_at = $3,
         first_flagged_at = COALESCE(first_flagged_at, $4),
         updated_at = now()
     WHERE id = $1`,
    [followupId, state, stateAt, firstFlaggedAt]
  );
}

export async function recordFollowupEvent(params: {
  followupId: number;
  channel: string;
  eventType: string;
  fromValue: string | null;
  toValue: string | null;
  occurredAt: Date | null;
  observedAt: Date;
  dedupeKey: string;
  details?: Record<string, unknown>;
}): Promise<void> {
  try {
    await pool.query(
      `INSERT INTO report_followup_events
         (followup_id, channel, event_type, from_value, to_value,
          occurred_at, observed_at, dedupe_key, details)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       ON CONFLICT (followup_id, dedupe_key) DO NOTHING`,
      [
        params.followupId,
        params.channel,
        params.eventType,
        params.fromValue,
        params.toValue,
        params.occurredAt,
        params.observedAt,
        params.dedupeKey,
        JSON.stringify(params.details ?? {}),
      ]
    );
  } catch (error) {
    console.error(
      `Failed to record follow-up event (${params.channel}) for ${params.followupId}: ${error}`
    );
  }
}
