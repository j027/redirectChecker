import pool from "../dbPool.js";
import {
  nextNetcraftCheckDelayMs,
  pollNetcraftFollowup,
  type NetcraftPollResult,
  type ReportFollowupRow,
} from "./netcraftFollowupService.js";
import {
  nextWebRiskCheckDelayMs,
  pollWebRiskFollowup,
  type WebRiskPollResult,
} from "./webRiskFollowupService.js";

const DEFAULT_BACKFILL_DAYS = 7;
const DUE_BATCH_SIZE = 25;
const POLL_CONCURRENCY = 3;

interface DueFollowupRow extends ReportFollowupRow {
  status: string;
}

/**
 * Creates follow-up rows for recent Netcraft reports that predate deployment.
 * Historical evidence is linked when the report metadata already contains a
 * screenshot reference. Older reports can be imported explicitly later.
 */
export async function backfillNetcraftFollowups(
  lookbackDays: number = DEFAULT_BACKFILL_DAYS
): Promise<number> {
  try {
    const parentResult = await pool.query(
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
                now() + (random() * interval '10 minutes')
         FROM report_submissions rs
         WHERE rs.channel = 'netcraft'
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
       INSERT INTO netcraft_report_followups (followup_id, submission_uuid)
       SELECT inserted.id, rs.external_id
       FROM inserted
       JOIN report_submissions rs ON rs.id = inserted.report_submission_id
       ON CONFLICT (submission_uuid) DO NOTHING`,
      [lookbackDays]
    );

    await pool.query(
      `INSERT INTO netcraft_report_followups (followup_id, submission_uuid)
       SELECT f.id, rs.external_id
       FROM report_followups f
       JOIN report_submissions rs ON rs.id = f.report_submission_id
       LEFT JOIN netcraft_report_followups n ON n.followup_id = f.id
       WHERE f.channel = 'netcraft'
         AND rs.external_id IS NOT NULL
         AND n.followup_id IS NULL
       ON CONFLICT (submission_uuid) DO NOTHING`
    );

    await pool.query(
      `INSERT INTO report_evidence
         (report_submission_id, kind, sha256, path, mime_type, bytes,
          captured_at, metadata)
       SELECT rs.id,
              'screenshot',
              rs.metadata ->> 'screenshot_sha256',
              rs.metadata ->> 'screenshot_path',
              'image/png',
              (rs.metadata ->> 'screenshot_bytes')::bigint,
              COALESCE(
                (rs.metadata ->> 'screenshot_captured_at')::timestamptz,
                rs.completed_at,
                rs.submitted_at
              ),
              jsonb_build_object('url', rs.url, 'source_url', rs.source_url)
       FROM report_submissions rs
       WHERE rs.channel = 'netcraft'
         AND rs.metadata ? 'screenshot_path'
         AND rs.metadata ? 'screenshot_sha256'
         AND rs.submitted_at > now() - make_interval(days => $1::int)
       ON CONFLICT (report_submission_id, kind) DO NOTHING`,
      [lookbackDays]
    );

    return parentResult.rowCount ?? 0;
  } catch (error) {
    console.error(`Failed to backfill Netcraft follow-ups: ${error}`);
    return 0;
  }
}

type FollowupPollResult = NetcraftPollResult | WebRiskPollResult;

/**
 * Backfills Web Risk submissions. Recent reports get the full 48-hour window;
 * older reports get a one-shot check so we can still record their operation
 * state without keeping them active indefinitely.
 */
export async function backfillWebRiskFollowups(
  lookbackDays: number = DEFAULT_BACKFILL_DAYS
): Promise<number> {
  try {
    const parentResult = await pool.query(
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
                GREATEST(
                  COALESCE(rs.completed_at, rs.submitted_at) + interval '48 hours',
                  now() + interval '1 hour'
                ),
                now() + (random() * interval '5 minutes')
         FROM report_submissions rs
         WHERE rs.channel = 'web_risk'
           AND rs.status = 'submitted'
           AND rs.external_id IS NOT NULL
           AND COALESCE(rs.completed_at, rs.submitted_at)
               > now() - make_interval(days => $1::int)
           AND NOT EXISTS (
             SELECT 1 FROM report_followups f
             WHERE f.report_submission_id = rs.id
           )
         ON CONFLICT (report_submission_id) DO NOTHING
         RETURNING id, report_submission_id
       )
       INSERT INTO webrisk_report_followups (followup_id, operation_name)
       SELECT inserted.id, rs.external_id
       FROM inserted
       JOIN report_submissions rs ON rs.id = inserted.report_submission_id
       ON CONFLICT (operation_name) DO NOTHING`,
      [lookbackDays]
    );

    await pool.query(
      `INSERT INTO webrisk_report_followups (followup_id, operation_name)
       SELECT f.id, rs.external_id
       FROM report_followups f
       JOIN report_submissions rs ON rs.id = f.report_submission_id
       LEFT JOIN webrisk_report_followups w ON w.followup_id = f.id
       WHERE f.channel = 'web_risk'
         AND rs.external_id IS NOT NULL
         AND w.followup_id IS NULL
       ON CONFLICT (operation_name) DO NOTHING`
    );

    return parentResult.rowCount ?? 0;
  } catch (error) {
    console.error(`Failed to backfill Web Risk follow-ups: ${error}`);
    return 0;
  }
}

function computeNextCheckAt(
  row: DueFollowupRow,
  now: Date,
  result: FollowupPollResult
): Date {
  const errors = row.consecutive_errors + (result.ok ? 0 : 1);
  const baseDelay =
    row.channel === "web_risk"
      ? nextWebRiskCheckDelayMs(row.reported_at, now, errors)
      : nextNetcraftCheckDelayMs(row.reported_at, now, errors);
  const delay = Math.max(baseDelay, result.retryAfterMs ?? 0);
  const next = new Date(now.getTime() + delay);
  return next > row.expires_at ? row.expires_at : next;
}

function computeStatus(
  row: DueFollowupRow,
  now: Date,
  result: FollowupPollResult
): string {
  if (result.archived === true) {
    return "archived";
  }
  if (result.fatal === true) {
    return "failed";
  }
  if (now >= row.expires_at) {
    return "expired";
  }
  if (
    result.notFound === true &&
    now.getTime() - row.reported_at.getTime() > 60 * 60 * 1000
  ) {
    return "not_found";
  }
  return "active";
}

async function updateFollowupAfterPoll(
  row: DueFollowupRow,
  result: FollowupPollResult,
  now: Date
): Promise<void> {
  const status = computeStatus(row, now, result);
  const nextCheckAt =
    status === "active" ? computeNextCheckAt(row, now, result) : row.expires_at;

  await pool.query(
    `UPDATE report_followups
     SET check_count = check_count + 1,
         first_checked_at = COALESCE(first_checked_at, now()),
         last_checked_at = now(),
         last_success_at = CASE WHEN $2 THEN now() ELSE last_success_at END,
         consecutive_errors = CASE
           WHEN $2 THEN 0
           ELSE consecutive_errors + 1
         END,
         last_error = $3,
         next_check_at = $4,
         status = $5,
         updated_at = now()
     WHERE id = $1`,
    [
      row.id,
      result.ok,
      result.error ?? null,
      nextCheckAt,
      status,
    ]
  );
}

async function pollOne(followup: DueFollowupRow): Promise<void> {
  const now = new Date();
  if (now >= followup.expires_at) {
    await pool.query(
      `UPDATE report_followups
       SET status = 'expired', updated_at = now()
       WHERE id = $1`,
      [followup.id]
    );
    return;
  }

  let result: FollowupPollResult;
  try {
    if (followup.channel === "netcraft") {
      result = await pollNetcraftFollowup(followup);
    } else if (followup.channel === "web_risk") {
      result = await pollWebRiskFollowup(followup);
    } else {
      result = {
        ok: false,
        fatal: true,
        error: `unsupported_followup_channel:${followup.channel}`,
      };
    }
  } catch (error) {
    result = {
      ok: false,
      error: error instanceof Error ? error.message : String(error),
    };
  }

  try {
    await updateFollowupAfterPoll(followup, result, new Date());
  } catch (error) {
    console.error(`Failed to update follow-up ${followup.id}: ${error}`);
  }
}

/**
 * Polls one batch of due follow-ups. The scheduler calls this every minute and
 * schedules the next tick only after the batch completes.
 */
export async function pollDueReportFollowups(): Promise<number> {
  const due = await pool.query<DueFollowupRow>(
    `SELECT id, report_submission_id, channel, origin, url, status,
            reported_at, expires_at, next_check_at, check_count,
            consecutive_errors
     FROM report_followups
     WHERE status = 'active'
       AND next_check_at <= now()
     ORDER BY next_check_at
     LIMIT $1`,
    [DUE_BATCH_SIZE]
  );

  const rows = due.rows;
  for (let index = 0; index < rows.length; index += POLL_CONCURRENCY) {
    const batch = rows.slice(index, index + POLL_CONCURRENCY);
    await Promise.allSettled(batch.map((row) => pollOne(row)));
  }

  return rows.length;
}
