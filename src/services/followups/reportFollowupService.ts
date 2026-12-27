import pool from "../../dbPool.js";
import type {
  FollowupPollResult,
  ReportFollowupRow,
} from "./followupHelpers.js";
import {
  finalizeExpiredNetcraftFollowup,
  nextNetcraftCheckDelayMs,
  pollNetcraftFollowup,
} from "./netcraftFollowupService.js";
import {
  nextWebRiskCheckDelayMs,
  pollWebRiskFollowup,
} from "./webRiskFollowupService.js";
import {
  backfillCrdfFollowups,
  nextCrdfCheckDelayMs,
  pollCrdfFollowup,
} from "./crdfFollowupService.js";
import {
  backfillScannerFollowups,
  nextScannerCheckDelayMs,
  pollCloudflareScannerFollowup,
  pollUrlscanFollowup,
} from "./scannerFollowupService.js";

const DEFAULT_BACKFILL_DAYS = 7;
const PER_CHANNEL_BATCH_SIZE = 10;
const DUE_BATCH_SIZE = 40;
const POLL_CONCURRENCY = 3;

interface DueFollowupRow extends ReportFollowupRow {
  status: string;
}

export interface FollowupChannelAdapter {
  channel: string;
  poll(
    followup: ReportFollowupRow,
    signal?: AbortSignal
  ): Promise<FollowupPollResult>;
  nextDelayMs(reportedAt: Date, now: Date, consecutiveErrors: number): number;
  backfill(lookbackDays: number): Promise<number>;
  finalizeExpired?(followup: ReportFollowupRow): Promise<void>;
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

const ADAPTERS: Record<string, FollowupChannelAdapter> = {
  netcraft: {
    channel: "netcraft",
    poll: (followup, signal) => pollNetcraftFollowup(followup, signal),
    nextDelayMs: nextNetcraftCheckDelayMs,
    backfill: backfillNetcraftFollowups,
    finalizeExpired: finalizeExpiredNetcraftFollowup,
  },
  web_risk: {
    channel: "web_risk",
    poll: (followup) => pollWebRiskFollowup(followup),
    nextDelayMs: nextWebRiskCheckDelayMs,
    backfill: backfillWebRiskFollowups,
  },
  crdf: {
    channel: "crdf",
    poll: (followup, signal) => pollCrdfFollowup(followup, signal),
    nextDelayMs: nextCrdfCheckDelayMs,
    backfill: backfillCrdfFollowups,
  },
  urlscan: {
    channel: "urlscan",
    poll: (followup, signal) => pollUrlscanFollowup(followup, signal),
    nextDelayMs: nextScannerCheckDelayMs,
    backfill: (days) => backfillScannerFollowups("urlscan", days),
  },
  cloudflare_urlscan: {
    channel: "cloudflare_urlscan",
    poll: (followup, signal) => pollCloudflareScannerFollowup(followup, signal),
    nextDelayMs: nextScannerCheckDelayMs,
    backfill: (days) => backfillScannerFollowups("cloudflare_urlscan", days),
  },
};

export function getFollowupAdapter(
  channel: string
): FollowupChannelAdapter | null {
  return ADAPTERS[channel] ?? null;
}

export async function backfillAllReportFollowups(
  lookbackDays: number = DEFAULT_BACKFILL_DAYS
): Promise<Record<string, number>> {
  const counts: Record<string, number> = {};
  for (const adapter of Object.values(ADAPTERS)) {
    counts[adapter.channel] = await adapter.backfill(lookbackDays);
  }
  return counts;
}

export function computeFollowupNextCheckAt(
  row: Pick<ReportFollowupRow, "channel" | "reported_at" | "expires_at" | "consecutive_errors">,
  now: Date,
  result: FollowupPollResult
): Date {
  if (result.deferred === true) {
    const delay = Math.max(1_000, result.retryAfterMs ?? 60_000);
    const next = new Date(now.getTime() + delay);
    return next > row.expires_at ? row.expires_at : next;
  }

  const errors = row.consecutive_errors + (result.ok ? 0 : 1);
  const adapter = getFollowupAdapter(row.channel);
  let baseDelay: number;
  if (result.nextDelayMs != null) {
    const backoff = errors > 0 ? 2 ** Math.min(errors, 4) : 1;
    baseDelay = Math.min(result.nextDelayMs * backoff, 60 * 60 * 1000);
  } else {
    baseDelay =
      adapter != null
        ? adapter.nextDelayMs(row.reported_at, now, errors)
        : nextNetcraftCheckDelayMs(row.reported_at, now, errors);
  }
  const delay = Math.max(baseDelay, result.retryAfterMs ?? 0);
  const next = new Date(now.getTime() + delay);
  return next > row.expires_at ? row.expires_at : next;
}

export function computeFollowupStatus(
  row: Pick<ReportFollowupRow, "reported_at" | "expires_at">,
  now: Date,
  result: FollowupPollResult
): string {
  if (result.completed === true) {
    return "completed";
  }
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
  if (result.deferred === true) {
    const status = now >= row.expires_at ? "expired" : "active";
    const nextCheckAt =
      status === "active"
        ? computeFollowupNextCheckAt(row, now, result)
        : row.expires_at;
    await pool.query(
      `UPDATE report_followups
       SET next_check_at = $2,
           status = $3,
           updated_at = now()
       WHERE id = $1`,
      [row.id, nextCheckAt, status]
    );
    return;
  }

  const status = computeFollowupStatus(row, now, result);
  const nextCheckAt =
    status === "active"
      ? computeFollowupNextCheckAt(row, now, result)
      : row.expires_at;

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
  const adapter = getFollowupAdapter(followup.channel);
  if (now >= followup.expires_at) {
    if (adapter?.finalizeExpired != null) {
      try {
        await adapter.finalizeExpired(followup);
      } catch (error) {
        console.error(
          `Failed to finalize expired follow-up ${followup.id}: ${error}`
        );
      }
    }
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
    if (adapter != null) {
      result = await adapter.poll(followup);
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
 * Polls one fair batch of due follow-ups across all channels. The scheduler
 * calls this every minute and schedules the next tick only after the batch
 * completes.
 */
export async function pollDueReportFollowups(): Promise<number> {
  const due = await pool.query<DueFollowupRow>(
    `WITH ranked AS (
       SELECT id, report_submission_id, channel, origin, url, status,
              reported_at, expires_at, next_check_at, check_count,
              consecutive_errors,
              ROW_NUMBER() OVER (
                PARTITION BY channel
                ORDER BY next_check_at
              ) AS channel_rank
       FROM report_followups
       WHERE status = 'active'
         AND next_check_at <= now()
     )
     SELECT id, report_submission_id, channel, origin, url, status,
            reported_at, expires_at, next_check_at, check_count,
            consecutive_errors
     FROM ranked
     WHERE channel_rank <= $1
     ORDER BY next_check_at
     LIMIT $2`,
    [PER_CHANNEL_BATCH_SIZE, DUE_BATCH_SIZE]
  );

  const rows = due.rows;
  for (let index = 0; index < rows.length; index += POLL_CONCURRENCY) {
    const batch = rows.slice(index, index + POLL_CONCURRENCY);
    await Promise.allSettled(batch.map((row) => pollOne(row)));
  }

  return rows.length;
}
