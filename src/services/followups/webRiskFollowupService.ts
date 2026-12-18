import pool from "../../dbPool.js";
import { getWebRiskClient } from "../reporting/webRiskClientService.js";

const WEBRISK_WINDOW_HOURS = 48;

const STATE_NAMES: Record<number, string> = {
  0: "STATE_UNSPECIFIED",
  1: "RUNNING",
  2: "SUCCEEDED",
  3: "CANCELLED",
  4: "FAILED",
  5: "CLOSED",
};

const THREAT_NAMES: Record<number, string> = {
  0: "THREAT_TYPE_UNSPECIFIED",
  1: "MALWARE",
  2: "SOCIAL_ENGINEERING",
  3: "UNWANTED_SOFTWARE",
  4: "SOCIAL_ENGINEERING_EXTENDED_COVERAGE",
};

const CLOSED_REASON_NAMES: Record<number, string> = {
  0: "CLOSED_REASON_UNSPECIFIED",
  1: "NO_THREAT_DETECTED",
  2: "HOST_UNRESOLVABLE",
  3: "CONTENT_UNREACHABLE",
};

export interface WebRiskFollowupRow {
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

export interface WebRiskPollResult {
  ok: boolean;
  archived?: boolean;
  notFound?: boolean;
  fatal?: boolean;
  retryAfterMs?: number;
  error?: string;
}

interface WebRiskDetailRow {
  followup_id: number;
  operation_name: string;
  operation_state: string | null;
  operation_done: boolean;
  operation_create_time: Date | null;
  operation_update_time: Date | null;
  operation_completed_at: Date | null;
  operation_result: unknown;
  operation_metadata: unknown;
  operation_threat_types: string[];
  listed_at: Date | null;
  closed_at: Date | null;
  closed_reason: string | null;
  safe_browsing_flagged_at: Date | null;
  safe_browsing_checked_at: Date | null;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function normalizeState(value: unknown): string | null {
  if (typeof value === "string" && value.length > 0) {
    return value.toUpperCase();
  }
  if (typeof value === "number") {
    return STATE_NAMES[value] ?? null;
  }
  return null;
}

function mapThreatTypes(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }

  return value
    .map((entry) => {
      if (typeof entry === "number") {
        return THREAT_NAMES[entry] ?? null;
      }
      if (typeof entry === "string" && entry.length > 0) {
        return entry.toUpperCase();
      }
      return null;
    })
    .filter((entry): entry is string => entry != null);
}

function normalizeClosedReason(value: unknown): string | null {
  if (typeof value === "string" && value.length > 0) {
    return value.toUpperCase();
  }
  if (typeof value === "number") {
    return CLOSED_REASON_NAMES[value] ?? null;
  }
  return null;
}

export function timestampToDate(value: unknown): Date | null {
  if (value == null) {
    return null;
  }
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value;
  }
  if (typeof value === "string") {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? null : date;
  }
  if (typeof value === "object") {
    const record = value as { seconds?: string | number; nanos?: number };
    if (record.seconds != null) {
      const seconds = Number(record.seconds);
      if (Number.isFinite(seconds)) {
        return new Date(seconds * 1000 + Math.floor((record.nanos ?? 0) / 1e6));
      }
    }
  }
  return null;
}

function minDate(left: Date | null, right: Date | null): Date | null {
  if (left == null) return right;
  if (right == null) return left;
  return left < right ? left : right;
}

export function nextWebRiskCheckDelayMs(
  reportedAt: Date,
  now: Date,
  consecutiveErrors: number
): number {
  const ageMs = Math.max(0, now.getTime() - reportedAt.getTime());
  let delayMs: number;

  if (ageMs < 15 * 60 * 1000) {
    delayMs = 60 * 1000;
  } else if (ageMs < 2 * 60 * 60 * 1000) {
    delayMs = 5 * 60 * 1000;
  } else if (ageMs < 12 * 60 * 60 * 1000) {
    delayMs = 15 * 60 * 1000;
  } else {
    delayMs = 60 * 60 * 1000;
  }

  if (consecutiveErrors > 0) {
    delayMs = Math.min(
      delayMs * 2 ** Math.min(consecutiveErrors, 4),
      60 * 60 * 1000
    );
  }

  return delayMs;
}

async function loadWebRiskDetail(
  followupId: number
): Promise<WebRiskDetailRow | null> {
  const result = await pool.query<WebRiskDetailRow>(
    `SELECT * FROM webrisk_report_followups WHERE followup_id = $1`,
    [followupId]
  );
  return result.rows[0] ?? null;
}

async function getSafeBrowsingFlag(
  reportSubmissionId: number
): Promise<Date | null> {
  const result = await pool.query<{ safebrowsing_flagged_at: Date | null }>(
    `SELECT ts.safebrowsing_flagged_at
     FROM report_submissions rs
     JOIN takedown_status ts
       ON ts.redirect_destination_id = rs.redirect_destination_id
     WHERE rs.id = $1`,
    [reportSubmissionId]
  );
  return result.rows[0]?.safebrowsing_flagged_at ?? null;
}

async function recordWebRiskEvent(params: {
  followupId: number;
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
       VALUES ($1, 'web_risk', $2, $3, $4, $5, $6, $7, $8)
       ON CONFLICT (followup_id, dedupe_key) DO NOTHING`,
      [
        params.followupId,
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
      `Failed to record Web Risk event for ${params.followupId}: ${error}`
    );
  }
}

export async function createWebRiskFollowup(input: {
  reportSubmissionId: number;
  operationName: string;
  url: string;
}): Promise<number | null> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const existing = await client.query<{ followup_id: number }>(
      `SELECT followup_id FROM webrisk_report_followups WHERE operation_name = $1`,
      [input.operationName]
    );
    if (existing.rows[0] != null) {
      await client.query("COMMIT");
      return Number(existing.rows[0].followup_id);
    }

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
              COALESCE(completed_at, submitted_at) + interval '48 hours',
              now() + interval '1 minute'
       FROM report_submissions
       WHERE id = $1
       ON CONFLICT (report_submission_id) DO NOTHING
       RETURNING id`,
      [input.reportSubmissionId]
    );

    let followupId = parent.rows[0]?.id;
    if (followupId == null) {
      const existingParent = await client.query<{ id: number }>(
        `SELECT id FROM report_followups WHERE report_submission_id = $1`,
        [input.reportSubmissionId]
      );
      followupId = existingParent.rows[0]?.id;
    }

    if (followupId == null) {
      await client.query("ROLLBACK");
      console.error(
        `Could not create Web Risk follow-up for submission ${input.reportSubmissionId}`
      );
      return null;
    }

    await client.query(
      `INSERT INTO webrisk_report_followups (followup_id, operation_name)
       VALUES ($1, $2)
       ON CONFLICT (operation_name) DO NOTHING`,
      [followupId, input.operationName]
    );

    await client.query("COMMIT");
    return Number(followupId);
  } catch (error) {
    await client.query("ROLLBACK");
    console.error(
      `Failed to create Web Risk follow-up for ${input.operationName}: ${error}`
    );
    return null;
  } finally {
    client.release();
  }
}

async function updateWebRiskDetail(
  followupId: number,
  detail: {
    operationState: string | null;
    operationDone: boolean;
    operationCreateTime: Date | null;
    operationUpdateTime: Date | null;
    operationCompletedAt: Date | null;
    operationResult: unknown;
    operationMetadata: unknown;
    operationThreatTypes: string[];
    listedAt: Date | null;
    closedAt: Date | null;
    closedReason: string | null;
    safeBrowsingFlaggedAt: Date | null;
  }
): Promise<void> {
  await pool.query(
    `UPDATE webrisk_report_followups
     SET operation_state = $2,
         operation_done = $3,
         operation_create_time = COALESCE(operation_create_time, $4),
         operation_update_time = $5,
         operation_completed_at = COALESCE(operation_completed_at, $6),
         operation_result = $7,
         operation_metadata = $8,
         operation_threat_types = $9,
         listed_at = COALESCE(listed_at, $10),
         closed_at = COALESCE(closed_at, $11),
         closed_reason = COALESCE($12, closed_reason),
         safe_browsing_flagged_at = COALESCE(safe_browsing_flagged_at, $13),
         safe_browsing_checked_at = now()
     WHERE followup_id = $1`,
    [
      followupId,
      detail.operationState,
      detail.operationDone,
      detail.operationCreateTime,
      detail.operationUpdateTime,
      detail.operationCompletedAt,
      detail.operationResult == null
        ? null
        : JSON.stringify(detail.operationResult),
      detail.operationMetadata == null
        ? null
        : JSON.stringify(detail.operationMetadata),
      detail.operationThreatTypes,
      detail.listedAt,
      detail.closedAt,
      detail.closedReason,
      detail.safeBrowsingFlaggedAt,
    ]
  );
}

async function updateParentState(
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

function errorCode(error: unknown): number | null {
  if (
    error != null &&
    typeof error === "object" &&
    "code" in error &&
    typeof (error as { code?: unknown }).code === "number"
  ) {
    return (error as { code: number }).code;
  }
  return null;
}

export async function pollWebRiskFollowup(
  followup: WebRiskFollowupRow
): Promise<WebRiskPollResult> {
  const detail = await loadWebRiskDetail(followup.id);
  if (detail == null) {
    return { ok: false, fatal: true, error: "missing_webrisk_detail" };
  }

  const client = getWebRiskClient();
  if (client == null) {
    return { ok: false, fatal: true, error: "webrisk_client_unavailable" };
  }

  const observedAt = new Date();
  let operation: Awaited<ReturnType<typeof client.checkSubmitUriProgress>>;
  try {
    operation = await client.checkSubmitUriProgress(detail.operation_name);
  } catch (error) {
    const code = errorCode(error);
    const message = error instanceof Error ? error.message : String(error);
    if (code === 5) {
      return { ok: false, notFound: true, error: `operation_not_found: ${message}` };
    }
    if (code === 7 || code === 16) {
      return { ok: false, fatal: true, error: `auth_error: ${message}` };
    }
    if (code === 8) {
      return {
        ok: false,
        retryAfterMs: 5 * 60 * 1000,
        error: `resource_exhausted: ${message}`,
      };
    }
    return { ok: false, error: message };
  }

  const metadata = asRecord(operation.metadata);
  const result = asRecord(operation.result);
  const operationState = normalizeState(metadata.state);
  const operationDone = operation.done === true;
  const operationCreateTime = timestampToDate(metadata.createTime);
  const operationUpdateTime = timestampToDate(metadata.updateTime);
  const operationThreatTypes = mapThreatTypes(result.threatTypes);
  const closedReason = normalizeClosedReason(metadata.closedReason);
  const terminal =
    operationState != null &&
    ["SUCCEEDED", "CLOSED", "FAILED", "CANCELLED"].includes(operationState);
  const operationCompletedAt = terminal
    ? operationUpdateTime ?? observedAt
    : null;
  const listedAt =
    operationState === "SUCCEEDED"
      ? operationUpdateTime ?? observedAt
      : null;
  const closedAt =
    operationState === "CLOSED"
      ? operationUpdateTime ?? observedAt
      : null;
  const safeBrowsingFlaggedAt = await getSafeBrowsingFlag(
    followup.report_submission_id
  );

  const resultPayload = {
    uri: typeof result.uri === "string" ? result.uri : followup.url,
    threatTypes: operationThreatTypes,
  };
  const metadataPayload = {
    state: operationState,
    createTime: operationCreateTime?.toISOString() ?? null,
    updateTime: operationUpdateTime?.toISOString() ?? null,
    closedReason,
  };

  await updateWebRiskDetail(followup.id, {
    operationState,
    operationDone,
    operationCreateTime,
    operationUpdateTime,
    operationCompletedAt,
    operationResult: resultPayload,
    operationMetadata: metadataPayload,
    operationThreatTypes,
    listedAt,
    closedAt,
    closedReason,
    safeBrowsingFlaggedAt,
  });

  const mergedListedAt = detail.listed_at ?? listedAt;
  const mergedSafeBrowsingAt =
    detail.safe_browsing_flagged_at ?? safeBrowsingFlaggedAt;
  const firstFlaggedAt = minDate(mergedListedAt, mergedSafeBrowsingAt);

  await updateParentState(
    followup.id,
    operationState,
    operationUpdateTime ?? observedAt,
    firstFlaggedAt
  );

  if (detail.operation_state !== operationState) {
    await recordWebRiskEvent({
      followupId: followup.id,
      eventType: "operation_state",
      fromValue: detail.operation_state,
      toValue: operationState,
      occurredAt: operationUpdateTime,
      observedAt,
      dedupeKey: `operation_state:${detail.operation_state ?? "null"}:${operationState ?? "null"}:${operationUpdateTime?.getTime() ?? observedAt.getTime()}`,
    });
  }

  const previousThreats = Array.isArray(detail.operation_threat_types)
    ? detail.operation_threat_types
    : [];
  if (
    previousThreats.slice().sort().join(",") !==
    operationThreatTypes.slice().sort().join(",")
  ) {
    await recordWebRiskEvent({
      followupId: followup.id,
      eventType: "webrisk_threats",
      fromValue: previousThreats.join(",") || null,
      toValue: operationThreatTypes.join(",") || null,
      occurredAt: operationUpdateTime,
      observedAt,
      dedupeKey: `webrisk_threats:${previousThreats.join(",")}:${operationThreatTypes.join(",")}`,
      details: { threatTypes: operationThreatTypes },
    });
  }

  if (
    safeBrowsingFlaggedAt != null &&
    detail.safe_browsing_flagged_at == null
  ) {
    await recordWebRiskEvent({
      followupId: followup.id,
      eventType: "safe_browsing_flag",
      fromValue: null,
      toValue: safeBrowsingFlaggedAt.toISOString(),
      occurredAt: safeBrowsingFlaggedAt,
      observedAt,
      dedupeKey: `safe_browsing_flag:${safeBrowsingFlaggedAt.toISOString()}`,
    });
  }

  if (operationState === "FAILED" || operationState === "CANCELLED") {
    return { ok: false, fatal: true, error: `operation_${operationState.toLowerCase()}` };
  }

  return { ok: true };
}

export function webRiskWindowHours(): number {
  return WEBRISK_WINDOW_HOURS;
}
