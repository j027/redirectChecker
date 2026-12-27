import { setTimeout as sleep } from "timers/promises";
import { fetch } from "undici";
import pool from "../../dbPool.js";
import { userAgentService } from "../browser/userAgentService.js";
import {
  finalizeExpiredNetcraftIssues,
  getUnresolvedNetcraftAppealSubmittedAt,
  maybeCreateNetcraftIssueCandidate,
  resolveNetcraftIssueCandidates,
} from "./netcraftIssueService.js";

const NETCRAFT_API_BASE = "https://report.netcraft.com/api/v3";
const REQUEST_TIMEOUT_MS = 15_000;
const REQUEST_SPACING_MS = 750;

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

export interface NetcraftPollResult {
  ok: boolean;
  archived?: boolean;
  notFound?: boolean;
  fatal?: boolean;
  retryAfterMs?: number;
  nextDelayMs?: number;
  error?: string;
}

interface NetcraftTag {
  name?: string;
  display_name?: string;
  description?: string;
  submitter_tag?: number;
  [key: string]: unknown;
}

interface NetcraftClassificationLogEntry {
  date: number;
  from_state: string;
  to_state: string;
  [key: string]: unknown;
}

interface NetcraftSubmissionUrl {
  uuid?: string;
  url: string;
  url_state?: string | null;
  url_takedown_state?: string | null;
  takedown_url_id?: number | string | null;
  takedown_link?: string | null;
  incident_report_url?: string | null;
  url_classification_reason?: string | null;
  tags?: NetcraftTag[];
  classification_log?: NetcraftClassificationLogEntry[];
}

interface NetcraftSubmissionUrlsResponse {
  urls?: NetcraftSubmissionUrl[];
  total_count?: number;
  filtered_count?: number;
}

interface NetcraftSubmissionResponse {
  date?: number;
  state?: string;
  submitter?: { email?: string };
  tags?: NetcraftTag[];
  classification_log?: NetcraftClassificationLogEntry[];
  is_archived?: boolean | number;
  pending?: boolean | number;
}

interface NetcraftApiResponse<T> {
  ok: boolean;
  status: number;
  data: T | null;
  text: string;
  retryAfterMs?: number;
}

interface NetcraftDetailRow {
  followup_id: number;
  submission_uuid: string;
  submitter_email: string | null;
  provider_submitted_at: Date | null;
  submission_state: string | null;
  submission_state_at: Date | null;
  url_state: string | null;
  url_state_at: Date | null;
  first_suspicious_at: Date | null;
  first_malicious_at: Date | null;
  flag_time_source: string | null;
  already_flagged_at: Date | null;
  credited: boolean;
  credited_at: Date | null;
  credit_source: string | null;
  provider_tags: unknown;
  tag_names: string[];
  url_classification_reason: string | null;
  takedown_state: string | null;
  takedown_state_at: Date | null;
  takedown_url_id: string | null;
  takedown_link: string | null;
  incident_report_url: string | null;
  first_takedown_seen_at: Date | null;
  takedown_resolved_at: Date | null;
  takedown_time_source: string | null;
  last_submission_payload: unknown;
  last_url_payload: unknown;
}

export interface NetcraftTiming {
  firstSuspiciousAt: Date | null;
  firstMaliciousAt: Date | null;
  alreadyFlaggedAt: Date | null;
  flagTimeSource: "provider_log" | "observed" | null;
}

const requestQueue: Array<() => Promise<void>> = [];
let processingQueue = false;

function enqueueNetcraftRequest<T>(request: () => Promise<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    requestQueue.push(async () => {
      try {
        resolve(await request());
      } catch (error) {
        reject(error);
      }
    });
    void processNetcraftQueue();
  });
}

async function processNetcraftQueue(): Promise<void> {
  if (processingQueue) {
    return;
  }

  processingQueue = true;
  try {
    while (requestQueue.length > 0) {
      const request = requestQueue.shift();
      if (request == null) {
        continue;
      }
      await request();
      if (requestQueue.length > 0) {
        await sleep(REQUEST_SPACING_MS);
      }
    }
  } finally {
    processingQueue = false;
  }
}

async function fetchNetcraftJson<T>(
  url: string,
  signal?: AbortSignal,
): Promise<NetcraftApiResponse<T>> {
  const response = await enqueueNetcraftRequest(async () => {
    const userAgent = await userAgentService.getUserAgent();
    if (userAgent == null) {
      throw new Error("Failed to get user agent");
    }

    const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
    const combined =
      signal == null ? timeout : AbortSignal.any([signal, timeout]);
    const result = await fetch(url, {
      headers: {
        Accept: "application/json",
        "User-Agent": userAgent,
      },
      signal: combined,
    });
    const text = await result.text();
    let data: T | null = null;
    try {
      data = JSON.parse(text) as T;
    } catch {
      data = null;
    }

    const retryAfterSeconds = Number(result.headers.get("retry-after"));
    return {
      ok: result.ok,
      status: result.status,
      data,
      text,
      retryAfterMs:
        Number.isFinite(retryAfterSeconds) && retryAfterSeconds > 0
          ? retryAfterSeconds * 1000
          : undefined,
    };
  });

  return response;
}

export function extractTagNames(tags: NetcraftTag[] | undefined): string[] {
  if (!tags) {
    return [];
  }

  const names = tags
    .map((tag) => (typeof tag.name === "string" ? tag.name.toLowerCase() : ""))
    .filter((name) => name.length > 0);
  return [...new Set(names)];
}

function extractSubmissionTags(payload: unknown): NetcraftTag[] {
  if (
    payload != null &&
    typeof payload === "object" &&
    "tags" in payload &&
    Array.isArray((payload as { tags?: unknown }).tags)
  ) {
    return (payload as { tags: NetcraftTag[] }).tags;
  }
  return [];
}

function mergeNetcraftTags(
  urlTags: NetcraftTag[] | undefined,
  submissionTags: NetcraftTag[] | undefined,
): NetcraftTag[] {
  const merged: NetcraftTag[] = [];
  const seenNames = new Set<string>();

  for (const tag of [...(urlTags ?? []), ...(submissionTags ?? [])]) {
    const normalizedName =
      typeof tag.name === "string" ? tag.name.toLowerCase() : null;
    if (normalizedName != null && normalizedName.length > 0) {
      if (seenNames.has(normalizedName)) {
        continue;
      }
      seenNames.add(normalizedName);
    }
    merged.push(tag);
  }

  return merged;
}

function normalizeUrlForMatch(value: string): string {
  try {
    const url = new URL(value);
    const path = url.pathname.replace(/\/+$/, "");
    return `${url.protocol}//${url.hostname.toLowerCase()}${path}${url.search}`;
  } catch {
    return value.trim().toLowerCase();
  }
}

function sameHostname(left: string, right: string): boolean {
  try {
    return (
      new URL(left).hostname.toLowerCase() ===
      new URL(right).hostname.toLowerCase()
    );
  } catch {
    return false;
  }
}

export function findNetcraftUrlRecord(
  records: NetcraftSubmissionUrl[],
  reportedUrl: string,
): NetcraftSubmissionUrl | null {
  const exact = records.find((record) => record.url === reportedUrl);
  if (exact != null) {
    return exact;
  }

  const normalized = normalizeUrlForMatch(reportedUrl);
  const normalizedMatch = records.find(
    (record) => normalizeUrlForMatch(record.url) === normalized,
  );
  if (normalizedMatch != null) {
    return normalizedMatch;
  }

  const withoutQuery = normalized.split("?")[0];
  const pathMatch = records.find((record) => {
    const candidate = normalizeUrlForMatch(record.url).split("?")[0];
    return candidate === withoutQuery;
  });
  if (pathMatch != null) {
    return pathMatch;
  }

  // Netcraft sometimes canonicalizes a single URL differently. Only use this
  // fallback when there is exactly one record and the hostname still matches.
  if (records.length === 1 && sameHostname(records[0].url, reportedUrl)) {
    return records[0];
  }

  return null;
}

export function deriveNetcraftTiming(
  log: NetcraftClassificationLogEntry[] | undefined,
  reportedAt: Date,
  currentUrlState: string | undefined,
  observedAt: Date,
): NetcraftTiming {
  const entries = (log ?? [])
    .filter((entry) => Number.isFinite(entry.date))
    .slice()
    .sort((left, right) => left.date - right.date);

  let firstSuspiciousAt: Date | null = null;
  let firstMaliciousAt: Date | null = null;
  let source: "provider_log" | "observed" | null = null;

  for (const entry of entries) {
    const state = entry.to_state?.toLowerCase();
    const at = new Date(entry.date * 1000);
    if (state === "suspicious" && firstSuspiciousAt == null) {
      firstSuspiciousAt = at;
      source = "provider_log";
    }
    if (state === "malicious" && firstMaliciousAt == null) {
      firstMaliciousAt = at;
      source = "provider_log";
    }
  }

  if (currentUrlState != null) {
    const state = currentUrlState.toLowerCase();
    if (state === "suspicious" && firstSuspiciousAt == null) {
      firstSuspiciousAt = observedAt;
      source = "observed";
    }
    if (state === "malicious" && firstMaliciousAt == null) {
      firstMaliciousAt = observedAt;
      source = "observed";
    }
  }

  return {
    firstSuspiciousAt,
    firstMaliciousAt,
    alreadyFlaggedAt:
      firstMaliciousAt != null && firstMaliciousAt < reportedAt
        ? firstMaliciousAt
        : null,
    flagTimeSource: source,
  };
}

export function nextNetcraftCheckDelayMs(
  reportedAt: Date,
  now: Date,
  consecutiveErrors: number,
): number {
  const ageMs = Math.max(0, now.getTime() - reportedAt.getTime());
  let delayMs: number;

  if (ageMs < 30 * 60 * 1000) {
    delayMs = 60 * 1000;
  } else if (ageMs < 12 * 60 * 60 * 1000) {
    delayMs = 5 * 60 * 1000;
  } else if (ageMs < 3 * 24 * 60 * 60 * 1000) {
    delayMs = 15 * 60 * 1000;
  } else {
    delayMs = 60 * 60 * 1000;
  }

  if (consecutiveErrors > 0) {
    delayMs = Math.min(
      delayMs * 2 ** Math.min(consecutiveErrors, 4),
      60 * 60 * 1000,
    );
  }

  return delayMs;
}

export function nextNetcraftAppealCheckDelayMs(
  submittedAt: Date,
  now: Date,
  consecutiveErrors: number,
): number {
  const ageMs = Math.max(0, now.getTime() - submittedAt.getTime());
  let delayMs: number;
  if (ageMs < 60 * 60 * 1000) {
    delayMs = 5 * 60 * 1000;
  } else if (ageMs < 24 * 60 * 60 * 1000) {
    delayMs = 15 * 60 * 1000;
  } else {
    delayMs = 60 * 60 * 1000;
  }

  if (consecutiveErrors > 0) {
    delayMs = Math.min(
      delayMs * 2 ** Math.min(consecutiveErrors, 4),
      60 * 60 * 1000,
    );
  }
  return delayMs;
}

function asDate(value: Date | string | null): Date | null {
  if (value == null) {
    return null;
  }
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

async function recordEvent(params: {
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
      ],
    );
  } catch (error) {
    console.error(
      `Failed to record follow-up event for ${params.followupId}: ${error}`,
    );
  }
}

async function loadNetcraftDetail(
  followupId: number,
): Promise<NetcraftDetailRow | null> {
  const result = await pool.query<NetcraftDetailRow>(
    `SELECT * FROM netcraft_report_followups WHERE followup_id = $1`,
    [followupId],
  );
  return result.rows[0] ?? null;
}

async function updateNetcraftDetail(
  followupId: number,
  detail: {
    submitterEmail: string | null;
    providerSubmittedAt: Date | null;
    submissionState: string | null;
    submissionStateAt: Date | null;
    urlState: string | null;
    urlStateAt: Date | null;
    firstSuspiciousAt: Date | null;
    firstMaliciousAt: Date | null;
    flagTimeSource: string | null;
    alreadyFlaggedAt: Date | null;
    credited: boolean;
    creditedAt: Date | null;
    providerTags: unknown;
    tagNames: string[];
    urlClassificationReason: string | null;
    takedownState: string | null;
    takedownStateAt: Date | null;
    takedownUrlId: string | null;
    takedownLink: string | null;
    incidentReportUrl: string | null;
    firstTakedownSeenAt: Date | null;
    takedownResolvedAt: Date | null;
    lastSubmissionPayload: unknown;
    lastUrlPayload: unknown;
  },
): Promise<void> {
  await pool.query(
    `UPDATE netcraft_report_followups
     SET submitter_email = COALESCE($2, submitter_email),
         provider_submitted_at = COALESCE($3, provider_submitted_at),
         submission_state = $4,
         submission_state_at = $5,
         url_state = $6,
         url_state_at = $7,
         first_suspicious_at = COALESCE(first_suspicious_at, $8),
         first_malicious_at = COALESCE(first_malicious_at, $9),
         flag_time_source = COALESCE(flag_time_source, $10),
         already_flagged_at = COALESCE(already_flagged_at, $11),
         credited = credited OR $12,
         credited_at = CASE
           WHEN NOT credited AND $12 THEN $13
           ELSE credited_at
         END,
         credit_source = CASE
           WHEN NOT credited AND $12 THEN 'netcraft_tag'
           ELSE credit_source
         END,
         provider_tags = $14,
         tag_names = $15,
         url_classification_reason = COALESCE($16, url_classification_reason),
         takedown_state = $17,
         takedown_state_at = $18,
         takedown_url_id = COALESCE($19, takedown_url_id),
         takedown_link = COALESCE($20, takedown_link),
         incident_report_url = COALESCE($21, incident_report_url),
         first_takedown_seen_at = COALESCE(first_takedown_seen_at, $22),
         takedown_resolved_at = COALESCE(takedown_resolved_at, $23),
         takedown_time_source = COALESCE(takedown_time_source, 'observed'),
         last_submission_payload = COALESCE($24, last_submission_payload),
         last_url_payload = $25
     WHERE followup_id = $1`,
    [
      followupId,
      detail.submitterEmail,
      detail.providerSubmittedAt,
      detail.submissionState,
      detail.submissionStateAt,
      detail.urlState,
      detail.urlStateAt,
      detail.firstSuspiciousAt,
      detail.firstMaliciousAt,
      detail.flagTimeSource,
      detail.alreadyFlaggedAt,
      detail.credited,
      detail.creditedAt,
      JSON.stringify(detail.providerTags ?? []),
      detail.tagNames,
      detail.urlClassificationReason,
      detail.takedownState,
      detail.takedownStateAt,
      detail.takedownUrlId,
      detail.takedownLink,
      detail.incidentReportUrl,
      detail.firstTakedownSeenAt,
      detail.takedownResolvedAt,
      detail.lastSubmissionPayload == null
        ? null
        : JSON.stringify(detail.lastSubmissionPayload),
      detail.lastUrlPayload == null
        ? null
        : JSON.stringify(detail.lastUrlPayload),
    ],
  );
}

async function updateParentState(
  followupId: number,
  state: string | null,
  stateAt: Date | null,
  firstFlaggedAt: Date | null,
): Promise<void> {
  await pool.query(
    `UPDATE report_followups
     SET last_state = $2,
         last_state_at = $3,
         first_flagged_at = COALESCE(first_flagged_at, $4),
         updated_at = now()
     WHERE id = $1`,
    [followupId, state, stateAt, firstFlaggedAt],
  );
}

export async function createNetcraftFollowup(input: {
  reportSubmissionId: number;
  submissionUuid: string;
  url: string;
}): Promise<number | null> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const existing = await client.query<{ followup_id: number }>(
      `SELECT followup_id FROM netcraft_report_followups WHERE submission_uuid = $1`,
      [input.submissionUuid],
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
              COALESCE(completed_at, submitted_at) + interval '7 days',
              now() + interval '1 minute'
       FROM report_submissions
       WHERE id = $1
       ON CONFLICT (report_submission_id) DO NOTHING
       RETURNING id`,
      [input.reportSubmissionId],
    );

    let followupId = parent.rows[0]?.id;
    if (followupId == null) {
      const existingParent = await client.query<{ id: number }>(
        `SELECT id FROM report_followups WHERE report_submission_id = $1`,
        [input.reportSubmissionId],
      );
      followupId = existingParent.rows[0]?.id;
    }

    if (followupId == null) {
      await client.query("ROLLBACK");
      console.error(
        `Could not create follow-up for report submission ${input.reportSubmissionId}`,
      );
      return null;
    }

    await client.query(
      `INSERT INTO netcraft_report_followups (followup_id, submission_uuid)
       VALUES ($1, $2)
       ON CONFLICT (submission_uuid) DO NOTHING`,
      [followupId, input.submissionUuid],
    );

    await client.query("COMMIT");
    return Number(followupId);
  } catch (error) {
    await client.query("ROLLBACK");
    console.error(
      `Failed to create Netcraft follow-up for ${input.submissionUuid}: ${error}`,
    );
    return null;
  } finally {
    client.release();
  }
}

export async function pollNetcraftFollowup(
  followup: ReportFollowupRow,
  signal?: AbortSignal,
): Promise<NetcraftPollResult> {
  const detail = await loadNetcraftDetail(followup.id);
  if (detail == null) {
    return { ok: false, fatal: true, error: "missing_netcraft_detail" };
  }

  const now = new Date();
  let submission: NetcraftSubmissionResponse | null = null;

  const urlsResponse = await fetchNetcraftJson<NetcraftSubmissionUrlsResponse>(
    `${NETCRAFT_API_BASE}/submission/${detail.submission_uuid}/urls`,
    signal,
  );

  if (!urlsResponse.ok) {
    if (urlsResponse.status === 404) {
      const detailResponse =
        await fetchNetcraftJson<NetcraftSubmissionResponse>(
        `${NETCRAFT_API_BASE}/submission/${detail.submission_uuid}`,
          signal,
      );
      if (detailResponse.ok && detailResponse.data != null) {
        submission = detailResponse.data;
        if (Boolean(submission.is_archived)) {
          await updateParentState(
            followup.id,
            submission.state ?? detail.url_state,
            now,
            null,
          );
          return { ok: false, archived: true, error: "archived" };
        }
        return {
          ok: false,
          error: "urls_not_ready",
          retryAfterMs: 5 * 60 * 1000,
        };
      }
      if (detailResponse.status === 404) {
        return { ok: false, notFound: true, error: "submission_not_found" };
      }
      return {
        ok: false,
        error: `submission_http_${detailResponse.status}`,
        retryAfterMs: detailResponse.retryAfterMs,
      };
    }

    if (urlsResponse.status === 401 || urlsResponse.status === 403) {
      return {
        ok: false,
        fatal: true,
        error: `urls_http_${urlsResponse.status}`,
      };
    }

    return {
      ok: false,
      error: `urls_http_${urlsResponse.status}`,
      retryAfterMs: urlsResponse.retryAfterMs,
    };
  }

  const records = urlsResponse.data?.urls ?? [];
  const record = findNetcraftUrlRecord(records, followup.url);
  if (record == null) {
    return { ok: false, error: "reported_url_not_found_in_submission" };
  }

  const urlState = record.url_state ?? detail.url_state;
  const cachedSubmissionTags = extractSubmissionTags(
    detail.last_submission_payload,
  );
  const existingHasTakedownsTag =
    detail.tag_names.includes("has_takedowns") ||
    extractTagNames(cachedSubmissionTags).includes("has_takedowns");
  const existingHasTakedown =
    existingHasTakedownsTag ||
    detail.takedown_url_id != null ||
    detail.takedown_link != null ||
    detail.incident_report_url != null ||
    (detail.takedown_state != null &&
      detail.takedown_state.toLowerCase() !== "not injected");
  const submissionStillProcessing =
    detail.submission_state == null ||
    detail.submission_state.toLowerCase() === "processing";
  const urlIsActionable =
    urlState != null &&
    ["malicious", "suspicious"].includes(urlState.toLowerCase());
  const shouldFetchSubmission =
    followup.check_count === 0 ||
    detail.last_submission_payload == null ||
    submissionStillProcessing ||
    (urlIsActionable && !existingHasTakedown);

  if (shouldFetchSubmission) {
    try {
      const submissionResponse =
        await fetchNetcraftJson<NetcraftSubmissionResponse>(
          `${NETCRAFT_API_BASE}/submission/${detail.submission_uuid}`,
          signal,
        );
      if (submissionResponse.ok) {
        submission = submissionResponse.data;
      } else {
        console.warn(
          `[netcraft] Secondary submission fetch for ${detail.submission_uuid} returned HTTP ${submissionResponse.status}; keeping URL poll update`,
        );
      }
    } catch (error) {
      console.warn(
        `[netcraft] Secondary submission fetch for ${detail.submission_uuid} failed (${error instanceof Error ? error.message : String(error)}); keeping URL poll update`,
      );
    }
  }

  const submissionTags =
    submission != null ? (submission.tags ?? []) : cachedSubmissionTags;
  const mergedTags = mergeNetcraftTags(record.tags, submissionTags);
  const tagNames = extractTagNames(mergedTags);
  if (
    submission == null &&
    existingHasTakedownsTag &&
    !tagNames.includes("has_takedowns")
  ) {
    tagNames.push("has_takedowns");
  }
  const credited = tagNames.includes("credited");
  const hasTakedownsTag = tagNames.includes("has_takedowns");
  const timing = deriveNetcraftTiming(
    record.classification_log,
    followup.reported_at,
    record.url_state ?? undefined,
    now,
  );

  const providerSubmittedAt =
    submission?.date != null && Number.isFinite(submission.date)
      ? new Date(submission.date * 1000)
      : null;
  const submissionState = submission?.state ?? detail.submission_state;
  const urlStateAt = timing.firstMaliciousAt ?? timing.firstSuspiciousAt ?? now;

  const takedownState =
    record.url_takedown_state ??
    (detail.takedown_state != null &&
    detail.takedown_state.toLowerCase() !== "not injected"
      ? detail.takedown_state
      : hasTakedownsTag
        ? "has takedowns"
        : detail.takedown_state);
  const takedownUrlId =
    record.takedown_url_id != null ? String(record.takedown_url_id) : null;
  const hasTakedown =
    hasTakedownsTag ||
    takedownUrlId != null ||
    record.takedown_link != null ||
    record.incident_report_url != null ||
    (takedownState != null && takedownState.toLowerCase() !== "not injected");
  const firstTakedownSeenAt =
    asDate(detail.first_takedown_seen_at) ?? (hasTakedown ? now : null);
  const takedownResolvedAt =
    asDate(detail.takedown_resolved_at) ??
    (takedownState?.toLowerCase() === "resolved" ? now : null);

  await updateNetcraftDetail(followup.id, {
    submitterEmail: submission?.submitter?.email ?? detail.submitter_email,
    providerSubmittedAt:
      providerSubmittedAt ?? asDate(detail.provider_submitted_at),
    submissionState,
    submissionStateAt:
      submissionState !== detail.submission_state
        ? now
        : asDate(detail.submission_state_at),
    urlState,
    urlStateAt:
      urlState !== detail.url_state ? now : asDate(detail.url_state_at),
    firstSuspiciousAt: timing.firstSuspiciousAt,
    firstMaliciousAt: timing.firstMaliciousAt,
    flagTimeSource: timing.flagTimeSource,
    alreadyFlaggedAt: timing.alreadyFlaggedAt,
    credited: detail.credited || credited,
    creditedAt: detail.credited_at ?? (credited ? now : null),
    providerTags: mergedTags,
    tagNames,
    urlClassificationReason: record.url_classification_reason ?? null,
    takedownState,
    takedownStateAt:
      takedownState !== detail.takedown_state
        ? now
        : asDate(detail.takedown_state_at),
    takedownUrlId,
    takedownLink: record.takedown_link ?? null,
    incidentReportUrl: record.incident_report_url ?? null,
    firstTakedownSeenAt,
    takedownResolvedAt,
    lastSubmissionPayload: submission ?? detail.last_submission_payload,
    lastUrlPayload: record,
  });

  await updateParentState(
    followup.id,
    urlState ?? submissionState,
    urlStateAt,
    timing.firstMaliciousAt,
  );

  const logHasTransition = (record.classification_log ?? []).some(
    (entry) =>
      entry.from_state === detail.url_state && entry.to_state === urlState,
  );

  if (detail.url_state !== urlState && !logHasTransition) {
    await recordEvent({
      followupId: followup.id,
      channel: followup.channel,
      eventType: "url_state",
      fromValue: detail.url_state,
      toValue: urlState,
      occurredAt: timing.firstMaliciousAt ?? timing.firstSuspiciousAt ?? null,
      observedAt: now,
      dedupeKey: `url_state_observed:${detail.url_state ?? "null"}:${urlState ?? "null"}:${now.getTime()}`,
    });
  }

  if (detail.submission_state !== submissionState && submissionState != null) {
    await recordEvent({
      followupId: followup.id,
      channel: followup.channel,
      eventType: "submission_state",
      fromValue: detail.submission_state,
      toValue: submissionState,
      occurredAt: null,
      observedAt: now,
      dedupeKey: `submission_state:${detail.submission_state ?? "null"}:${submissionState}:${now.getTime()}`,
    });
  }

  if (detail.takedown_state !== takedownState && takedownState != null) {
    await recordEvent({
      followupId: followup.id,
      channel: followup.channel,
      eventType: "takedown_state",
      fromValue: detail.takedown_state,
      toValue: takedownState,
      occurredAt: now,
      observedAt: now,
      dedupeKey: `takedown_state:${detail.takedown_state ?? "null"}:${takedownState}:${now.getTime()}`,
    });
  }

  if (credited && !detail.credited) {
    await recordEvent({
      followupId: followup.id,
      channel: followup.channel,
      eventType: "credit",
      fromValue: "false",
      toValue: "true",
      occurredAt: null,
      observedAt: now,
      dedupeKey: "credit:true",
      details: { tags: record.tags ?? [] },
    });
  }

  // Replay the provider classification log so changes are retained even if
  // they happened between polls.
  for (const entry of record.classification_log ?? []) {
    if (!Number.isFinite(entry.date)) {
      continue;
    }
    await recordEvent({
      followupId: followup.id,
      channel: followup.channel,
      eventType: "url_state",
      fromValue: entry.from_state,
      toValue: entry.to_state,
      occurredAt: new Date(entry.date * 1000),
      observedAt: now,
      dedupeKey: `url_log:${entry.date}:${entry.from_state}:${entry.to_state}`,
      details: entry,
    });
  }

  if (
    urlState != null &&
    ["malicious", "suspicious"].includes(urlState.toLowerCase())
  ) {
    await resolveNetcraftIssueCandidates(
      followup.id,
      urlState,
      timing.firstMaliciousAt ?? timing.firstSuspiciousAt ?? now,
    );
  } else if (
    followup.origin === "redirect_checker" &&
    urlState != null &&
    ["no threats", "rejected"].includes(urlState.toLowerCase())
  ) {
    await maybeCreateNetcraftIssueCandidate({
      followupId: followup.id,
      reportSubmissionId: followup.report_submission_id,
      submissionUuid: detail.submission_uuid,
      url: followup.url,
      netcraftUrlState: urlState,
      tagNames,
    });
  }

  let nextDelayMs: number | undefined;
  try {
    const appealSubmittedAt = await getUnresolvedNetcraftAppealSubmittedAt(
      followup.id,
    );
    if (appealSubmittedAt != null) {
      nextDelayMs = nextNetcraftAppealCheckDelayMs(appealSubmittedAt, now, 0);
    }
  } catch (error) {
    console.warn(
      `[netcraft] Could not determine appeal polling cadence for follow-up ${followup.id}: ${error}`,
    );
  }

  return nextDelayMs != null ? { ok: true, nextDelayMs } : { ok: true };
}

/**
 * Runs one final provider poll when a submitted appeal reaches the end of its
 * window, then closes any still-submitted candidates as no_effect.
 */
export async function finalizeExpiredNetcraftFollowup(
  followup: ReportFollowupRow,
): Promise<void> {
  let hasSubmittedAppeal = false;
  try {
    hasSubmittedAppeal =
      (await getUnresolvedNetcraftAppealSubmittedAt(followup.id)) != null;
  } catch (error) {
    console.warn(
      `[netcraft] Could not inspect expired appeal for follow-up ${followup.id}: ${error}`,
    );
  }

  if (hasSubmittedAppeal) {
    try {
      await pollNetcraftFollowup(followup);
    } catch (error) {
      console.warn(
        `[netcraft] Final poll for expired follow-up ${followup.id} failed: ${error}`,
      );
    }
  }

  await finalizeExpiredNetcraftIssues(followup.id, new Date());
}
