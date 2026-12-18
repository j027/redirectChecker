import { fetch } from "undici";
import { readConfig } from "../../config.js";
import pool from "../../dbPool.js";
import {
  asDate,
  createParentFollowup,
  parseRetryAfterMs,
  recordFollowupEvent,
  updateParentFollowupState,
  type FollowupPollResult,
  type ReportFollowupRow,
} from "./followupHelpers.js";

const REQUEST_TIMEOUT_MS = 15_000;
const PENDING_404_GRACE_MS = 2 * 60 * 60 * 1000;
const SCANNER_MIN_SPACING_MS = 1_000;

export type ScannerChannel = "urlscan" | "cloudflare_urlscan";

const lastRequestByChannel: Record<ScannerChannel, number> = {
  urlscan: 0,
  cloudflare_urlscan: 0,
};

export function resetScannerRateLimitState(): void {
  lastRequestByChannel.urlscan = 0;
  lastRequestByChannel.cloudflare_urlscan = 0;
}

interface ScannerDetailRow {
  followup_id: number;
  scan_id: string;
  result_url: string | null;
  api_url: string | null;
  scan_status: string | null;
  malicious: boolean | null;
  score: number | null;
  verdict_label: string | null;
  categories: string[];
  brands: string[];
  tags: string[];
  http_status: number | null;
  scan_finished_at: Date | null;
  last_payload: unknown;
}

interface ParsedScannerOutcome {
  scanStatus: "pending" | "completed" | "error";
  malicious: boolean | null;
  score: number | null;
  verdictLabel: string | null;
  categories: string[];
  brands: string[];
  tags: string[];
  httpStatus: number | null;
  resultUrl: string | null;
  scanFinishedAt: Date | null;
  compactPayload: Record<string, unknown>;
}

function asRecord(value: unknown): Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};
}

function stringList(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  const items = value
    .map((entry) => {
      if (typeof entry === "string") return entry.trim();
      if (entry != null && typeof entry === "object" && "name" in entry) {
        const name = (entry as { name?: unknown }).name;
        return typeof name === "string" ? name.trim() : "";
      }
      return "";
    })
    .filter((entry) => entry.length > 0);
  return [...new Set(items)];
}

function deriveVerdictLabel(
  malicious: boolean | null,
  score: number | null
): string | null {
  if (malicious === true) {
    return "malicious";
  }
  if (score != null && score > 0) {
    return "suspicious";
  }
  if (malicious === false) {
    return "clean";
  }
  return null;
}

export function parseUrlscanResult(
  payload: unknown,
  observedAt: Date
): ParsedScannerOutcome {
  const root = asRecord(payload);
  const task = asRecord(root.task);
  const page = asRecord(root.page);
  const verdicts = asRecord(root.verdicts);
  const overall = asRecord(verdicts.overall);
  const urlscanVerdict = asRecord(verdicts.urlscan);

  const malicious =
    typeof overall.malicious === "boolean"
      ? overall.malicious
      : typeof urlscanVerdict.malicious === "boolean"
        ? urlscanVerdict.malicious
        : null;
  const rawScore =
    typeof overall.score === "number"
      ? overall.score
      : typeof urlscanVerdict.score === "number"
        ? urlscanVerdict.score
        : null;
  const score = rawScore != null && Number.isFinite(rawScore) ? Math.round(rawScore) : null;

  const categories = [
    ...new Set([
      ...stringList(overall.categories),
      ...stringList(urlscanVerdict.categories),
    ]),
  ];
  const brands = [
    ...new Set([
      ...stringList(overall.brands),
      ...stringList(urlscanVerdict.brands),
    ]),
  ];
  const tags = [
    ...new Set([
      ...stringList(overall.tags),
      ...stringList(urlscanVerdict.tags),
    ]),
  ];

  const rawHttpStatus = page.status;
  const httpStatus =
    typeof rawHttpStatus === "number" && Number.isFinite(rawHttpStatus)
      ? Math.round(rawHttpStatus)
      : typeof rawHttpStatus === "string" && /^\d+$/.test(rawHttpStatus)
        ? Number(rawHttpStatus)
        : null;

  const resultUrl =
    typeof task.reportURL === "string" && task.reportURL.length > 0
      ? task.reportURL
      : null;
  const scanFinishedAt = asDate(task.time as string | undefined) ?? observedAt;

  return {
    scanStatus: "completed",
    malicious,
    score,
    verdictLabel: deriveVerdictLabel(malicious, score),
    categories,
    brands,
    tags,
    httpStatus,
    resultUrl,
    scanFinishedAt,
    compactPayload: {
      task: {
        uuid: task.uuid ?? null,
        url: task.url ?? null,
        time: task.time ?? null,
        reportURL: resultUrl,
      },
      page: {
        url: page.url ?? null,
        domain: page.domain ?? null,
        status: httpStatus,
      },
      verdicts: {
        overall,
        urlscan: urlscanVerdict,
      },
    },
  };
}

export function parseCloudflareScanResult(
  payload: unknown,
  observedAt: Date
): ParsedScannerOutcome {
  const outer = asRecord(payload);
  // Support both direct URL Scanner v2 result objects and Cloudflare's { success, result } envelope.
  const root =
    outer.task == null && outer.result != null && typeof outer.result === "object"
      ? asRecord(outer.result)
      : outer;

  const task = asRecord(root.task);
  const page = asRecord(root.page);
  const verdicts = asRecord(root.verdicts);
  const overall = asRecord(verdicts.overall);

  const rawStatus =
    typeof task.status === "string" ? task.status.trim().toLowerCase() : "";
  if (
    rawStatus === "queued" ||
    rawStatus === "inprogress" ||
    rawStatus === "in_progress" ||
    rawStatus === "pending" ||
    rawStatus === "running"
  ) {
    return {
      scanStatus: "pending",
      malicious: null,
      score: null,
      verdictLabel: null,
      categories: [],
      brands: [],
      tags: [],
      httpStatus: null,
      resultUrl: null,
      scanFinishedAt: null,
      compactPayload: { task },
    };
  }

  if (rawStatus === "error" || rawStatus === "failed" || task.success === false) {
    return {
      scanStatus: "error",
      malicious: null,
      score: null,
      verdictLabel: "error",
      categories: [],
      brands: [],
      tags: [],
      httpStatus: null,
      resultUrl: null,
      scanFinishedAt: asDate(task.time as string | undefined) ?? observedAt,
      compactPayload: { task },
    };
  }

  const malicious =
    typeof overall.malicious === "boolean" ? overall.malicious : null;
  const rawScore = typeof overall.score === "number" ? overall.score : null;
  const score =
    rawScore != null && Number.isFinite(rawScore) ? Math.round(rawScore) : null;
  const categories = stringList(overall.categories);
  const brands = stringList(overall.brands);
  const tags = stringList(overall.tags);

  const rawHttpStatus = page.status;
  const httpStatus =
    typeof rawHttpStatus === "number" && Number.isFinite(rawHttpStatus)
      ? Math.round(rawHttpStatus)
      : typeof rawHttpStatus === "string" && /^\d+$/.test(rawHttpStatus)
        ? Number(rawHttpStatus)
        : null;

  const resultUrl =
    typeof task.reportURL === "string" && task.reportURL.length > 0
      ? task.reportURL
      : null;
  const scanFinishedAt = asDate(task.time as string | undefined) ?? observedAt;

  return {
    scanStatus: "completed",
    malicious,
    score,
    verdictLabel: deriveVerdictLabel(malicious, score),
    categories,
    brands,
    tags,
    httpStatus,
    resultUrl,
    scanFinishedAt,
    compactPayload: {
      task: {
        uuid: task.uuid ?? null,
        url: task.url ?? null,
        status: task.status ?? null,
        success: task.success ?? null,
        time: task.time ?? null,
      },
      page: {
        url: page.url ?? null,
        domain: page.domain ?? null,
        status: httpStatus,
      },
      verdicts: {
        overall,
      },
    },
  };
}

export function nextScannerCheckDelayMs(
  reportedAt: Date,
  now: Date,
  consecutiveErrors: number
): number {
  const ageMs = Math.max(0, now.getTime() - reportedAt.getTime());
  let delayMs: number;

  if (ageMs < 5 * 60 * 1000) {
    delayMs = 30 * 1000;
  } else if (ageMs < 30 * 60 * 1000) {
    delayMs = 2 * 60 * 1000;
  } else {
    delayMs = 10 * 60 * 1000;
  }

  if (consecutiveErrors > 0) {
    delayMs = Math.min(
      delayMs * 2 ** Math.min(consecutiveErrors, 4),
      60 * 60 * 1000
    );
  }

  return delayMs;
}

export async function createScannerFollowup(input: {
  reportSubmissionId: number;
  channel: ScannerChannel;
  scanId: string;
  resultUrl?: string | null;
  apiUrl?: string | null;
}): Promise<number | null> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    const existing = await client.query<{ followup_id: number }>(
      `SELECT followup_id FROM scanner_report_followups WHERE scan_id = $1`,
      [input.scanId]
    );
    if (existing.rows[0] != null) {
      await client.query("COMMIT");
      return Number(existing.rows[0].followup_id);
    }

    const followupId = await createParentFollowup(client, {
      reportSubmissionId: input.reportSubmissionId,
      windowInterval: "48 hours",
      initialDelayInterval: "30 seconds",
    });

    if (followupId == null) {
      await client.query("ROLLBACK");
      console.error(
        `Could not create ${input.channel} follow-up for submission ${input.reportSubmissionId}`
      );
      return null;
    }

    await client.query(
      `INSERT INTO scanner_report_followups
         (followup_id, scan_id, result_url, api_url, scan_status)
       VALUES ($1, $2, $3, $4, 'pending')
       ON CONFLICT (scan_id) DO NOTHING`,
      [
        followupId,
        input.scanId,
        input.resultUrl ?? null,
        input.apiUrl ?? null,
      ]
    );

    await client.query("COMMIT");
    return followupId;
  } catch (error) {
    await client.query("ROLLBACK");
    console.error(
      `Failed to create ${input.channel} follow-up for ${input.scanId}: ${error}`
    );
    return null;
  } finally {
    client.release();
  }
}

export async function backfillScannerFollowups(
  channel: ScannerChannel,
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
                GREATEST(
                  COALESCE(rs.completed_at, rs.submitted_at) + interval '48 hours',
                  now() + interval '1 hour'
                ),
                now() + (random() * interval '5 minutes')
         FROM report_submissions rs
         WHERE rs.channel = $1
           AND rs.status IN ('success', 'submitted')
           AND rs.external_id IS NOT NULL
           AND COALESCE(rs.completed_at, rs.submitted_at)
               > now() - make_interval(days => $2::int)
           AND NOT EXISTS (
             SELECT 1 FROM report_followups f
             WHERE f.report_submission_id = rs.id
           )
         ON CONFLICT (report_submission_id) DO NOTHING
         RETURNING id, report_submission_id
       )
       INSERT INTO scanner_report_followups
         (followup_id, scan_id, result_url, api_url, scan_status)
       SELECT inserted.id,
              rs.external_id,
              rs.external_url,
              rs.metadata ->> 'api_url',
              'pending'
       FROM inserted
       JOIN report_submissions rs ON rs.id = inserted.report_submission_id
       ON CONFLICT (scan_id) DO NOTHING`,
      [channel, lookbackDays]
    );

    await pool.query(
      `INSERT INTO scanner_report_followups
         (followup_id, scan_id, result_url, api_url, scan_status)
       SELECT f.id,
              rs.external_id,
              rs.external_url,
              rs.metadata ->> 'api_url',
              'pending'
       FROM report_followups f
       JOIN report_submissions rs ON rs.id = f.report_submission_id
       LEFT JOIN scanner_report_followups s ON s.followup_id = f.id
       WHERE f.channel = $1
         AND rs.external_id IS NOT NULL
         AND s.followup_id IS NULL
       ON CONFLICT (scan_id) DO NOTHING`,
      [channel]
    );

    return result.rowCount ?? 0;
  } catch (error) {
    console.error(`Failed to backfill ${channel} follow-ups: ${error}`);
    return 0;
  }
}

async function loadScannerDetail(
  followupId: number
): Promise<ScannerDetailRow | null> {
  const result = await pool.query<ScannerDetailRow>(
    `SELECT * FROM scanner_report_followups WHERE followup_id = $1`,
    [followupId]
  );
  return result.rows[0] ?? null;
}

async function updateScannerDetail(
  followupId: number,
  outcome: {
    scanStatus: string;
    malicious: boolean | null;
    score: number | null;
    verdictLabel: string | null;
    categories: string[];
    brands: string[];
    tags: string[];
    httpStatus: number | null;
    resultUrl: string | null;
    scanFinishedAt: Date | null;
    lastPayload: unknown;
  }
): Promise<void> {
  await pool.query(
    `UPDATE scanner_report_followups
     SET scan_status = $2,
         malicious = COALESCE($3, malicious),
         score = COALESCE($4, score),
         verdict_label = COALESCE($5, verdict_label),
         categories = $6,
         brands = $7,
         tags = $8,
         http_status = COALESCE($9, http_status),
         result_url = COALESCE($10, result_url),
         scan_finished_at = COALESCE(scan_finished_at, $11),
         last_payload = COALESCE($12, last_payload)
     WHERE followup_id = $1`,
    [
      followupId,
      outcome.scanStatus,
      outcome.malicious,
      outcome.score,
      outcome.verdictLabel,
      outcome.categories,
      outcome.brands,
      outcome.tags,
      outcome.httpStatus,
      outcome.resultUrl,
      outcome.scanFinishedAt,
      outcome.lastPayload == null ? null : JSON.stringify(outcome.lastPayload),
    ]
  );
}

function checkScannerSpacing(channel: ScannerChannel, nowMs: number): number {
  const earliest = lastRequestByChannel[channel] + SCANNER_MIN_SPACING_MS;
  return Math.max(0, earliest - nowMs);
}

export async function pollUrlscanFollowup(
  followup: ReportFollowupRow,
  signal?: AbortSignal
): Promise<FollowupPollResult> {
  const detail = await loadScannerDetail(followup.id);
  if (detail == null) {
    return { ok: false, fatal: true, error: "missing_scanner_detail" };
  }

  const nowMs = Date.now();
  const waitMs = checkScannerSpacing("urlscan", nowMs);
  if (waitMs > 0) {
    return { ok: true, deferred: true, retryAfterMs: waitMs + 250 };
  }
  lastRequestByChannel.urlscan = nowMs;

  const { urlscanApiKey } = await readConfig();
  const headers: Record<string, string> = { Accept: "application/json" };
  if (urlscanApiKey) {
    headers["API-Key"] = urlscanApiKey;
  }

  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const combined =
    signal == null ? timeout : AbortSignal.any([signal, timeout]);
  const response = await fetch(
    `https://urlscan.io/api/v1/result/${encodeURIComponent(detail.scan_id)}/`,
    {
      method: "GET",
      headers,
      signal: combined,
    }
  );

  const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"));
  const observedAt = new Date();

  if (response.status === 404) {
    const ageMs = observedAt.getTime() - followup.reported_at.getTime();
    if (ageMs < PENDING_404_GRACE_MS) {
      await updateParentFollowupState(followup.id, "pending", observedAt, null);
      return { ok: true };
    }
    return { ok: false, notFound: true, error: "scan_not_found" };
  }

  if (response.status === 410) {
    await updateScannerDetail(followup.id, {
      scanStatus: "deleted",
      malicious: detail.malicious,
      score: detail.score,
      verdictLabel: detail.verdict_label,
      categories: detail.categories ?? [],
      brands: detail.brands ?? [],
      tags: detail.tags ?? [],
      httpStatus: detail.http_status,
      resultUrl: detail.result_url,
      scanFinishedAt: detail.scan_finished_at,
      lastPayload: null,
    });
    await updateParentFollowupState(followup.id, "deleted", observedAt, null);
    return { ok: false, archived: true, error: "scan_deleted" };
  }

  if (response.status === 401 || response.status === 403) {
    return { ok: false, fatal: true, error: `urlscan_http_${response.status}` };
  }

  if (response.status === 429) {
    return {
      ok: false,
      retryAfterMs: retryAfterMs ?? 60_000,
      error: "urlscan_rate_limited",
    };
  }

  if (!response.ok) {
    return {
      ok: false,
      retryAfterMs,
      error: `urlscan_http_${response.status}`,
    };
  }

  const text = await response.text();
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    return { ok: false, error: "urlscan_invalid_json" };
  }

  const parsed = parseUrlscanResult(payload, observedAt);
  const firstFlaggedAt =
    parsed.malicious === true
      ? parsed.scanFinishedAt ?? observedAt
      : null;

  await updateScannerDetail(followup.id, {
    scanStatus: parsed.scanStatus,
    malicious: parsed.malicious,
    score: parsed.score,
    verdictLabel: parsed.verdictLabel,
    categories: parsed.categories,
    brands: parsed.brands,
    tags: parsed.tags,
    httpStatus: parsed.httpStatus,
    resultUrl:
      parsed.resultUrl ??
      detail.result_url ??
      `https://urlscan.io/result/${detail.scan_id}/`,
    scanFinishedAt: parsed.scanFinishedAt,
    lastPayload: parsed.compactPayload,
  });

  await updateParentFollowupState(
    followup.id,
    parsed.verdictLabel ?? parsed.scanStatus,
    parsed.scanFinishedAt ?? observedAt,
    firstFlaggedAt
  );

  await recordFollowupEvent({
    followupId: followup.id,
    channel: "urlscan",
    eventType: "scan_completed",
    fromValue: detail.scan_status,
    toValue: parsed.verdictLabel ?? parsed.scanStatus,
    occurredAt: parsed.scanFinishedAt,
    observedAt,
    dedupeKey: `scan_completed:${detail.scan_id}`,
    details: {
      malicious: parsed.malicious,
      score: parsed.score,
      categories: parsed.categories,
      brands: parsed.brands,
    },
  });

  return { ok: true, completed: true };
}

export async function pollCloudflareScannerFollowup(
  followup: ReportFollowupRow,
  signal?: AbortSignal
): Promise<FollowupPollResult> {
  const detail = await loadScannerDetail(followup.id);
  if (detail == null) {
    return { ok: false, fatal: true, error: "missing_scanner_detail" };
  }

  const { cloudflareUrlScannerApiKey, cloudflareAccountId } = await readConfig();
  if (!cloudflareUrlScannerApiKey || !cloudflareAccountId) {
    return { ok: false, fatal: true, error: "missing_cloudflare_config" };
  }

  const nowMs = Date.now();
  const waitMs = checkScannerSpacing("cloudflare_urlscan", nowMs);
  if (waitMs > 0) {
    return { ok: true, deferred: true, retryAfterMs: waitMs + 250 };
  }
  lastRequestByChannel.cloudflare_urlscan = nowMs;

  const resultEndpoint =
    detail.api_url != null &&
    detail.api_url.startsWith("https://api.cloudflare.com/")
      ? detail.api_url
      : `https://api.cloudflare.com/client/v4/accounts/${cloudflareAccountId}/urlscanner/v2/result/${encodeURIComponent(detail.scan_id)}`;

  const timeout = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const combined =
    signal == null ? timeout : AbortSignal.any([signal, timeout]);
  const response = await fetch(resultEndpoint, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${cloudflareUrlScannerApiKey}`,
      Accept: "application/json",
    },
    signal: combined,
  });

  const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"));
  const observedAt = new Date();

  if (response.status === 404) {
    const ageMs = observedAt.getTime() - followup.reported_at.getTime();
    if (ageMs < PENDING_404_GRACE_MS) {
      await updateParentFollowupState(followup.id, "pending", observedAt, null);
      return { ok: true };
    }
    return { ok: false, notFound: true, error: "scan_not_found" };
  }

  if (response.status === 401 || response.status === 403) {
    return {
      ok: false,
      fatal: true,
      error: `cloudflare_http_${response.status}`,
    };
  }

  if (response.status === 429) {
    return {
      ok: false,
      retryAfterMs: retryAfterMs ?? 60_000,
      error: "cloudflare_rate_limited",
    };
  }

  if (!response.ok) {
    return {
      ok: false,
      retryAfterMs,
      error: `cloudflare_http_${response.status}`,
    };
  }

  const text = await response.text();
  let payload: unknown;
  try {
    payload = JSON.parse(text);
  } catch {
    return { ok: false, error: "cloudflare_invalid_json" };
  }

  const parsed = parseCloudflareScanResult(payload, observedAt);
  if (parsed.scanStatus === "pending") {
    await updateParentFollowupState(followup.id, "pending", observedAt, null);
    return { ok: true };
  }

  const firstFlaggedAt =
    parsed.malicious === true
      ? parsed.scanFinishedAt ?? observedAt
      : null;

  await updateScannerDetail(followup.id, {
    scanStatus: parsed.scanStatus,
    malicious: parsed.malicious,
    score: parsed.score,
    verdictLabel: parsed.verdictLabel,
    categories: parsed.categories,
    brands: parsed.brands,
    tags: parsed.tags,
    httpStatus: parsed.httpStatus,
    resultUrl:
      parsed.resultUrl ??
      detail.result_url ??
      `https://radar.cloudflare.com/scan/${detail.scan_id}`,
    scanFinishedAt: parsed.scanFinishedAt,
    lastPayload: parsed.compactPayload,
  });

  await updateParentFollowupState(
    followup.id,
    parsed.verdictLabel ?? parsed.scanStatus,
    parsed.scanFinishedAt ?? observedAt,
    firstFlaggedAt
  );

  await recordFollowupEvent({
    followupId: followup.id,
    channel: "cloudflare_urlscan",
    eventType:
      parsed.scanStatus === "error" ? "scan_failed" : "scan_completed",
    fromValue: detail.scan_status,
    toValue: parsed.verdictLabel ?? parsed.scanStatus,
    occurredAt: parsed.scanFinishedAt,
    observedAt,
    dedupeKey: `scan_${parsed.scanStatus}:${detail.scan_id}`,
    details: {
      malicious: parsed.malicious,
      score: parsed.score,
      categories: parsed.categories,
      brands: parsed.brands,
    },
  });

  return { ok: true, completed: true };
}
