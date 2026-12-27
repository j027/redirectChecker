import type { DetectedSignals } from "../classification/signalService.js";

export const NETCRAFT_SCREENSHOT_MAX_BYTES = 4 * 1024 * 1024;
export const NETCRAFT_REASON_MAX_LENGTH = 10_000;

export type NetcraftScreenshotState =
  | "attached"
  | "fallback_without_screenshot"
  | "omitted_missing"
  | "omitted_empty"
  | "omitted_too_large";

export interface NetcraftDecisionModelSummary {
  targetProbability?: number | null;
  action?: string | null;
  applied?: boolean | null;
  finalIsScam?: boolean | null;
}

export interface NetcraftClassificationSummary {
  classifierIsScam?: boolean | null;
  classifierConfidence?: number | null;
  decisionModel?: NetcraftDecisionModelSummary | null;
}

export interface NetcraftScreenshotPayload {
  base64: string;
  ext: "png";
}

export interface NetcraftUrlPayload {
  url: string;
  country: string;
  reason?: string;
  screenshot?: NetcraftScreenshotPayload;
}

export interface NetcraftReportPayload {
  email: string;
  urls: NetcraftUrlPayload[];
}

export interface NetcraftApiResponse {
  message?: unknown;
  uuid?: unknown;
  [key: string]: unknown;
}

export interface NetcraftScreenshotEncoding {
  state: Exclude<
    NetcraftScreenshotState,
    "fallback_without_screenshot"
  >;
  bytes?: number;
  screenshot?: NetcraftScreenshotPayload;
}

export interface NetcraftFetchResponse {
  ok: boolean;
  status: number;
  text(): Promise<string>;
}

export type NetcraftFetch = (
  url: string,
  init: {
    method: string;
    headers: Record<string, string>;
    body: string;
  }
) => Promise<NetcraftFetchResponse>;

export interface NetcraftSubmissionResult {
  ok: boolean;
  httpStatus: number;
  responseText: string;
  data: NetcraftApiResponse | null;
  metadata: Record<string, unknown>;
}

const BEHAVIOR_SIGNAL_LABELS: Array<[keyof DetectedSignals, string]> = [
  ["fullscreenRequested", "fullscreen trap"],
  ["keyboardLockRequested", "keyboard lock"],
  ["pointerLockRequested", "pointer lock"],
  ["pageLoadFrozen", "frozen page"],
  ["workerBombDetected", "worker flood"],
];

function validProbability(value: unknown): number | null {
  return typeof value === "number" &&
    Number.isFinite(value) &&
    value >= 0 &&
    value <= 1
    ? value
    : null;
}

export function formatEvidencePercent(value: unknown): string {
  const probability = validProbability(value);
  return probability == null ? "n/a" : `${(probability * 100).toFixed(1)}%`;
}

/**
 * A decision-model probability is usable as supporting evidence unless the
 * model vetoed/suppressed the scam result or explicitly ended non-scam.
 */
export function isDecisionModelSupportingScam(
  model: NetcraftDecisionModelSummary | null | undefined
): boolean {
  if (model == null || validProbability(model.targetProbability) == null) {
    return false;
  }
  const action =
    typeof model.action === "string" ? model.action.toLowerCase() : null;
  if (action === "veto" || action === "affiliate_suppression") {
    return false;
  }
  return model.finalIsScam !== false;
}

export function classifierScamProbability(
  classifierIsScam: boolean | null | undefined,
  classifierConfidence: number | null | undefined
): number | null {
  const confidence = validProbability(classifierConfidence);
  if (confidence == null) {
    return null;
  }
  if (classifierIsScam === true) {
    return confidence;
  }
  if (classifierIsScam === false) {
    return 1 - confidence;
  }
  return null;
}

export function selectSupportingScamScore(
  summary: NetcraftClassificationSummary | null | undefined
): {
  score: number | null;
  source: "decision_model" | "classifier" | null;
} {
  if (summary == null) {
    return { score: null, source: null };
  }
  if (isDecisionModelSupportingScam(summary.decisionModel)) {
    return {
      score: validProbability(summary.decisionModel?.targetProbability),
      source: "decision_model",
    };
  }
  const classifierProbability = classifierScamProbability(
    summary.classifierIsScam,
    summary.classifierConfidence
  );
  if (classifierProbability != null) {
    return { score: classifierProbability, source: "classifier" };
  }
  return { score: null, source: null };
}

export function describeNetcraftEvidenceBasis(
  summary: NetcraftClassificationSummary | null | undefined
): string {
  if (summary != null && isDecisionModelSupportingScam(summary.decisionModel)) {
    const action =
      typeof summary.decisionModel?.action === "string" &&
      summary.decisionModel.action.length > 0
        ? summary.decisionModel.action.replaceAll("_", " ")
        : null;
    return action != null && action !== "none"
      ? `visual decision model ${action}`
      : "visual decision model";
  }
  if (
    classifierScamProbability(
      summary?.classifierIsScam,
      summary?.classifierConfidence
    ) != null
  ) {
    return "page classifier only";
  }
  return "no supporting score";
}

export function formatClassifierEvidence(
  classifierIsScam: boolean | null | undefined,
  classifierConfidence: unknown
): string {
  const verdict =
    classifierIsScam === true
      ? "scam"
      : classifierIsScam === false
        ? "non-scam"
        : "unknown";
  return `Classifier: ${verdict} (${formatEvidencePercent(classifierConfidence)} confident)`;
}

export function formatDecisionModelEvidence(
  targetProbability: unknown,
  action: unknown
): string {
  const actionLabel =
    typeof action === "string" && action.length > 0
      ? ` · ${action.replaceAll("_", " ")}`
      : "";
  return `Decision model: ${formatEvidencePercent(targetProbability)} target${actionLabel}`;
}

function trimTrailingSentencePunctuation(value: string): string {
  return value.replace(/[.!?\s]+$/g, "");
}

export function buildNetcraftReportReason(params: {
  classification?: NetcraftClassificationSummary | null;
  signals?: DetectedSignals;
  discoveryNote?: string | null;
}): string {
  const parts = [
    "Automated report from redirect-checker: this URL was classified as a tech-support scam.",
  ];
  const selected = selectSupportingScamScore(params.classification);
  if (selected.source === "decision_model" && selected.score != null) {
    parts.push(
      `Visual decision model target probability: ${(selected.score * 100).toFixed(1)}%.`
    );
  } else if (selected.source === "classifier" && selected.score != null) {
    parts.push(
      `Page classifier scam probability: ${(selected.score * 100).toFixed(1)}%.`
    );
  }

  const behaviors = BEHAVIOR_SIGNAL_LABELS.filter(
    ([key]) => params.signals?.[key] === true
  ).map(([, label]) => label);
  if (behaviors.length > 0) {
    parts.push(`Observed page behavior: ${behaviors.join(", ")}.`);
  }

  const discoveryNote = params.discoveryNote?.trim();
  if (discoveryNote != null && discoveryNote.length > 0) {
    parts.push(`Discovery: ${trimTrailingSentencePunctuation(discoveryNote)}.`);
  }

  return parts.join(" ").slice(0, NETCRAFT_REASON_MAX_LENGTH);
}

export function encodeNetcraftScreenshot(
  screenshot: Buffer | null | undefined
): NetcraftScreenshotEncoding {
  if (screenshot == null) {
    return { state: "omitted_missing" };
  }
  if (screenshot.length === 0) {
    return { state: "omitted_empty", bytes: 0 };
  }
  if (screenshot.length > NETCRAFT_SCREENSHOT_MAX_BYTES) {
    return { state: "omitted_too_large", bytes: screenshot.length };
  }
  return {
    state: "attached",
    bytes: screenshot.length,
    screenshot: {
      base64: screenshot.toString("base64"),
      ext: "png",
    },
  };
}

export function buildNetcraftReportPayload(params: {
  email: string;
  url: string;
  country?: string;
  reason?: string | null;
  screenshot?: NetcraftScreenshotPayload | null;
}): NetcraftReportPayload {
  const url: NetcraftUrlPayload = {
    url: params.url,
    country: params.country ?? "US",
  };
  const reason = params.reason?.trim();
  if (reason != null && reason.length > 0) {
    url.reason = reason.slice(0, NETCRAFT_REASON_MAX_LENGTH);
  }
  if (params.screenshot != null) {
    url.screenshot = params.screenshot;
  }
  return {
    email: params.email,
    urls: [url],
  };
}

export function shouldRetryNetcraftWithoutScreenshot(
  httpStatus: number,
  screenshotAttached: boolean
): boolean {
  return screenshotAttached && (httpStatus === 400 || httpStatus === 413);
}

function parseJsonObject(text: string): NetcraftApiResponse | null {
  try {
    const parsed = JSON.parse(text) as unknown;
    return parsed != null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed)
      ? (parsed as NetcraftApiResponse)
      : null;
  } catch {
    return null;
  }
}

async function postNetcraftUrls(
  fetchImpl: NetcraftFetch,
  payload: NetcraftReportPayload
): Promise<NetcraftFetchResponse> {
  return fetchImpl("https://report.netcraft.com/api/v3/report/urls", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });
}

/**
 * Submits one URL to Netcraft, optionally attaching the captured PNG. If
 * Netcraft rejects the richer payload with a client-size/validation error,
 * retry once without the screenshot while preserving the reason.
 */
export async function submitNetcraftUrlReport(params: {
  fetchImpl: NetcraftFetch;
  email: string;
  url: string;
  reason?: string | null;
  screenshot?: Buffer | null;
  country?: string;
}): Promise<NetcraftSubmissionResult> {
  const encoded = encodeNetcraftScreenshot(params.screenshot);
  const metadata: Record<string, unknown> = {
    netcraft_screenshot: encoded.state,
  };
  if (encoded.bytes != null) {
    metadata.netcraft_screenshot_bytes = encoded.bytes;
  }

  const initialPayload = buildNetcraftReportPayload({
    email: params.email,
    url: params.url,
    country: params.country,
    reason: params.reason,
    screenshot: encoded.screenshot,
  });
  let response = await postNetcraftUrls(params.fetchImpl, initialPayload);
  let text = (await response.text()).slice(0, 4000);
  let usedFallback = false;

  if (
    shouldRetryNetcraftWithoutScreenshot(
      response.status,
      encoded.screenshot != null
    )
  ) {
    usedFallback = true;
    metadata.netcraft_screenshot_fallback_http_status = response.status;
    metadata.netcraft_screenshot_fallback_snippet = text.slice(0, 500);
    metadata.netcraft_screenshot = "fallback_without_screenshot";

    const retryPayload = buildNetcraftReportPayload({
      email: params.email,
      url: params.url,
      country: params.country,
      reason: params.reason,
    });
    response = await postNetcraftUrls(params.fetchImpl, retryPayload);
    text = (await response.text()).slice(0, 4000);
  }

  metadata.netcraft_screenshot_fallback = usedFallback;
  return {
    ok: response.ok,
    httpStatus: response.status,
    responseText: text,
    data: parseJsonObject(text),
    metadata,
  };
}
