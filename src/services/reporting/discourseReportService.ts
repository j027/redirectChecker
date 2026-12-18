import { fetch, FormData } from "undici";
import { setTimeout as delay } from "timers/promises";
import { readConfig } from "../../config.js";
import { sanitizeUrlForPublicReport } from "../../utils/urlUtils.js";
import {
  ReportContext,
  ReportOutcome,
  reportInput,
  trackReport,
} from "./reportLogService.js";

const DISCOURSE_TIMEOUT_MS = 30_000;
const URLSCAN_HEAD_TIMEOUT_MS = 10_000;
const URLSCAN_SCREENSHOT_POLL_INTERVAL_MS = 5_000;
const URLSCAN_SCREENSHOT_POLL_MAX_ATTEMPTS = 9;

interface DiscourseUploadResponse {
  id?: number;
  url?: string;
  short_url?: string;
  width?: number;
  height?: number;
}

interface UploadedScreenshot {
  id: number | null;
  url: string;
  width: number | null;
  height: number | null;
}

interface DiscoursePostResponse {
  id?: number;
  topic_id?: number;
  post_number?: number;
  action?: string;
  pending_count?: number;
  pending_post?: {
    id?: number;
  };
}

export interface DiscourseReportOptions {
  urlscanPollIntervalMs?: number;
  urlscanPollMaxAttempts?: number;
  /** True when the reported URL carries a session/IP-bound redirect token (e.g. lp_key). */
  strictRedirectToken?: boolean;
}

function getDiscourseHeaders(
  apiKey: string,
  apiUsername: string,
  bypassHeader?: string
): Record<string, string> {
  const headers: Record<string, string> = {
    "Api-Key": apiKey,
    "Api-Username": apiUsername,
  };
  if (bypassHeader) {
    headers["x-bypass-protection"] = bypassHeader;
  }
  return headers;
}

async function uploadScreenshot(
  baseUrl: string,
  apiKey: string,
  apiUsername: string,
  bypassHeader: string | undefined,
  screenshot: Buffer
): Promise<UploadedScreenshot | null> {
  const form = new FormData();
  form.append("type", "composer");
  form.append("synchronous", "true");
  form.append(
    "file",
    new Blob([new Uint8Array(screenshot)], { type: "image/png" }),
    "screenshot.png"
  );

  try {
    const response = await fetch(`${baseUrl}/uploads.json`, {
      method: "POST",
      headers: {
        ...getDiscourseHeaders(apiKey, apiUsername, bypassHeader),
        Accept: "application/json",
      },
      body: form,
      signal: AbortSignal.timeout(DISCOURSE_TIMEOUT_MS),
    });
    const text = await response.text();

    if (!response.ok) {
      console.error(
        `Discourse screenshot upload failed: ${response.status} ${response.statusText} - ${text.slice(0, 300)}`
      );
      return null;
    }

    let data: DiscourseUploadResponse;
    try {
      data = JSON.parse(text) as DiscourseUploadResponse;
    } catch {
      console.error("Discourse screenshot upload response was not JSON");
      return null;
    }

    const uploadUrl = data.short_url ?? data.url;
    if (!uploadUrl) {
      console.error("Discourse screenshot upload response missing url/short_url");
      return null;
    }

    return {
      id: typeof data.id === "number" ? data.id : null,
      url: uploadUrl,
      width: typeof data.width === "number" && data.width > 0 ? data.width : null,
      height:
        typeof data.height === "number" && data.height > 0 ? data.height : null,
    };
  } catch (err) {
    console.error(`Error uploading screenshot to Discourse: ${err}`);
    return null;
  }
}

async function isUrlscanScreenshotAvailable(
  urlscanUuid: string,
  pollIntervalMs: number,
  maxAttempts: number
): Promise<boolean> {
  const screenshotUrl = `https://urlscan.io/screenshots/${urlscanUuid}.png`;
  const attempts = Math.max(1, maxAttempts);

  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      const response = await fetch(screenshotUrl, {
        method: "HEAD",
        signal: AbortSignal.timeout(URLSCAN_HEAD_TIMEOUT_MS),
      });
      if (response.status === 200) {
        const contentType = response.headers?.get?.("content-type") ?? "";
        if (!contentType || contentType.toLowerCase().startsWith("image/")) {
          return true;
        }
      }
    } catch {
      // Transient error while checking URLScan screenshot availability; retry until exhausted.
    }

    if (attempt < attempts && pollIntervalMs > 0) {
      await delay(pollIntervalMs);
    }
  }

  return false;
}

function buildPostRaw(params: {
  site: string;
  redirect: string;
  uploadedScreenshot: UploadedScreenshot | null;
  includeUrlscanScreenshot: boolean;
  cloudflareScanId: string | null;
  urlscanUuid: string | null;
  strictRedirectToken: boolean;
}): string {
  const {
    site,
    redirect,
    uploadedScreenshot,
    includeUrlscanScreenshot,
    cloudflareScanId,
    urlscanUuid,
    strictRedirectToken,
  } = params;

  const safeSite = sanitizeUrlForPublicReport(site);
  const safeRedirect = sanitizeUrlForPublicReport(redirect);

  const lines = [
    "> **This was identified automatically and has not been verified by a human. Please verify before calling or interacting with any phone numbers or links.**",
    "",
    `**URL:** ${safeSite}`,
  ];

  if (safeRedirect && safeRedirect !== safeSite) {
    lines.push(`**Source redirect:** ${safeRedirect}`);
  }

  const attachments: string[] = [];
  if (uploadedScreenshot) {
    const label =
      uploadedScreenshot.width != null && uploadedScreenshot.height != null
        ? `screenshot|${uploadedScreenshot.width}x${uploadedScreenshot.height}`
        : "screenshot";
    attachments.push(`![${label}](${uploadedScreenshot.url})`);
  } else if (includeUrlscanScreenshot && urlscanUuid) {
    attachments.push(
      `![URLScan screenshot](https://urlscan.io/screenshots/${urlscanUuid}.png)`
    );
  }

  if (urlscanUuid) {
    attachments.push(
      `[View scan on URLScan](https://urlscan.io/result/${urlscanUuid}/)`
    );
  }
  if (cloudflareScanId) {
    attachments.push(
      `[View scan on Cloudflare Radar](https://radar.cloudflare.com/scan/${cloudflareScanId})`
    );
  }
  if (strictRedirectToken && (urlscanUuid || cloudflareScanId)) {
    attachments.push(
      "*(Note: Opening the URL directly or via external scanners may show a blank or decoy page — this site only loads through the redirect and may require a US residential IP.)*"
    );
  }

  if (attachments.length > 0) {
    lines.push("", ...attachments);
  }

  return lines.join("\n");
}

export async function reportToDiscourse(
  site: string,
  redirect: string,
  screenshot: Buffer | null,
  cloudflareScanId: string | null,
  urlscanUuid: string | null,
  context?: ReportContext,
  options?: DiscourseReportOptions
): Promise<ReportOutcome> {
  return trackReport(
    reportInput("discourse", "notification", site, context),
    async () => {
      const config = await readConfig();
      const {
        discourseBaseUrl,
        discourseApiKey,
        discourseApiUsername,
        discourseTopicId,
        discourseBypassHeader,
      } = config;

      if (
        !discourseBaseUrl ||
        !discourseApiKey ||
        !discourseApiUsername ||
        discourseTopicId == null
      ) {
        console.info("Discourse reporting disabled: missing config");
        return { status: "skipped", metadata: { reason: "not_configured" } };
      }

      const baseUrl = discourseBaseUrl.replace(/\/+$/, "");

      let uploadedScreenshot: UploadedScreenshot | null = null;
      if (screenshot != null && screenshot.length > 0) {
        uploadedScreenshot = await uploadScreenshot(
          baseUrl,
          discourseApiKey,
          discourseApiUsername,
          discourseBypassHeader,
          screenshot
        );
      }

      const strictRedirectToken = options?.strictRedirectToken === true;

      let includeUrlscanScreenshot = false;
      if (
        !strictRedirectToken &&
        uploadedScreenshot == null &&
        urlscanUuid != null
      ) {
        includeUrlscanScreenshot = await isUrlscanScreenshotAvailable(
          urlscanUuid,
          options?.urlscanPollIntervalMs ?? URLSCAN_SCREENSHOT_POLL_INTERVAL_MS,
          options?.urlscanPollMaxAttempts ?? URLSCAN_SCREENSHOT_POLL_MAX_ATTEMPTS
        );
      }

      const screenshotSource = uploadedScreenshot
        ? "discourse_upload"
        : includeUrlscanScreenshot
          ? "urlscan"
          : "none";

      const raw = buildPostRaw({
        site,
        redirect,
        uploadedScreenshot,
        includeUrlscanScreenshot,
        cloudflareScanId,
        urlscanUuid,
        strictRedirectToken,
      });

      const response = await fetch(`${baseUrl}/posts.json`, {
        method: "POST",
        headers: {
          ...getDiscourseHeaders(
            discourseApiKey,
            discourseApiUsername,
            discourseBypassHeader
          ),
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({
          topic_id: discourseTopicId,
          raw,
        }),
        signal: AbortSignal.timeout(DISCOURSE_TIMEOUT_MS),
      });
      const text = await response.text();

      if (!response.ok) {
        console.error(
          `Discourse report failed for ${site}: ${response.status} ${response.statusText} - ${text}`
        );
        return {
          status: "error",
          httpStatus: response.status,
          responseSnippet: text,
          errorMessage: `HTTP ${response.status} ${response.statusText}`,
          metadata: {
            screenshot_source: screenshotSource,
            ...(uploadedScreenshot?.id != null
              ? { upload_id: uploadedScreenshot.id }
              : {}),
          },
        };
      }

      let data: DiscoursePostResponse;
      try {
        data = JSON.parse(text) as DiscoursePostResponse;
      } catch {
        return {
          status: "error",
          httpStatus: response.status,
          responseSnippet: text,
          errorMessage: "Discourse response was not JSON",
          metadata: {
            screenshot_source: screenshotSource,
            ...(uploadedScreenshot?.id != null
              ? { upload_id: uploadedScreenshot.id }
              : {}),
          },
        };
      }

      if (data.action === "enqueued") {
        const pendingPostId =
          typeof data.pending_post?.id === "number"
            ? data.pending_post.id
            : null;
        console.info(
          `Reported to Discourse (queued for moderation): ${site} (pending post #${pendingPostId ?? "unknown"})`
        );
        return {
          status: "submitted",
          httpStatus: response.status,
          externalId: pendingPostId != null ? String(pendingPostId) : null,
          externalUrl: null,
          responseSnippet: text,
          metadata: {
            enqueued: true,
            pending_post_id: pendingPostId,
            topic_id: discourseTopicId,
            post_number: null,
            screenshot_source: screenshotSource,
            ...(uploadedScreenshot?.id != null
              ? { upload_id: uploadedScreenshot.id }
              : {}),
          },
        };
      }

      console.info(
        `Reported to Discourse: ${site} (topic ${data.topic_id}, post #${data.post_number})`
      );
      const postUrl =
        data.topic_id != null && data.post_number != null
          ? `${baseUrl}/t/${data.topic_id}/${data.post_number}`
          : null;
      return {
        status: "success",
        httpStatus: response.status,
        externalId: data.id != null ? String(data.id) : null,
        externalUrl: postUrl,
        responseSnippet: text,
        metadata: {
          enqueued: false,
          topic_id: data.topic_id ?? null,
          post_number: data.post_number ?? null,
          screenshot_source: screenshotSource,
          ...(uploadedScreenshot?.id != null
            ? { upload_id: uploadedScreenshot.id }
            : {}),
        },
      };
    }
  );
}
