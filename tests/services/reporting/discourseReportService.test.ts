import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";

// Mock external dependencies while preserving real FormData from undici
vi.mock("undici", async () => {
  const actual = await vi.importActual<typeof import("undici")>("undici");
  return {
    ...actual,
    fetch: vi.fn(),
  };
});

vi.mock("../../../src/config.js", () => ({
  readConfig: vi.fn(),
}));

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn().mockResolvedValue({ rows: [{ id: "1" }], rowCount: 1 }),
  },
}));

import { fetch, FormData } from "undici";
import { readConfig } from "../../../src/config.js";
import { reportToDiscourse } from "../../../src/services/reporting/discourseReportService.js";

const mockFetch = vi.mocked(fetch);
const mockReadConfig = vi.mocked(readConfig);

const SAMPLE_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=",
  "base64"
);

function jsonResponse(body: unknown, status = 200, statusText = "OK") {
  const text = JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText,
    headers: new Headers({ "content-type": "application/json" }),
    json: async () => body,
    text: async () => text,
  } as unknown as Awaited<ReturnType<typeof fetch>>;
}

function headResponse(status: number, contentType = "image/png") {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? "OK" : "Not Found",
    headers: new Headers({ "content-type": contentType }),
    text: async () => "",
  } as unknown as Awaited<ReturnType<typeof fetch>>;
}

function baseConfig() {
  return {
    token: "test",
    guildId: "test",
    clientId: "test",
    proxy: "",
    hunterProxy: "",
    classifierProxy: "http://proxy",
    channelId: "test",
    netcraftReportEmail: "",
    urlscanApiKey: "",
    crdfLabsApiKey: "",
    virusTotalApiKey: "",
    microsoftUsername: "",
    microsoftPassword: "",
    yahooUsername: "",
    yahooPassword: "",
    kasperskyApiKey: "",
    metaDefenderApiKey: "",
    checkPhishApiKey: "",
    hybridAnalysisApiKey: "",
    googleSafeBrowsingApiKey: "",
    cloudflareUrlScannerApiKey: "",
    cloudflareAccountId: "",
    googleWebRiskApiProjectName: "",
    msrcReporterName: "",
    msrcReporterEmail: "",
    msrcReporterOrg: "",
    xarfReporterOrg: "",
    xarfReporterContact: "",
    xarfReporterDomain: "",
    smtpHost: "",
    smtpPort: 0,
    smtpUser: "",
    smtpPass: "",
  };
}

function configuredDiscourse() {
  return {
    ...baseConfig(),
    discourseBaseUrl: "https://forum.example.com/",
    discourseApiKey: "secret-key",
    discourseApiUsername: "scanner-bot",
    discourseTopicId: 12345,
    discourseBypassHeader: "super-secret",
  };
}

describe("Discourse reporting", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("skips reporting when Discourse config is missing", async () => {
    mockReadConfig.mockResolvedValue(baseConfig());

    const outcome = await reportToDiscourse(
      "https://example.com",
      "https://redirect.example.com",
      SAMPLE_PNG,
      null,
      null
    );
    expect(outcome.status).toBe("skipped");
    expect(mockFetch).not.toHaveBeenCalled();
  });

  it("uploads native screenshot and links both URLScan and Cloudflare Radar", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch
      .mockResolvedValueOnce(
        jsonResponse({
          id: 42,
          url: "https://cdn.example.com/original/abc.png",
          short_url: "upload://testUpload123.png",
          width: 1280,
          height: 720,
        })
      )
      .mockResolvedValueOnce(
        jsonResponse({ id: 99, topic_id: 12345, post_number: 7 })
      );

    const outcome = await reportToDiscourse(
      "https://example.com",
      "https://redirect.example.com",
      SAMPLE_PNG,
      "cf-scan-id-123",
      "urlscan-uuid-456"
    );

    expect(outcome.status).toBe("success");
    expect(outcome.externalUrl).toBe("https://forum.example.com/t/12345/7");
    expect(outcome.metadata).toMatchObject({
      enqueued: false,
      screenshot_source: "discourse_upload",
      upload_id: 42,
    });

    // Only upload + post (no URLScan HEAD poll needed when upload succeeds)
    expect(mockFetch).toHaveBeenCalledTimes(2);

    const [uploadUrl, uploadInit] = mockFetch.mock.calls[0]!;
    expect(uploadUrl).toBe("https://forum.example.com/uploads.json");
    expect(uploadInit?.method).toBe("POST");
    const uploadHeaders = uploadInit?.headers as Record<string, string>;
    expect(uploadHeaders["Api-Key"]).toBe("secret-key");
    expect(uploadHeaders["Api-Username"]).toBe("scanner-bot");
    expect(uploadHeaders["x-bypass-protection"]).toBe("super-secret");
    expect(uploadHeaders["Accept"]).toBe("application/json");
    expect(uploadInit?.body).toBeInstanceOf(FormData);
    const form = uploadInit?.body as FormData;
    expect(form.get("type")).toBe("composer");
    expect(form.get("synchronous")).toBe("true");
    expect(form.get("file")).toBeTruthy();

    const [postUrl, postInit] = mockFetch.mock.calls[1]!;
    expect(postUrl).toBe("https://forum.example.com/posts.json");
    expect(postInit?.method).toBe("POST");
    const postBody = JSON.parse(postInit?.body as string);
    expect(postBody.topic_id).toBe(12345);
    expect(postBody.raw).toContain("**URL:** https://example.com");
    expect(postBody.raw).toContain(
      "**Source redirect:** https://redirect.example.com"
    );
    expect(postBody.raw).toContain(
      "![screenshot|1280x720](upload://testUpload123.png)"
    );
    expect(postBody.raw).toContain(
      "[View scan on URLScan](https://urlscan.io/result/urlscan-uuid-456/)"
    );
    expect(postBody.raw).toContain(
      "[View scan on Cloudflare Radar](https://radar.cloudflare.com/scan/cf-scan-id-123)"
    );
    expect(postBody.raw).not.toContain("urlscan.io/screenshots/");
    expect(postBody.raw).not.toContain("radar.cloudflare.com/api/url-scanner/");
    expect(postBody.raw).toContain("not been verified by a human");
  });

  it("falls back to URLScan screenshot after upload failure when HEAD returns 200", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch
      .mockResolvedValueOnce(jsonResponse({ errors: ["boom"] }, 500, "Error"))
      .mockResolvedValueOnce(headResponse(404))
      .mockResolvedValueOnce(headResponse(200, "image/png"))
      .mockResolvedValueOnce(
        jsonResponse({ id: 100, topic_id: 12345, post_number: 8 })
      );

    const outcome = await reportToDiscourse(
      "https://example.com",
      "https://example.com",
      SAMPLE_PNG,
      "cf-scan-id-123",
      "urlscan-uuid-456",
      undefined,
      { urlscanPollIntervalMs: 0, urlscanPollMaxAttempts: 3 }
    );

    expect(outcome.status).toBe("success");
    expect(outcome.metadata).toMatchObject({
      screenshot_source: "urlscan",
    });

    expect(mockFetch).toHaveBeenCalledTimes(4);
    expect(mockFetch.mock.calls[1]![0]).toBe(
      "https://urlscan.io/screenshots/urlscan-uuid-456.png"
    );
    expect(mockFetch.mock.calls[1]![1]?.method).toBe("HEAD");

    const postBody = JSON.parse(mockFetch.mock.calls[3]![1]?.body as string);
    expect(postBody.raw).toContain(
      "![URLScan screenshot](https://urlscan.io/screenshots/urlscan-uuid-456.png)"
    );
    expect(postBody.raw).toContain(
      "[View scan on URLScan](https://urlscan.io/result/urlscan-uuid-456/)"
    );
    expect(postBody.raw).toContain(
      "[View scan on Cloudflare Radar](https://radar.cloudflare.com/scan/cf-scan-id-123)"
    );
  });

  it("omits URLScan screenshot embed when URLScan keeps returning 404 placeholder", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch
      .mockResolvedValueOnce(headResponse(404, "image/png"))
      .mockResolvedValueOnce(headResponse(404, "image/png"))
      .mockResolvedValueOnce(
        jsonResponse({ id: 101, topic_id: 12345, post_number: 9 })
      );

    const outcome = await reportToDiscourse(
      "https://example.com",
      "https://example.com",
      null,
      "cf-scan-id-789",
      "urlscan-uuid-missing",
      undefined,
      { urlscanPollIntervalMs: 0, urlscanPollMaxAttempts: 2 }
    );

    expect(outcome.status).toBe("success");
    expect(outcome.metadata).toMatchObject({
      screenshot_source: "none",
    });

    const postBody = JSON.parse(mockFetch.mock.calls[2]![1]?.body as string);
    expect(postBody.raw).not.toContain("urlscan.io/screenshots/");
    expect(postBody.raw).toContain(
      "[View scan on URLScan](https://urlscan.io/result/urlscan-uuid-missing/)"
    );
    expect(postBody.raw).toContain(
      "[View scan on Cloudflare Radar](https://radar.cloudflare.com/scan/cf-scan-id-789)"
    );
  });

  it("links Cloudflare Radar without embedding its challenge-gated screenshot URL", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch.mockResolvedValueOnce(
      jsonResponse({ id: 102, topic_id: 12345, post_number: 10 })
    );

    const outcome = await reportToDiscourse(
      "https://example.com",
      "https://example.com",
      null,
      "cf-scan-id-789",
      null
    );

    expect(outcome.status).toBe("success");
    expect(mockFetch).toHaveBeenCalledTimes(1);
    const postBody = JSON.parse(mockFetch.mock.calls[0]![1]?.body as string);
    expect(postBody.raw).toContain(
      "[View scan on Cloudflare Radar](https://radar.cloudflare.com/scan/cf-scan-id-789)"
    );
    expect(postBody.raw).not.toContain("radar.cloudflare.com/api/url-scanner/");
    expect(postBody.raw).not.toContain("urlscan.io");
  });

  it("creates a post without image or scanner links when none are provided", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch.mockResolvedValueOnce(
      jsonResponse({ id: 103, topic_id: 12345, post_number: 11 })
    );

    await reportToDiscourse(
      "https://example.com",
      "https://example.com",
      null,
      null,
      null
    );

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const postBody = JSON.parse(mockFetch.mock.calls[0]![1]?.body as string);
    expect(postBody.raw).not.toContain("radar.cloudflare.com");
    expect(postBody.raw).not.toContain("urlscan.io");
    expect(postBody.raw).not.toContain("![");
  });

  it("logs enqueued moderation-queue responses as submitted with pending_post_id", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch
      .mockResolvedValueOnce(
        jsonResponse({
          id: 43,
          short_url: "upload://abc123.png",
          width: 800,
          height: 600,
        })
      )
      .mockResolvedValueOnce(
        jsonResponse({
          action: "enqueued",
          success: true,
          pending_count: 1,
          pending_post: { id: 1001 },
        })
      );

    const outcome = await reportToDiscourse(
      "https://example.com",
      "https://example.com",
      SAMPLE_PNG,
      "cf-1",
      "us-1"
    );

    expect(outcome.status).toBe("submitted");
    expect(outcome.externalId).toBe("1001");
    expect(outcome.externalUrl).toBeNull();
    expect(outcome.metadata).toMatchObject({
      enqueued: true,
      pending_post_id: 1001,
      topic_id: 12345,
      post_number: null,
      screenshot_source: "discourse_upload",
      upload_id: 43,
    });
  });

  it("keeps URLScan and Cloudflare Radar links with a warning note for strict-redirect URLs", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch
      .mockResolvedValueOnce(
        jsonResponse({
          id: 44,
          short_url: "upload://strictUpload.png",
          width: 1280,
          height: 720,
        })
      )
      .mockResolvedValueOnce(
        jsonResponse({ id: 101, topic_id: 12345, post_number: 9 })
      );

    const outcome = await reportToDiscourse(
      "https://scam.example/win/1/?lp_key=abc123",
      "https://cloaker.example/click?key=xyz",
      SAMPLE_PNG,
      "cf-scan-strict",
      "urlscan-uuid-strict",
      undefined,
      { strictRedirectToken: true }
    );

    expect(outcome.status).toBe("success");
    expect(mockFetch).toHaveBeenCalledTimes(2);
    const postBody = JSON.parse(mockFetch.mock.calls[1]![1]?.body as string);
    expect(postBody.raw).toContain(
      "![screenshot|1280x720](upload://strictUpload.png)"
    );
    expect(postBody.raw).toContain(
      "[View scan on URLScan](https://urlscan.io/result/urlscan-uuid-strict/)"
    );
    expect(postBody.raw).toContain(
      "[View scan on Cloudflare Radar](https://radar.cloudflare.com/scan/cf-scan-strict)"
    );
    expect(postBody.raw).toContain(
      "Opening the URL directly or via external scanners may show a blank or decoy page — this site only loads through the redirect and may require a US residential IP."
    );
  });

  it("does not fall back to URLScan screenshot embed on strict-redirect URLs when native upload fails", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch
      .mockResolvedValueOnce(jsonResponse({ errors: ["upload failed"] }, 500, "Error"))
      .mockResolvedValueOnce(
        jsonResponse({ id: 102, topic_id: 12345, post_number: 10 })
      );

    const outcome = await reportToDiscourse(
      "https://scam.example/win/1/?lp_key=abc123",
      "https://cloaker.example/click?key=xyz",
      SAMPLE_PNG,
      "cf-scan-strict",
      "urlscan-uuid-strict",
      undefined,
      { strictRedirectToken: true, urlscanPollIntervalMs: 0, urlscanPollMaxAttempts: 2 }
    );

    expect(outcome.status).toBe("success");
    expect(outcome.metadata).toMatchObject({ screenshot_source: "none" });
    // Only failed upload + post (no URLScan screenshot HEAD polling)
    expect(mockFetch).toHaveBeenCalledTimes(2);
    const postBody = JSON.parse(mockFetch.mock.calls[1]![1]?.body as string);
    expect(postBody.raw).not.toContain("urlscan.io/screenshots/");
    expect(postBody.raw).toContain(
      "[View scan on URLScan](https://urlscan.io/result/urlscan-uuid-strict/)"
    );
    expect(postBody.raw).toContain(
      "Opening the URL directly or via external scanners may show a blank or decoy page — this site only loads through the redirect and may require a US residential IP."
    );
  });

  it("sanitizes IPv4, IPv6, city, and isp query parameters from both URL and source redirect before posting", async () => {
    mockReadConfig.mockResolvedValue(configuredDiscourse());

    mockFetch
      .mockResolvedValueOnce(
        jsonResponse({
          id: 45,
          short_url: "upload://cleanUrlPost.png",
          width: 1280,
          height: 720,
        })
      )
      .mockResolvedValueOnce(
        jsonResponse({ id: 103, topic_id: 12345, post_number: 11 })
      );

    await reportToDiscourse(
      "https://mychart.us.org/win/1/?lp_key=abc123&convid=xyz&ip=107.174.186.147&city=Santa%20Clara&country=US&isp=HostPapa",
      "https://ramateswu.shop/click?key=71336a&IP=2600:1003:b036:b6e5:9f4:ad46:578:9da1&CAMPAIGNID=4072093",
      SAMPLE_PNG,
      "cf-scan-1",
      "us-scan-1",
      undefined,
      { strictRedirectToken: true }
    );

    const postBody = JSON.parse(mockFetch.mock.calls[1]![1]?.body as string);
    expect(postBody.raw).not.toContain("107.174.186.147");
    expect(postBody.raw).not.toContain("2600:1003");
    expect(postBody.raw).not.toContain("Santa%20Clara");
    expect(postBody.raw).not.toContain("HostPapa");
    expect(postBody.raw).toContain(
      "**URL:** https://mychart.us.org/win/1/?lp_key=abc123&convid=xyz&country=US"
    );
    expect(postBody.raw).toContain(
      "**Source redirect:** https://ramateswu.shop/click?key=71336a&CAMPAIGNID=4072093"
    );
  });
});
