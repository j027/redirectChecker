import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("undici", () => ({
  fetch: vi.fn(),
  ProxyAgent: class {
    proxyUri: string;
    constructor(proxyUri: string) {
      this.proxyUri = proxyUri;
    }
  },
}));

vi.mock("../../../src/config.js", () => ({
  readConfig: vi.fn(),
}));

vi.mock("../../../src/services/browser/userAgentService.js", () => ({
  userAgentService: {
    getUserAgent: vi.fn(),
  },
}));

import { fetch } from "undici";
import { readConfig } from "../../../src/config.js";
import { userAgentService } from "../../../src/services/browser/userAgentService.js";
import {
  DEFAULT_CRDF_USER_AGENT,
  crdfFetch,
} from "../../../src/services/reporting/crdfClient.js";

const mockFetch = vi.mocked(fetch);
const mockReadConfig = vi.mocked(readConfig);
const mockGetUserAgent = vi.mocked(userAgentService.getUserAgent);

function jsonResponse(status: number, body: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ "content-type": "application/json" }),
    text: async () => JSON.stringify(body),
  } as any;
}

function cloudflareChallengeResponse() {
  return {
    ok: false,
    status: 403,
    headers: new Headers({ "content-type": "text/html; charset=UTF-8" }),
    body: { cancel: vi.fn().mockResolvedValue(undefined) },
    text: async () => "<!DOCTYPE html><title>Just a moment...</title>",
  } as any;
}

describe("crdfFetch", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockReadConfig.mockResolvedValue({
      classifierProxy: "http://classifier:8888",
      hunterProxy: "http://hunter:3128",
    } as any);
    mockGetUserAgent.mockResolvedValue("Mozilla/5.0 TestChrome/159.0.0.0");
  });

  it("uses the classifier proxy and attaches a browser User-Agent", async () => {
    mockFetch.mockResolvedValueOnce(jsonResponse(200, { ok: true }));

    await crdfFetch("https://threatcenter.crdf.fr/api/v2/submissions", {
      method: "POST",
      headers: {
        Authorization: "Bearer key",
        Accept: "application/json",
      },
    });

    expect(mockFetch).toHaveBeenCalledTimes(1);
    const [, init] = mockFetch.mock.calls[0]!;
    expect((init as any).dispatcher.proxyUri).toBe("http://classifier:8888");
    expect((init?.headers as Record<string, string>)["User-Agent"]).toBe(
      "Mozilla/5.0 TestChrome/159.0.0.0"
    );
  });

  it("falls back to the hunter proxy on a Cloudflare challenge", async () => {
    mockFetch
      .mockResolvedValueOnce(cloudflareChallengeResponse())
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }));

    const response = await crdfFetch(
      "https://threatcenter.crdf.fr/api/v2/submissions/probe"
    );

    expect(response.status).toBe(200);
    expect(mockFetch).toHaveBeenCalledTimes(2);
    expect((mockFetch.mock.calls[0]![1] as any).dispatcher.proxyUri).toBe(
      "http://classifier:8888"
    );
    expect((mockFetch.mock.calls[1]![1] as any).dispatcher.proxyUri).toBe(
      "http://hunter:3128"
    );
    expect(
      (mockFetch.mock.calls[1]![1]?.headers as Record<string, string>)[
        "User-Agent"
      ]
    ).toBe("Mozilla/5.0 TestChrome/159.0.0.0");
  });

  it("falls back to the hunter proxy on a transport error", async () => {
    mockFetch
      .mockRejectedValueOnce(new Error("proxy connection reset"))
      .mockResolvedValueOnce(jsonResponse(200, { ok: true }));

    const response = await crdfFetch(
      "https://threatcenter.crdf.fr/api/v2/submissions/probe"
    );

    expect(response.status).toBe(200);
    expect(mockFetch).toHaveBeenCalledTimes(2);
    expect((mockFetch.mock.calls[1]![1] as any).dispatcher.proxyUri).toBe(
      "http://hunter:3128"
    );
  });

  it("does not fall back on a JSON error response from CRDF", async () => {
    mockFetch.mockResolvedValueOnce(
      jsonResponse(429, { error: true, error_code: "RequestExceed" })
    );

    const response = await crdfFetch(
      "https://threatcenter.crdf.fr/api/v2/submissions/probe"
    );

    expect(response.status).toBe(429);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("uses the default Chrome User-Agent when the service has none", async () => {
    mockGetUserAgent.mockResolvedValueOnce(null);
    mockFetch.mockResolvedValueOnce(jsonResponse(404, { error: true }));

    await crdfFetch("https://threatcenter.crdf.fr/api/v2/submissions/probe");

    const [, init] = mockFetch.mock.calls[0]!;
    expect((init?.headers as Record<string, string>)["User-Agent"]).toBe(
      DEFAULT_CRDF_USER_AGENT
    );
  });
});
