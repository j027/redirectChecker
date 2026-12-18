import { beforeEach, describe, expect, it, vi } from "vitest";

const { proxyAgentUrls, mockFetch, mockReadConfig, mockGetUserAgent } =
  vi.hoisted(() => ({
    proxyAgentUrls: [] as string[],
    mockFetch: vi.fn(),
    mockReadConfig: vi.fn(),
    mockGetUserAgent: vi.fn(),
  }));

vi.mock("undici", () => {
  class MockProxyAgent {
    url: string;
    constructor(url: string) {
      this.url = url;
      proxyAgentUrls.push(url);
    }
  }
  return {
    ProxyAgent: MockProxyAgent,
    fetch: mockFetch,
  };
});

vi.mock("../../../src/config.js", () => ({
  readConfig: mockReadConfig,
}));

vi.mock("../../../src/services/browser/userAgentService.js", () => ({
  userAgentService: {
    getUserAgent: mockGetUserAgent,
  },
}));

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
    connect: vi.fn(),
  },
}));

import {
  isNetcraftFlagged,
  isSmartScreenFlagged,
} from "../../../src/services/takedowns/takedownMonitorService.js";

describe("takedownMonitorService proxy routing", () => {
  beforeEach(() => {
    proxyAgentUrls.length = 0;
    mockFetch.mockReset();
    mockReadConfig.mockReset();
    mockGetUserAgent.mockReset();

    mockReadConfig.mockResolvedValue({
      hunterProxy: "http://hunter.invalid:3128",
      classifierProxy: "http://classifier.invalid:8080",
      proxy: "http://main.invalid:9000",
    });
    mockGetUserAgent.mockResolvedValue(
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/135.0.0.0"
    );
  });

  it("routes isNetcraftFlagged through classifierProxy instead of hunterProxy", async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ patterns: [] }),
    });

    const flagged = await isNetcraftFlagged("https://example.test/path");

    expect(flagged).toBe(false);
    expect(proxyAgentUrls).toEqual(["http://classifier.invalid:8080"]);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });

  it("routes isSmartScreenFlagged through classifierProxy instead of hunterProxy", async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({ allow: true, responseCategory: "Safe" }),
    });

    const result = await isSmartScreenFlagged("https://example.test/path");

    expect(result.isFlagged).toBe(false);
    expect(proxyAgentUrls).toEqual(["http://classifier.invalid:8080"]);
    expect(mockFetch).toHaveBeenCalledTimes(1);
  });
});
