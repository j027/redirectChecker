import { describe, it, expect, vi } from "vitest";
import type { Browser, BrowserContext, Page } from "patchright";
import {
  buildWindowsUserAgentFromBrowser,
  buildWindowsUserAgentOverride,
  createWindowsChromeContext,
  spoofWindowsChrome,
} from "../../src/utils/playwrightUtilities.js";

describe("buildWindowsUserAgentFromBrowser", () => {
  it("builds a reduced Windows Chrome User-Agent from plain and prefixed version strings", () => {
    expect(
      buildWindowsUserAgentFromBrowser({ version: () => "159.0.8154.58" })
    ).toBe(
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    );

    expect(
      buildWindowsUserAgentFromBrowser({ version: () => "Chrome/160.0.1234.5" })
    ).toBe(
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/160.0.0.0 Safari/537.36"
    );
  });

  it("fails closed when the browser version cannot be parsed", () => {
    expect(() =>
      buildWindowsUserAgentFromBrowser({ version: () => "" })
    ).toThrow(/Could not determine Chrome major version/);

    expect(() =>
      buildWindowsUserAgentFromBrowser({ version: () => "unknown" })
    ).toThrow(/Could not determine Chrome major version/);
  });
});

describe("createWindowsChromeContext", () => {
  it("passes Windows userAgent and installs platform + WebGL init scripts on the context", async () => {
    const addInitScript = vi.fn().mockResolvedValue(undefined);
    const close = vi.fn().mockResolvedValue(undefined);
    const fakeContext = {
      addInitScript,
      close,
    } as unknown as BrowserContext;

    const newContext = vi.fn().mockResolvedValue(fakeContext);
    const fakeBrowser = {
      version: () => "159.0.8154.58",
      newContext,
    } as unknown as Browser;

    const result = await createWindowsChromeContext(fakeBrowser, {
      viewport: null,
      proxy: { server: "http://proxy.test:3128" },
    });

    expect(result.context).toBe(fakeContext);
    expect(result.userAgent).toBe(
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    );
    expect(newContext).toHaveBeenCalledWith({
      viewport: null,
      proxy: { server: "http://proxy.test:3128" },
      userAgent: result.userAgent,
      locale: "en-US",
    });
    expect(addInitScript).toHaveBeenCalledTimes(2);
    expect(String(addInitScript.mock.calls[0]?.[0])).toContain("'Win32'");
    expect(String(addInitScript.mock.calls[1]?.[0])).toContain(
      JSON.stringify(result.webGLConfig.renderer)
    );
    expect(close).not.toHaveBeenCalled();
  });

  it("closes the created context if init script registration fails", async () => {
    const addInitScript = vi
      .fn()
      .mockRejectedValueOnce(new Error("init script failed"));
    const close = vi.fn().mockResolvedValue(undefined);
    const fakeContext = {
      addInitScript,
      close,
    } as unknown as BrowserContext;

    const fakeBrowser = {
      version: () => "159.0.8154.58",
      newContext: vi.fn().mockResolvedValue(fakeContext),
    } as unknown as Browser;

    await expect(createWindowsChromeContext(fakeBrowser)).rejects.toThrow(
      "init script failed"
    );
    expect(close).toHaveBeenCalledTimes(1);
  });
});

describe("spoofWindowsChrome skipWebGL option", () => {
  it("skips per-page WebGL injection when skipWebGL is true", async () => {
    const send = vi.fn().mockResolvedValue(undefined);
    const addInitScript = vi.fn().mockResolvedValue(undefined);
    const fakeContext = {
      browser: () => ({ version: () => "159.0.8154.58" }),
      newCDPSession: vi.fn().mockResolvedValue({ send }),
    } as unknown as BrowserContext;
    const fakePage = {
      addInitScript,
    } as unknown as Page;

    const winUa =
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36";

    await spoofWindowsChrome(fakeContext, fakePage, winUa, { skipWebGL: true });

    expect(send).toHaveBeenCalledWith(
      "Network.setUserAgentOverride",
      expect.objectContaining({
        userAgent: winUa,
        platform: "Win32",
        userAgentMetadata: expect.objectContaining({
          platform: "Windows",
        }),
      })
    );
    expect(addInitScript).not.toHaveBeenCalled();
  });
});

describe("buildWindowsUserAgentOverride", () => {
  it("converts a Linux Chrome UA into a full Windows CDP Network.setUserAgentOverride payload", () => {
    const override = buildWindowsUserAgentOverride(
      "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    );
    expect(override.userAgent).toBe(
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36"
    );
    expect(override.platform).toBe("Win32");
    expect(override.userAgentMetadata.platform).toBe("Windows");
    expect(override.userAgentMetadata.fullVersion).toBe("159.0.0.0");
    expect(override.userAgentMetadata.brands).toEqual(
      expect.arrayContaining([
        { brand: "Chromium", version: "159" },
        { brand: "Google Chrome", version: "159" },
      ])
    );
  });

  it("fails closed when Chrome version cannot be parsed", () => {
    expect(() =>
      buildWindowsUserAgentOverride("Mozilla/5.0 (X11; Linux x86_64)", "")
    ).toThrow(/Could not determine Chrome version/);
  });
});
