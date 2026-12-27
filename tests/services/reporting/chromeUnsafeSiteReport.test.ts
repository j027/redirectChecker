import { promises as fs } from "fs";
import os from "os";
import path from "path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
  },
}));

import pool from "../../../src/dbPool.js";
import type { Config } from "../../../src/config.js";
import { ALLOW_INSECURE_HTTP_ARGS } from "../../../src/services/browser/browserManagerService.js";
import {
  AT_SPI_OPEN_MENU_SCRIPT,
  ChromeUnsafeSiteReportService,
  LoopbackCdpClient,
  SAFE_BROWSING_GOOGLE_PROXY_BYPASS,
  buildChromeUnsafeSiteEnv,
  buildChromeUnsafeSiteLaunchConfig,
  buildDeferredDialogButtonClickExpression,
  buildReporterTrapNeutralizerScript,
  extractJsonObjects,
  findMatchingUserReportPing,
  formatCsdResponseSnippet,
  isSafeBrowsingInterstitial,
  parseSafeBrowsingCsdSnapshot,
  seedChromeUnsafeSiteProfile,
  urlsShareSite,
  type AtSpiMenuDriver,
  type ChromeUnsafeSiteRunResult,
} from "../../../src/services/reporting/chromeUnsafeSiteReportService.js";

const mockQuery = vi.mocked(pool.query);

function mockConfig(overrides: Partial<Config> = {}): Config {
  return {
    chromeUnsafeSiteReport: {
      enabled: true,
      profileDir: "data/chrome-unsafe-site-profile",
      enhancedProtection: true,
    },
    ...overrides,
  } as Config;
}

describe("seedChromeUnsafeSiteProfile", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "chrome-unsafe-site-test-"));
  });

  afterEach(async () => {
    await fs.rm(tmpDir, { recursive: true, force: true });
  });

  it("creates Local State and Default/Preferences with Enhanced Safe Browsing enabled by default", async () => {
    await seedChromeUnsafeSiteProfile(tmpDir);

    const localState = JSON.parse(
      await fs.readFile(path.join(tmpDir, "Local State"), "utf8")
    );
    expect(localState.internal_only_uis_enabled).toBe(true);

    const prefs = JSON.parse(
      await fs.readFile(path.join(tmpDir, "Default", "Preferences"), "utf8")
    );
    expect(prefs.safebrowsing).toEqual({
      enabled: true,
      enhanced: true,
    });
    expect(prefs.profile).toEqual({
      exit_type: "Normal",
      exited_cleanly: true,
    });
  });

  it("preserves existing keys in Local State and Default/Preferences", async () => {
    await fs.mkdir(path.join(tmpDir, "Default"), { recursive: true });
    await fs.writeFile(
      path.join(tmpDir, "Local State"),
      JSON.stringify({ browser: { enabled_labs_experiments: ["foo"] } }),
      "utf8"
    );
    await fs.writeFile(
      path.join(tmpDir, "Default", "Preferences"),
      JSON.stringify({
        profile: { name: "Reporter" },
        safebrowsing: { scout_reporting_enabled: true, enabled: false },
      }),
      "utf8"
    );

    await seedChromeUnsafeSiteProfile(tmpDir, { enhancedProtection: false });

    const localState = JSON.parse(
      await fs.readFile(path.join(tmpDir, "Local State"), "utf8")
    );
    expect(localState.browser).toEqual({ enabled_labs_experiments: ["foo"] });
    expect(localState.internal_only_uis_enabled).toBe(true);

    const prefs = JSON.parse(
      await fs.readFile(path.join(tmpDir, "Default", "Preferences"), "utf8")
    );
    expect(prefs.profile).toEqual({
      name: "Reporter",
      exit_type: "Normal",
      exited_cleanly: true,
    });
    expect(prefs.safebrowsing).toEqual({
      scout_reporting_enabled: true,
      enabled: true,
      enhanced: false,
    });
  });
});

describe("buildChromeUnsafeSiteLaunchConfig", () => {
  it("enables ReportUnsafeSite, avoids disabling OptimizationHints, and bypasses Google SB endpoints around proxy", () => {
    const cfg = buildChromeUnsafeSiteLaunchConfig("/app/data/profile", {
      server: "http://mobileproxy:3128/",
      username: "u",
      password: "p",
    });

    expect(cfg.proxy).toEqual({
      server: "http://mobileproxy:3128",
      username: "u",
      password: "p",
      bypass: SAFE_BROWSING_GOOGLE_PROXY_BYPASS.join(","),
    });
    expect(cfg.args).toContain("--proxy-server=http://mobileproxy:3128");
    expect(cfg.args).toContain("--user-data-dir=/app/data/profile");
    expect(cfg.args).toContain("--remote-debugging-pipe");
    expect(cfg.args).toContain("--disable-session-crashed-bubble");
    expect(cfg.args).toContain("--force-renderer-accessibility");
    expect(cfg.args).toEqual(expect.arrayContaining([...ALLOW_INSECURE_HTTP_ARGS]));
    expect(cfg.args.some((a) => a.includes("OptimizationHints"))).toBe(false);
    expect(
      cfg.args.some((a) => a.startsWith("--enable-features=") && a.includes("ReportUnsafeSite"))
    ).toBe(true);
    const bypassArg = cfg.args.find((a) => a.startsWith("--proxy-bypass-list="));
    expect(bypassArg).toContain("*.googleapis.com");
    expect(bypassArg).toContain("sb-ssl.google.com");
    expect(bypassArg).not.toContain("<-loopback>");
  });

  it("omits proxy flags when proxy is null", () => {
    const cfg = buildChromeUnsafeSiteLaunchConfig("/tmp/p", null);
    expect(cfg.proxy).toBeUndefined();
    expect(cfg.args.some((a) => a.startsWith("--proxy-server="))).toBe(false);
  });

  it("builds isolated AT-SPI environment defaulting to display :99", () => {
    const env99 = buildChromeUnsafeSiteEnv({}, "/home/node");
    expect(env99.DISPLAY).toBe(":99");
    expect(env99.ACCESSIBILITY_ENABLED).toBe("1");
    expect(env99.AT_SPI_BUS_ADDRESS).toBe(
      "unix:path=/home/node/.cache/at-spi/bus_99"
    );

    const env0 = buildChromeUnsafeSiteEnv(
      { CHROME_UNSAFE_SITE_DISPLAY: ":0" },
      "/home/node"
    );
    expect(env0.DISPLAY).toBe(":0");
    expect(env0.AT_SPI_BUS_ADDRESS).toBe(
      "unix:path=/home/node/.cache/at-spi/bus_0"
    );

    expect(AT_SPI_OPEN_MENU_SCRIPT).toContain("report an unsafe site");
  });
});

describe("Safe Browsing CSD ping parsing", () => {
  it("extracts multiple concatenated pretty-printed JSON objects", () => {
    const raw = `
{
  "url": "https://old.example/",
  "client_side_detection_type": "TRIGGER_MODELS"
}
{
  "url": "https://scam.example/alert?id=1",
  "client_side_detection_type": "USER_REPORT",
  "client_score": 0.92,
  "visual_features": { "high_res_screenshot": { "width": 1280 } }
}`;
    const objects = extractJsonObjects(raw);
    expect(objects).toHaveLength(2);
    expect(objects[1].client_side_detection_type).toBe("USER_REPORT");
  });

  it("matches only newly added USER_REPORT pings and attaches the response", () => {
    const before = parseSafeBrowsingCsdSnapshot(
      [
        JSON.stringify({
          url: "https://scam.example/alert",
          client_side_detection_type: "TRIGGER_MODELS",
          client_score: 0.1,
        }),
      ],
      [JSON.stringify({ phishy: false })]
    );

    const after = parseSafeBrowsingCsdSnapshot(
      [
        JSON.stringify({
          url: "https://scam.example/alert",
          client_side_detection_type: "TRIGGER_MODELS",
          client_score: 0.1,
        }),
        JSON.stringify({
          url: "https://scam.example/alert",
          client_side_detection_type: "USER_REPORT",
          client_score: 0.87,
          visual_features: {
            high_res_screenshot: { data: "base64..." },
          },
        }),
      ],
      [JSON.stringify({ phishy: false }), JSON.stringify({ phishy: true })]
    );

    const match = findMatchingUserReportPing(
      before,
      after,
      "https://scam.example/alert"
    );
    expect(match).not.toBeNull();
    expect(match!.request.isUserReport).toBe(true);
    expect(match!.request.hasScreenshot).toBe(true);
    expect(match!.request.clientScore).toBe(0.87);
    expect(match!.response?.phishy).toBe(true);
  });

  it("recognizes numeric enum 11 as USER_REPORT and ignores non-USER_REPORT additions", () => {
    const before = parseSafeBrowsingCsdSnapshot([], []);

    const nonUserAfter = parseSafeBrowsingCsdSnapshot(
      [
        JSON.stringify({
          url: "https://scam.example/",
          client_side_detection_type: "TRIGGER_MODELS",
        }),
      ],
      []
    );
    expect(
      findMatchingUserReportPing(before, nonUserAfter, "https://scam.example/")
    ).toBeNull();

    const numericAfter = parseSafeBrowsingCsdSnapshot(
      [
        JSON.stringify({
          url: "https://www.scam.example/landing",
          client_side_detection_type: 11,
        }),
      ],
      []
    );
    const match = findMatchingUserReportPing(
      before,
      numericAfter,
      "https://scam.example/landing"
    );
    expect(match).not.toBeNull();
    expect(match!.request.isUserReport).toBe(true);
    expect(match!.request.clientSideDetectionType).toBe(11);
  });

  it("formats concise CSD response snippets for /report_log", () => {
    const withResponse = formatCsdResponseSnippet({
      request: {
        url: "https://scam.example/",
        clientSideDetectionType: "USER_REPORT",
        isUserReport: true,
        hasScreenshot: true,
        clientScore: 0.87,
        raw: {},
      },
      response: { phishy: true, raw: {} },
    });
    expect(withResponse).toBe(
      "CSD USER_REPORT verified (screenshot: yes, score: 0.87, phishy: true)"
    );
    expect(withResponse.length).toBeLessThan(160);

    const withoutResponse = formatCsdResponseSnippet({
      request: {
        url: "https://scam.example/",
        clientSideDetectionType: 11,
        isUserReport: true,
        hasScreenshot: false,
        clientScore: null,
        raw: {},
      },
      response: null,
    });
    expect(withoutResponse).toBe("CSD USER_REPORT verified (screenshot: no)");

    const zeroScore = formatCsdResponseSnippet({
      request: {
        url: "https://scam.example/",
        clientSideDetectionType: "USER_REPORT",
        isUserReport: true,
        hasScreenshot: true,
        clientScore: 0,
        raw: {},
      },
      response: { phishy: false, raw: {} },
    });
    expect(zeroScore).toBe(
      "CSD USER_REPORT verified (screenshot: yes, score: 0, phishy: false)"
    );
  });
});

describe("Dialog click deferral and LoopbackCdpClient session detach", () => {
  it("defers button click via setTimeout and returns false when missing or disabled", async () => {
    const expr = buildDeferredDialogButtonClickExpression("#cancel-button");
    expect(expr).toContain("setTimeout");

    let clicked = false;
    const enabledBtn = {
      disabled: false,
      click: () => {
        clicked = true;
      },
    };
    const runExpr = (btn: typeof enabledBtn | null) => {
      const fakeDoc = {
        querySelector: () => ({
          shadowRoot: {
            querySelector: (sel: string) =>
              sel === "#cancel-button" ? btn : null,
          },
        }),
      };
      return new Function("document", `return (${expr});`)(fakeDoc);
    };

    expect(runExpr(null)).toBe(false);
    expect(runExpr({ disabled: true, click: () => {} })).toBe(false);
    expect(runExpr(enabledBtn)).toBe(true);
    expect(clicked).toBe(false);
    await new Promise((r) => setTimeout(r, 10));
    expect(clicked).toBe(true);
  });

  it("immediately rejects pending session calls when Target.detachedFromTarget arrives", async () => {
    const client = new LoopbackCdpClient();
    const sentPayloads: Array<{ id: number; sessionId?: string }> = [];
    (client as any).ws = {
      readyState: WebSocket.OPEN,
      send: (raw: string) => {
        sentPayloads.push(JSON.parse(raw));
      },
      close: () => {},
    };

    const detachedPromise = client.send(
      "Runtime.evaluate",
      { expression: "1+1" },
      "session-dead",
      15_000
    );
    const otherPromise = client.send(
      "Runtime.evaluate",
      { expression: "2+2" },
      "session-alive",
      15_000
    );

    client.handleIncomingMessage({
      method: "Target.detachedFromTarget",
      params: { sessionId: "session-dead" },
    });

    await expect(detachedPromise).rejects.toThrow("CDP target session detached");

    const aliveMsg = sentPayloads.find((p) => p.sessionId === "session-alive")!;
    client.handleIncomingMessage({
      id: aliveMsg.id,
      result: { result: { value: 4 } },
    });
    await expect(otherPromise).resolves.toEqual({ result: { value: 4 } });
  });
});

describe("URL and interstitial helpers", () => {
  it("matches URLs sharing a site regardless of www prefix", () => {
    expect(
      urlsShareSite("https://scam.example/a?x=1", "https://www.scam.example/b")
    ).toBe(true);
    expect(
      urlsShareSite("https://scam.example/", "https://other.example/")
    ).toBe(false);
    expect(
      urlsShareSite("https://scam.example/", "chrome://safe-browsing/#tab-reporting")
    ).toBe(false);
  });

  it("generates a valid init script neutralizing fullscreen and keyboard lock traps", () => {
    const script = buildReporterTrapNeutralizerScript();
    expect(script).toContain("requestFullscreen");
    expect(script).toContain("webkitRequestFullscreen");
    expect(script).toContain("requestPointerLock");
    expect(script).toContain("navigator.keyboard.lock");
    expect(() => new Function(script)).not.toThrow();
  });

  it("detects Safe Browsing red interstitials", () => {
    expect(
      isSafeBrowsingInterstitial(
        "https://scam.example/",
        "Security error",
        "Dangerous site\nAttackers on scam.example may trick you into doing something dangerous."
      )
    ).toBe(true);
    expect(
      isSafeBrowsingInterstitial(
        "chrome-error://chromewebdata/",
        "Deceptive site ahead",
        "Chrome Safe Browsing recently detected phishing"
      )
    ).toBe(true);
    expect(
      isSafeBrowsingInterstitial(
        "https://scam.example/",
        "Windows Defender Alert",
        "Call Microsoft Support immediately"
      )
    ).toBe(false);
  });
});

describe("ChromeUnsafeSiteReportService queue, retries, and rotation", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    let nextId = 100;
    mockQuery.mockImplementation((async (sql: unknown) => {
      const text = String(sql);
      if (text.includes("INSERT INTO report_submissions")) {
        return { rows: [{ id: String(nextId++) }] };
      }
      return { rowCount: 1, rows: [] };
    }) as any);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("skips strict-redirect (lp_key) URLs without invoking the browser", async () => {
    const runSingleReportFn = vi.fn();
    const service = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      sleepFn: async () => {},
      runSingleReportFn,
    });

    await service.enqueueReport("https://scam.example/win?lp_key=abc123&sub=1");

    expect(runSingleReportFn).not.toHaveBeenCalled();
    const finishCall = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE report_submissions")
    );
    expect(finishCall).toBeDefined();
    expect(finishCall![1][1]).toBe("skipped");
    expect(finishCall![1][8]).toBe(
      JSON.stringify({ reason: "strict_redirect_token" })
    );
  });

  it("skips when chromeUnsafeSiteReport.enabled is false", async () => {
    const runSingleReportFn = vi.fn();
    const service = new ChromeUnsafeSiteReportService({
      readConfigFn: async () =>
        mockConfig({ chromeUnsafeSiteReport: { enabled: false } }),
      sleepFn: async () => {},
      runSingleReportFn,
    });

    await service.enqueueReport("https://scam.example/win");

    expect(runSingleReportFn).not.toHaveBeenCalled();
    const finishCall = mockQuery.mock.calls.find(([sql]) =>
      String(sql).includes("UPDATE report_submissions")
    );
    expect(finishCall![1][1]).toBe("skipped");
    expect(finishCall![1][8]).toBe(JSON.stringify({ reason: "disabled" }));
  });

  it("suppresses duplicate URLs while one is already queued", async () => {
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const runSingleReportFn = vi.fn(async (): Promise<ChromeUnsafeSiteRunResult> => {
      await firstGate;
      return { status: "success", metadata: { csd_ping_verified: true } };
    });

    const service = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      sleepFn: async () => {},
      runSingleReportFn,
    });

    await service.enqueueReport("https://scam.example/dup");
    await service.enqueueReport("https://scam.example/dup");

    const skippedDup = mockQuery.mock.calls.find(
      ([sql, params]) =>
        String(sql).includes("UPDATE report_submissions") &&
        Array.isArray(params) &&
        params[1] === "skipped" &&
        params[8] === JSON.stringify({ reason: "already_queued" })
    );
    expect(skippedDup).toBeDefined();
    expect(runSingleReportFn).toHaveBeenCalledTimes(1);

    releaseFirst();
    await service.close();
  });

  it("retries transient errors once and logs success on retry", async () => {
    let calls = 0;
    const runSingleReportFn = vi.fn(async (): Promise<ChromeUnsafeSiteRunResult> => {
      calls++;
      if (calls === 1) {
        return { status: "error", errorMessage: "dialog did not open" };
      }
      return {
        status: "success",
        responseSnippet: "CSD USER_REPORT verified (screenshot: yes, score: 0)",
        metadata: { csd_ping_verified: true },
      };
    });

    const service = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      sleepFn: async () => {},
      retryDelayMs: 1,
      runSingleReportFn,
    });

    await service.enqueueReport("https://scam.example/retry");
    // Wait for background queue microtasks to drain
    await new Promise((r) => setTimeout(r, 30));

    expect(runSingleReportFn).toHaveBeenCalledTimes(2);
    const successFinish = mockQuery.mock.calls.find(
      ([sql, params]) =>
        String(sql).includes("UPDATE report_submissions") &&
        Array.isArray(params) &&
        params[1] === "success"
    );
    expect(successFinish).toBeDefined();
    expect(successFinish![1][5]).toBe(
      "CSD USER_REPORT verified (screenshot: yes, score: 0)"
    );
    expect(JSON.parse(String(successFinish![1][8]))).toMatchObject({
      attempts: 2,
      csd_ping_verified: true,
    });

    await service.close();
  });

  it("does not retry when Chrome already flagged the site with an interstitial", async () => {
    const runSingleReportFn = vi.fn(
      async (): Promise<ChromeUnsafeSiteRunResult> => ({
        status: "skipped",
        reason: "already_flagged_by_safe_browsing",
        responseSnippet: "Skipped: already flagged by Safe Browsing",
      })
    );

    const service = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      sleepFn: async () => {},
      runSingleReportFn,
    });

    await service.enqueueReport("https://flagged.example/");
    await new Promise((r) => setTimeout(r, 20));

    expect(runSingleReportFn).toHaveBeenCalledTimes(1);
    const finishCall = mockQuery.mock.calls.find(
      ([sql, params]) =>
        String(sql).includes("UPDATE report_submissions") &&
        Array.isArray(params) &&
        params[1] === "skipped"
    );
    expect(finishCall).toBeDefined();
    expect(finishCall![1][5]).toBe("Skipped: already flagged by Safe Browsing");
    expect(JSON.parse(String(finishCall![1][8]))).toMatchObject({
      reason: "already_flagged_by_safe_browsing",
    });

    await service.close();
  });

  it("leaves response_snippet null on terminal error so /report_log displays error_message", async () => {
    const runSingleReportFn = vi.fn(
      async (): Promise<ChromeUnsafeSiteRunResult> => ({
        status: "error",
        errorMessage: "no USER_REPORT ping",
      })
    );

    const service = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      sleepFn: async () => {},
      retryDelayMs: 1,
      runSingleReportFn,
    });

    await service.enqueueReport("https://broken.example/");
    await new Promise((r) => setTimeout(r, 30));

    const errorFinish = mockQuery.mock.calls.find(
      ([sql, params]) =>
        String(sql).includes("UPDATE report_submissions") &&
        Array.isArray(params) &&
        params[1] === "error"
    );
    expect(errorFinish).toBeDefined();
    expect(errorFinish![1][5]).toBeNull();
    expect(errorFinish![1][6]).toBe("no USER_REPORT ping");

    await service.close();
  });

  it("coordinates pauseForRotation and resume around in-flight and queued reports", async () => {
    const started: string[] = [];
    let releaseFirst!: () => void;
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const runSingleReportFn = vi.fn(
      async (url: string): Promise<ChromeUnsafeSiteRunResult> => {
        started.push(url);
        if (url.endsWith("/first")) {
          await firstGate;
        }
        return { status: "success", metadata: { csd_ping_verified: true } };
      }
    );

    const service = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      sleepFn: (ms) => new Promise((r) => setTimeout(r, ms === 500 ? 10 : ms)),
      runSingleReportFn,
    });

    await service.enqueueReport("https://scam.example/first");
    await service.enqueueReport("https://scam.example/second");
    await new Promise((r) => setTimeout(r, 15));

    let pauseResolved = false;
    const pausePromise = service.pauseForRotation(5000).then(() => {
      pauseResolved = true;
    });

    await new Promise((r) => setTimeout(r, 15));
    expect(pauseResolved).toBe(false);
    expect(started).toEqual(["https://scam.example/first"]);

    // Let first finish -> pauseForRotation resolves, while second stays held until resume()
    releaseFirst();
    await pausePromise;
    expect(pauseResolved).toBe(true);
    await new Promise((r) => setTimeout(r, 25));
    expect(started).toEqual(["https://scam.example/first"]);

    service.resume();
    await new Promise((r) => setTimeout(r, 40));
    expect(started).toEqual([
      "https://scam.example/first",
      "https://scam.example/second",
    ]);

    await service.close();
  });

  it("handles AT-SPI menu errors, retries once, and fails clearly if dialog never opens", async () => {
    const env = buildChromeUnsafeSiteEnv({}, "/home/node");
    const failingDriver: AtSpiMenuDriver = {
      findMainBrowserPid: vi.fn(async () => 12345),
      openReportUnsafeSiteMenu: vi.fn(async () => {
        throw new Error("Chrome overflow menu button not found in AT-SPI tree");
      }),
    };

    const service = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      menuDriver: failingDriver,
      sleepFn: async () => {},
      dialogOpenPollTimeoutMs: 5,
    });

    const fakeCdp = {
      send: vi.fn(async () => ({ targetInfos: [] })),
    };

    await expect(
      (service as any).openReportUnsafeSiteDialog(fakeCdp, 12345, env)
    ).rejects.toThrow(/AT-SPI menu navigation failed/i);
    expect(failingDriver.openReportUnsafeSiteMenu).toHaveBeenCalledTimes(2);

    const noDialogDriver: AtSpiMenuDriver = {
      findMainBrowserPid: vi.fn(async () => 12345),
      openReportUnsafeSiteMenu: vi.fn(async () => {}),
    };
    const service2 = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      menuDriver: noDialogDriver,
      sleepFn: async () => {},
      dialogOpenPollTimeoutMs: 5,
    });

    await expect(
      (service2 as any).openReportUnsafeSiteDialog(fakeCdp, 12345, env)
    ).rejects.toThrow(
      /Failed to open chrome:\/\/feedback\/report-unsafe-site via AT-SPI/
    );
    expect(noDialogDriver.openReportUnsafeSiteMenu).toHaveBeenCalledTimes(2);

    let driverCalls = 0;
    const transientDriver: AtSpiMenuDriver = {
      findMainBrowserPid: vi.fn(async () => 12345),
      openReportUnsafeSiteMenu: vi.fn(async () => {
        driverCalls++;
        if (driverCalls === 1) {
          throw new Error("Help menu item not found");
        }
      }),
    };
    const targetCdp = {
      send: vi.fn(async () => ({
        targetInfos: [
          {
            targetId: "t-1",
            type: "other",
            url: "chrome://feedback/report-unsafe-site",
          },
        ],
      })),
    };
    const service3 = new ChromeUnsafeSiteReportService({
      readConfigFn: async () => mockConfig(),
      menuDriver: transientDriver,
      sleepFn: async () => {},
      dialogOpenPollTimeoutMs: 50,
    });

    const target = await (service3 as any).openReportUnsafeSiteDialog(
      targetCdp,
      12345,
      env
    );
    expect(target.targetId).toBe("t-1");
    expect(transientDriver.openReportUnsafeSiteMenu).toHaveBeenCalledTimes(2);
  });
});
