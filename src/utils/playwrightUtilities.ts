import { Page, Browser, BrowserContext, Frame, Request, Response } from "patchright";
import { readConfig } from "../config.js";
import crypto from 'crypto';
import { WebGLConfig, getRandomWebGLConfig } from './webglConfigs.js';

export async function blockMailtoLinks(page: Page) {
  await page.addInitScript(() => {
    document.addEventListener(
      'click',
      (e) => {
        const a = (e.target as Element).closest('a');
        if (a?.getAttribute('href')?.startsWith('mailto:')) {
          e.preventDefault();
          e.stopImmediatePropagation();
        }
      },
      true
    );
  });
}

export async function blockGoogleAnalytics(page: Page) {
  await page.route("https://www.google-analytics.com/g/collect*", (route) => {
    route.fulfill({
      status: 204,
      body: "",
    });
  });
}

/**
 * Dispatches a DOM event so that main-world listeners receive it.
 *
 * Patchright evaluates JavaScript in an isolated execution context, and an
 * event dispatched from that context does not reliably reach listeners that
 * page scripts registered in the main world. Injecting a script element runs
 * the dispatch in the main world instead.
 */
export async function dispatchMainWorldEvent(
  page: Page,
  eventName: string
): Promise<void> {
  await page.evaluate((name: string) => {
    const script = document.createElement("script");
    script.textContent = `window.dispatchEvent(new Event(${JSON.stringify(name)}));`;
    (document.head || document.documentElement).appendChild(script);
    script.remove();
  }, eventName);
}

export async function blockPageResources(page: Page) {
  try {
    // attempt using playwright handlers first
    // block all images, fonts, stylesheets, and media
    await page.route("**/*", (route) => {
      switch (route.request().resourceType()) {
        case "image":
        case "font":
        case "stylesheet":
        case "media":
          route.abort();
          break;
        default:
          route.continue();
      }
    });
  } catch (error) {
    console.error(`Failed to set up resource blocking: ${error}`);
  }
}

/**
 * Blocks heavy media (scareware audio/video) and web fonts while keeping
 * stylesheets and images so visual classifiers (ONNX + Drex) and screenshots
 * render accurately with minimal proxy bandwidth.
 */
export async function blockMediaAndFonts(page: Page) {
  try {
    await page.route("**/*", (route) => {
      switch (route.request().resourceType()) {
        case "font":
        case "media":
          route.abort();
          break;
        default:
          route.continue();
      }
    });
  } catch (error) {
    console.error(`Failed to set up media/font blocking: ${error}`);
  }
}

export type ProxyTarget = "main" | "hunter" | "classifier";

export async function parseProxy(target: ProxyTarget = "main"): Promise<{server: string, username?: string, password?: string}> {
  const config = await readConfig();
  const proxy =
    target === "hunter"
      ? config.hunterProxy
      : target === "classifier"
        ? config.classifierProxy
        : config.proxy;

  if (typeof proxy !== "string" || proxy.trim() === "") {
    throw new Error(`Missing "${target}" proxy configuration in config.json`);
  }

  // Parse proxy URL to extract username and password
  let server = proxy;
  let username = undefined;
  let password = undefined;

  try {
    const proxyUrl = new URL(proxy);

    // Check if there are auth credentials in the URL
    if (proxyUrl.username || proxyUrl.password) {
      username = decodeURIComponent(proxyUrl.username);
      password = decodeURIComponent(proxyUrl.password);

      // Reconstruct proxy URL without auth for server parameter
      server = `${proxyUrl.protocol}//${proxyUrl.host}${proxyUrl.pathname}${proxyUrl.search}`;
    }
  } catch (err) {
    console.error(`Failed to parse proxy URL: ${err}`);
  }

  return { server, username, password };
}

// most of the code below is based on puppeteer extra stealth
// https://github.com/berstend/puppeteer-extra/tree/master/packages/puppeteer-extra-plugin-stealth/evasions

export function processUserAgent(userAgent: string): string {
  // Strip headless identifier if present
  let ua = userAgent.replace('HeadlessChrome/', 'Chrome/');
  
  // Replace any platform info with Windows
  if (ua.includes('Linux') && !ua.includes('Android')) {
    ua = ua.replace(/\(([^)]+)\)/, '(Windows NT 10.0; Win64; x64)');
  } else if (ua.includes('Mac OS X')) {
    ua = ua.replace(/\(([^)]+)\)/, '(Windows NT 10.0; Win64; x64)');
  }
  
  return ua;
}

function generateBrandData(version: string): Array<{brand: string, version: string}> {
  const majorVersion = version.split('.')[0];
  
  const seed = parseInt(majorVersion, 10);
  const order = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0]
  ][seed % 6];
  
  // Create placeholder for brands
  const brands = new Array(3);
  
  // Greased brand string rotates based on major version (matches Chromium source)
  // See: chromium/src/components/embedder_support/user_agent_utils.cc
  const greasedBrands = [
    "Not/A)Brand", "Not A;Brand", "Not.A/Brand",
    "Not)A;Brand", "Not A Brand"
  ];
  const greasedVersions = ["8", "99.0.0.0"];
  
  // Fill in the brands according to the calculated order
  brands[order[0]] = { brand: greasedBrands[seed % 5], version: greasedVersions[seed % 2] };
  brands[order[1]] = { brand: "Chromium", version: majorVersion };
  brands[order[2]] = { brand: "Google Chrome", version: majorVersion };
  
  return brands;
}


/**
 * Derives Chrome's reduced Windows desktop User-Agent string directly from
 * `browser.version()`, failing closed if the version cannot be parsed.
 *
 * Passing this string to `browser.newContext({ userAgent })` ensures Chrome
 * sends both the Windows `User-Agent` and `Sec-CH-UA-Platform: "Windows"` on
 * the very first HTTP packet of newly spawned popup tabs before any per-page
 * CDP hook can attach.
 */
export function buildWindowsUserAgentFromBrowser(
  browser: Pick<Browser, "version">
): string {
  const version =
    typeof browser?.version === "function" ? browser.version() : "";
  const match = version.match(/(?:^|\/)(\d+)(?:\.\d+)*/);
  if (!match || !match[1]) {
    throw new Error(
      `Could not determine Chrome major version from browser version "${version}"`
    );
  }

  return `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${match[1]}.0.0.0 Safari/537.36`;
}

export function buildWebGLSpoofScript(webGLConfig: WebGLConfig): string {
  // Injected as a string on purpose: bundlers (esbuild keepNames) wrap
  // object-property function expressions with a __name helper that does not
  // exist in the page when addInitScript serializes the function, which aborts
  // the payload before anything is patched.
  return `(function () {
    var vendor = ${JSON.stringify(webGLConfig.vendor)};
    var renderer = ${JSON.stringify(webGLConfig.renderer)};

    var applySpoof = function (target, ctx, args) {
      var param = (args || [])[0];
      // UNMASKED_VENDOR_WEBGL / UNMASKED_RENDERER_WEBGL
      if (param === 37445) return vendor;
      if (param === 37446) return renderer;
      return Reflect.apply(target, ctx, args);
    };

    var patch = function (proto) {
      if (proto == null) return;
      try {
        var original = proto.getParameter;
        proto.getParameter = new Proxy(original, { apply: applySpoof });
      } catch (e) {}
    };

    patch(typeof WebGLRenderingContext !== 'undefined' ? WebGLRenderingContext.prototype : null);
    patch(typeof WebGL2RenderingContext !== 'undefined' ? WebGL2RenderingContext.prototype : null);
  })();`;
}

export function buildWindowsPlatformSpoofScript(): string {
  return `(function () {
    try {
      var proto = typeof Navigator !== 'undefined' ? Navigator.prototype : null;
      if (proto != null) {
        Object.defineProperty(proto, 'platform', {
          get: function () { return 'Win32'; },
          configurable: true
        });
      }
    } catch (e) {}
  })();`;
}

export async function spoofWebGL(
  page: Page,
  config?: WebGLConfig
): Promise<void> {
  // If no specific config is provided, pick a random one
  const webGLConfig = config || getRandomWebGLConfig();
  await page.addInitScript(buildWebGLSpoofScript(webGLConfig));
}

export interface WindowsChromeContext {
  context: BrowserContext;
  userAgent: string;
  webGLConfig: WebGLConfig;
}

/**
 * Creates a BrowserContext pre-configured to appear as Windows Chrome across
 * all pages, iframes, and newly spawned popup tabs from the very first packet:
 * - Context-level `userAgent` sets both `User-Agent` and `Sec-CH-UA-Platform: "Windows"`
 *   natively in Chromium before any popup request leaves the browser.
 * - Context-level init scripts set `navigator.platform = "Win32"` and a single
 *   consistent Windows WebGL GPU across the publisher tab and all popup tabs.
 */
export async function createWindowsChromeContext(
  browser: Browser,
  options?: Parameters<Browser["newContext"]>[0]
): Promise<WindowsChromeContext> {
  const userAgent = buildWindowsUserAgentFromBrowser(browser);
  const webGLConfig = getRandomWebGLConfig();
  const context = await browser.newContext({
    ...options,
    userAgent,
    locale: options?.locale ?? "en-US",
  });

  try {
    await context.addInitScript(buildWindowsPlatformSpoofScript());
    await context.addInitScript(buildWebGLSpoofScript(webGLConfig));
  } catch (error) {
    await context.close().catch(() => undefined);
    throw error;
  }

  return { context, userAgent, webGLConfig };
}

export interface WindowsUserAgentOverride {
  userAgent: string;
  platform: string;
  acceptLanguage: string;
  userAgentMetadata: {
    brands: Array<{ brand: string; version: string }>;
    fullVersion: string;
    platform: string;
    platformVersion: string;
    architecture: string;
    model: string;
    mobile: boolean;
  };
}

/**
 * Builds the CDP `Network.setUserAgentOverride` payload matching Windows Chrome.
 * Shared between page-level `spoofWindowsChrome()` and Service Worker CDP
 * overrides so tabs and background Service Workers expose identical UA and
 * Client Hints metadata.
 */
export function buildWindowsUserAgentOverride(
  actualUserAgent: string,
  fallbackBrowserVersion?: string
): WindowsUserAgentOverride {
  const userAgent = processUserAgent(actualUserAgent);
  const uaMatch = userAgent.match(/Chrome\/([\d|.]+)/);
  const versionMatch = fallbackBrowserVersion?.match(/(?:^|\/)([\d|.]+)/);
  const chromeVersion = uaMatch?.[1] ?? versionMatch?.[1];
  if (!chromeVersion) {
    throw new Error(
      `Could not determine Chrome version from user agent "${userAgent}" or browser version "${fallbackBrowserVersion ?? ""}"`
    );
  }

  const brands = generateBrandData(chromeVersion);
  return {
    userAgent,
    platform: "Win32",
    acceptLanguage: "en-US,en",
    userAgentMetadata: {
      brands,
      fullVersion: chromeVersion,
      platform: "Windows",
      // from https://textslashplain.com/2021/09/21/determining-os-platform-version/#:~:text=19%2E0%2E0
      platformVersion: "19.0.0",
      architecture: "x86",
      model: "",
      mobile: false,
    },
  };
}

export async function spoofWindowsChrome(
  context: BrowserContext,
  page: Page,
  providedUserAgent?: string,
  options?: { skipWebGL?: boolean }
): Promise<void> {
  const actualUserAgent = providedUserAgent ?? await page.evaluate(() => navigator.userAgent);
  const browser = context.browser();

  if (browser == null) {
    console.log("Browser is not initialized in the expected way - failed to create the windows context");
    return;
  }

  const override = buildWindowsUserAgentOverride(
    actualUserAgent,
    browser.version()
  );

  try {
    const cdpSession = await context.newCDPSession(page);
    await cdpSession.send('Network.setUserAgentOverride', override);
  } catch (error) {
    console.error("Failed to set user agent override via CDP:", error);
  }
  
  // Add WebGL spoofing with a random Windows-compatible configuration unless
  // already installed at the context level via createWindowsChromeContext().
  if (!options?.skipWebGL) {
    await spoofWebGL(page);
  }
}

export async function simulateRandomMouseMovements(
  page: Page,
  options = { maxX: 500, maxY: 500, minDrags: 3, maxDrags: 7 }
): Promise<void> {
  // Determine number of random drag operations
  const dragCount = crypto.randomInt(options.minDrags, options.maxDrags + 1);
  
  for (let i = 0; i < dragCount; i++) {
    const startX = crypto.randomInt(options.maxX + 1);
    const startY = crypto.randomInt(options.maxY + 1);
    await page.mouse.move(startX, startY);
    
    // Press mouse down to start dragging
    await page.mouse.down();
    
    // Make 3-6 random movements while dragging
    const moveCount = crypto.randomInt(3, 7);
    
    for (let j = 0; j < moveCount; j++) {
      const nextX = crypto.randomInt(options.maxX + 1);
      const nextY = crypto.randomInt(options.maxY + 1);
      
      await page.waitForTimeout(crypto.randomInt(50, 151));
      await page.mouse.move(nextX, nextY);
    }
    
    // Release mouse button to end drag
    await page.mouse.up();
    await page.waitForTimeout(crypto.randomInt(200, 501));
  }
}

export async function trackRedirectionPath(page: Page, startUrl: string) {
  const redirectionPath: Set<string> = new Set();

  // Only main-frame document navigations belong in the redirect path.
  // Subresource/iframe redirects are ad pixels and trackers, not destinations.
  function shouldRecord(url: string) {
    try {
      const { protocol } = new URL(url);
      return protocol === "http:" || protocol === "https:";
    } catch {
      return false;
    }
  }

  function recordRequestChain(request: Request) {
    const chain: string[] = [];
    let current: Request | null = request;
    while (current) {
      chain.push(current.url());
      current = current.redirectedFrom();
    }
    chain.reverse().forEach((url) => {
      if (shouldRecord(url)) {
        redirectionPath.add(url);
      }
    });
  }

  if (shouldRecord(startUrl)) {
    redirectionPath.add(startUrl);
  }

  // ------------------------------
  // 1) Attach Playwright Listeners Synchronously (before any CDP await)
  // ------------------------------
  const responseListener = (response: Response) => {
    // Only main-frame document navigations; a 302 on an image, script or
    // iframe is a tracker response, not a destination of the page.
    if (!response.request().isNavigationRequest()) {
      return;
    }
    if (response.frame() !== page.mainFrame()) {
      return;
    }

    // Backfill any prior 302 hops that fired before listeners attached.
    recordRequestChain(response.request());

    const status = response.status();
    if (status < 300 || status >= 400) {
      return;
    }

    const location = response.headers()["location"];
    if (!location) {
      return;
    }

    try {
      const fullUrl = new URL(location, response.url()).toString();
      if (shouldRecord(fullUrl)) {
        redirectionPath.add(fullUrl);
      }
    } catch (err) {
      console.error(`[DEBUG] Failed to parse location in responseListener`, err);
    }
  };

  const navigationListener = (frame: Frame) => {
    if (frame === page.mainFrame()) {
      const url = frame.url();
      if (shouldRecord(url)) {
        redirectionPath.add(url);
      }
    }
  };

  const requestListener = (request: Request) => {
    if (request.frame() === page.mainFrame() && request.isNavigationRequest()) {
      recordRequestChain(request);
    }
  };

  page.on("response", responseListener);
  page.on("framenavigated", navigationListener);
  page.on("request", requestListener);

  // ------------------------------
  // 2) CDP Setup for lower-level event tracking
  // ------------------------------
  try {
    const cdpClient = await page.context().newCDPSession(page);
    await cdpClient.send("Network.enable");
    await cdpClient.send("Page.enable");
    const frameTree = await cdpClient.send("Page.getFrameTree");
    const mainFrameId = frameTree.frameTree.frame.id;

    const isMainFrameDocument = (frameId?: string, type?: string) =>
      frameId === mainFrameId && type === "Document";

    // Fires when a request is about to be sent
    cdpClient.on("Network.requestWillBeSent", (event) => {
      if (!isMainFrameDocument(event.frameId, event.type)) {
        return;
      }

      // If this request was triggered by a redirect
      if (event.redirectResponse && event.redirectResponse.headers) {
        const headers = event.redirectResponse.headers;
        // Try to find 'Location' header
        const locationKey = Object.keys(headers).find((k) => k.toLowerCase() === "location");
        if (locationKey) {
          const locValue = headers[locationKey];
          try {
            const redirectUrl = new URL(locValue, event.redirectResponse.url).toString();
            if (shouldRecord(redirectUrl)) {
              redirectionPath.add(redirectUrl);
            }
          } catch (err) {
            console.error("[CDP] Failed to parse redirect URL in requestWillBeSent", err);
          }
        }
      }
    });

    // Fires when a response is received (headers available)
    cdpClient.on("Network.responseReceived", (event) => {
      if (!isMainFrameDocument(event.frameId, event.type)) {
        return;
      }

      const { url, status, headers } = event.response;

      if (status >= 300 && status < 400 && headers.location) {
        try {
          const fullUrl = new URL(headers.location, url).toString();
          if (shouldRecord(fullUrl)) {
            redirectionPath.add(fullUrl);
          }
        } catch (err) {
          console.error("[CDP] Failed to parse location in responseReceived", err);
        }
      }
    });
  } catch (err) {
    console.error("[CDP] Failed to enable network tracking:", err);
  }

  return {
    getPath: () => Array.from(redirectionPath),
  };
}

/**
 * Walks every text node in the live page DOM and replaces any IPv4 or IPv6
 * addresses with "[redacted]" before a screenshot is taken.  This prevents
 * server IP addresses rendered by tech support scams from
 * leaking in screenshots attached to abuse reports.
 *
 * Errors are silently swallowed so the screenshot flow is never interrupted.
 */
export async function redactIpAddressesFromPage(page: Page): Promise<void> {
  try {
    await page.evaluate(() => {
      // Matches IPv4 addresses (strict 0-255 per octet)
      const ipv4 = /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|\d{1,2})\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|\d{1,2})\b/g;
      // Matches IPv6: full, compressed (::1), and bracket-wrapped ([::1]) forms
      const ipv6 = /\[?(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}\]?/g;

      const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      let node: Node | null;
      while ((node = walker.nextNode()) !== null) {
        const text = node.textContent;
        if (text) {
          const redacted = text.replace(ipv4, "[redacted]").replace(ipv6, "[redacted]");
          if (redacted !== text) {
            node.textContent = redacted;
          }
        }
      }
    });
  } catch {
    // Never interrupt the screenshot flow
  }
}
