import { fetch, ProxyAgent } from "undici";
import { readConfig } from "../../config.js";
import { RedirectType } from "../../redirectType.js";
import { userAgentService } from "../browser/userAgentService.js";
import { browserRedirectService } from "./browserRedirectService.js";
import type { ClassifyUrlOptions } from "../classification/aiClassifierService.js";

/**
 * Maps a redirect strategy to the matching in-place classification options
 * (same proxy + referer, media/font blocked, and redirect-settle wait) for
 * session/IP-bound landing pages such as Binom `lp_key` destinations.
 */
export function getInPlaceClassifyOptions(
  redirectType: RedirectType
): ClassifyUrlOptions {
  switch (redirectType) {
    case RedirectType.BrowserRedirectPornhub:
      return {
        proxy: "main",
        referer: "https://www.pornhub.com/",
        blockMediaAndFonts: true,
        waitForRedirectSettle: true,
      };
    case RedirectType.BrowserRedirectHunterProxy:
      return {
        proxy: "hunter",
        blockMediaAndFonts: true,
        waitForRedirectSettle: true,
      };
    case RedirectType.BrowserRedirect:
    case RedirectType.HTTP:
    default:
      return {
        proxy: "main",
        blockMediaAndFonts: true,
        waitForRedirectSettle: true,
      };
  }
}

export async function handleRedirect(
  redirectUrl: string,
  redirectType: RedirectType,
): Promise<string | null> {
  let location: string | null = null;

  // Step 1: Get the destination URL based on redirect type
  switch (redirectType) {
    case RedirectType.HTTP:
      location = await httpRedirect(redirectUrl);
      break;
    case RedirectType.BrowserRedirect:
      location = await browserRedirectService.handleRedirect(redirectUrl);
      break;
    case RedirectType.BrowserRedirectPornhub:
      location = await browserRedirectService.handleRedirect(redirectUrl, "https://www.pornhub.com/");
      break;
    case RedirectType.BrowserRedirectHunterProxy:
      location = await browserRedirectService.handleRedirect(redirectUrl, undefined, true);
      break;
    default:
      console.warn(`Redirect type ${redirectType} is not supported yet`);
      throw new Error("Redirect type not supported");
  }

  return location;
}

async function httpRedirect(redirectUrl: string): Promise<string | null> {
  const { proxy } = await readConfig();
  const proxyAgent = new ProxyAgent(proxy);

  // fail hard if the user agent is not available - this ensures this is properly fixed
  const userAgent = await userAgentService.getUserAgent();
  if (userAgent == null) {
    throw new Error("Failed to get user agent");
  }

  // check redirect through proxy
  const response = await fetch(redirectUrl, {
    method: "GET",
    dispatcher: proxyAgent,
    redirect: "manual",
    headers: {
      "User-Agent": userAgent,
    },
  });

  return response.headers.get("location");
}
