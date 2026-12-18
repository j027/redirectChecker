import { describe, it, expect } from "vitest";
// hunterService must load first: it instantiates the hunters and the
// hunterService <-> adsenseHunter cycle deadlocks if the hunter loads first.
import "../../../src/services/hunters/hunterService.js";
import {
  AdClickCandidate,
  createAdsenseTarget,
  DEFAULT_ADSENSE_TARGET,
  ExtractedAdLink,
  GENERIC_GPT_ADSENSE_FILLED_SELECTOR,
  GENERIC_GPT_ADSENSE_FRAME_SELECTOR,
  GREETINGS_123_TARGET,
  MAX_ADS_PER_CYCLE,
  rankAdCandidates,
  rankAdCandidatesOrdered,
  resolveAdsenseTargets,
  selectLinksForCycle,
} from "../../../src/services/hunters/adsenseHunter.js";
import { validateAdsenseTargets } from "../../../src/config.js";
import {
  canonicalizeAdDestinationForDedupe,
  extractAdDestinationUrl,
} from "../../../src/utils/urlUtils.js";

function candidate(overrides: Partial<AdClickCandidate>): AdClickCandidate {
  return {
    text: "",
    href: null,
    area: 10000,
    hasImage: false,
    visible: true,
    ...overrides,
  };
}

describe("rankAdCandidates", () => {
  it("prefers CTA text over a larger image anchor", () => {
    const candidates = [
      candidate({ text: "truck photo", href: "https://scam.example/a", hasImage: true, area: 90000 }),
      candidate({ text: "C0ntinue to our site", href: "https://scam.example/landing", area: 5000 }),
    ];

    expect(rankAdCandidates(candidates)).toBe(1);
  });

  it("never picks AdChoices or privacy links", () => {
    const candidates = [
      candidate({ text: "i", href: "https://adssettings.google.com/whythisad", area: 196 }),
      candidate({ text: "AdChoices", href: "https://www.google.com/settings/ads", area: 5000 }),
      candidate({ text: "privacy", href: "https://admaster.cc/privacy", area: 5000 }),
    ];

    expect(rankAdCandidates(candidates)).toBeNull();
  });

  it("ignores tiny and invisible candidates", () => {
    const candidates = [
      candidate({ text: "Download", href: "https://scam.example/a", area: 100 }),
      candidate({ text: "Download", href: "https://scam.example/b", area: 40000, visible: false }),
    ];

    expect(rankAdCandidates(candidates)).toBeNull();
  });

  it("returns null when there are no candidates", () => {
    expect(rankAdCandidates([])).toBeNull();
  });
});

describe("rankAdCandidatesOrdered", () => {
  it("orders CTA links before larger non-CTA links", () => {
    const candidates = [
      candidate({ text: "truck photo", href: "https://scam.example/a", hasImage: true, area: 90000 }),
      candidate({ text: "Download now", href: "https://scam.example/b", area: 5000 }),
    ];

    expect(rankAdCandidatesOrdered(candidates)).toEqual([1, 0]);
  });
});

describe("123greetings target", () => {
  it("is the default AdSense target", () => {
    expect(DEFAULT_ADSENSE_TARGET).toBe(GREETINGS_123_TARGET);
    expect(GREETINGS_123_TARGET.url).toBe("https://www.123greetings.com/");
  });

  it("waits for a filled GPT slot and scans ad-slot frames", () => {
    expect(GREETINGS_123_TARGET.filledSlotSelector).toContain(
      "div#div-gpt-mrec1[data-google-query-id]",
    );
    expect(GREETINGS_123_TARGET.adFrameSelector).toContain(
      'iframe[name^="google_ads_iframe_"]',
    );
    expect(GREETINGS_123_TARGET.waitUntil).toBe("domcontentloaded");
  });
});

describe("adsense target resolution & validation", () => {
  it("falls back to DEFAULT_ADSENSE_TARGET when config is omitted or empty", () => {
    expect(resolveAdsenseTargets(undefined)).toEqual([DEFAULT_ADSENSE_TARGET]);
    expect(resolveAdsenseTargets([])).toEqual([DEFAULT_ADSENSE_TARGET]);
  });

  it("normalizes plain URL strings with generic GPT/AdSense selectors", () => {
    const targets = resolveAdsenseTargets([
      "https://www.123greetings.com/",
      "https://www.dictionary.com/",
    ]);
    expect(targets[0]).toEqual(GREETINGS_123_TARGET);
    expect(targets[1].name).toBe("dictionary.com");
    expect(targets[1].url).toBe("https://www.dictionary.com/");
    expect(targets[1].filledSlotSelector).toBe(GENERIC_GPT_ADSENSE_FILLED_SELECTOR);
    expect(targets[1].adFrameSelector).toBe(GENERIC_GPT_ADSENSE_FRAME_SELECTOR);
  });

  it("preserves custom target overrides", () => {
    const custom = createAdsenseTarget({
      name: "solitaire",
      url: "https://example.test/game",
      consentSelector: "#accept",
      postFillSettleMs: 3500,
    });
    expect(custom.name).toBe("solitaire");
    expect(custom.consentSelector).toBe("#accept");
    expect(custom.postFillSettleMs).toBe(3500);
  });

  it("validates adsenseTargets config entries", () => {
    expect(() =>
      validateAdsenseTargets([
        "https://www.123greetings.com/",
        { url: "https://example.test/", waitUntil: "domcontentloaded", postFillSettleMs: 1500 },
      ])
    ).not.toThrow();

    expect(() => validateAdsenseTargets("not-an-array")).toThrow(/array/);
    expect(() => validateAdsenseTargets(["ftp://example.test/"])).toThrow(/http or https/);
    expect(() => validateAdsenseTargets(["not a url"])).toThrow(/invalid URL/);
    expect(() =>
      validateAdsenseTargets([{ url: "https://example.test/", postFillSettleMs: -1 }])
    ).toThrow(/postFillSettleMs/);
  });
});

describe("unwrapped query param preservation & multi-slot selection", () => {
  it("preserves landing-page tracking params on unwrapped adurl while deduping identically", () => {
    const wrappedA =
      "https://adclick.g.doubleclick.net/pcs/click?adurl=" +
      encodeURIComponent("https://landing.example/offer?gclid=aaa&utm_source=gdn&camp=1");
    const wrappedB =
      "https://adclick.g.doubleclick.net/pcs/click?adurl=" +
      encodeURIComponent("https://landing.example/offer?gclid=bbb&utm_source=gdn&camp=1");

    const extractedA = extractAdDestinationUrl(wrappedA, {
      fallbackToRawHref: true,
      stripTrackingParams: false,
    });
    const extractedB = extractAdDestinationUrl(wrappedB, {
      fallbackToRawHref: true,
      stripTrackingParams: false,
    });

    expect(extractedA?.source).toBe("adurl");
    expect(extractedA?.url).toContain("gclid=aaa");
    expect(extractedA?.url).toContain("utm_source=gdn");
    expect(canonicalizeAdDestinationForDedupe(extractedA!.url)).toBe(
      canonicalizeAdDestinationForDedupe(extractedB!.url),
    );
  });

  it("selects up to maxAds unseen links and skips recently-seen clean ads", () => {
    const links: ExtractedAdLink[] = [
      { url: "https://manageengine.example/promo?gclid=1", source: "adurl", text: "Visit" },
      { url: "https://fresh1.example/a?gclid=2", source: "adurl", text: "Continue" },
      { url: "https://fresh2.example/b", source: "adurl", text: "Download" },
      { url: "https://fresh3.example/c", source: "raw", text: "" },
      { url: "https://fresh4.example/d", source: "raw", text: "" },
    ];
    const recentClean = new Set([
      canonicalizeAdDestinationForDedupe("https://manageengine.example/promo?gclid=999"),
    ]);

    const picked = selectLinksForCycle(links, recentClean, MAX_ADS_PER_CYCLE);
    expect(picked.map((l) => l.url)).toEqual([
      "https://fresh1.example/a?gclid=2",
      "https://fresh2.example/b",
      "https://fresh3.example/c",
    ]);
  });

  it("falls back to at most one link when all links were seen clean recently", () => {
    const links: ExtractedAdLink[] = [
      { url: "https://seen1.example/", source: "adurl", text: "Visit" },
      { url: "https://seen2.example/", source: "adurl", text: "Visit" },
    ];
    const recentClean = new Set([
      canonicalizeAdDestinationForDedupe("https://seen1.example/"),
      canonicalizeAdDestinationForDedupe("https://seen2.example/"),
    ]);

    const picked = selectLinksForCycle(links, recentClean, MAX_ADS_PER_CYCLE);
    expect(picked).toHaveLength(1);
    expect(picked[0].url).toBe("https://seen1.example/");
  });
});
