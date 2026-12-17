import { describe, expect, it } from "vitest";
import {
  classifyPopupTarget,
  createAdSpyGlassTarget,
  createPopunderTarget,
  DEFAULT_ADSPYGLASS_MAX_CLICKS,
  DEFAULT_ADSPYGLASS_MAX_POPUPS,
  detectPopunderNetworks,
  FALLBACK_ADSPYGLASS_TARGETS,
  resolveAdSpyGlassTargets,
  resolvePopunderTargets,
} from "../../src/utils/popunderDetection.js";
import {
  isHunterEnabled,
  validateAdSpyGlassTargets,
  validatePopunderTargets,
  type Config,
} from "../../src/config.js";

describe("classifyPopupTarget", () => {
  it("classifies a classic popunder (new tab leaves publisher)", () => {
    expect(
      classifyPopupTarget(
        "https://reallifecam.to/video/123",
        "https://reallifecam.to/video/123",
        "https://ad.tracker.example/click?id=1",
      ),
    ).toEqual({ kind: "popunder", adTarget: "new_page" });
  });

  it("classifies a tabunder (new tab stays on publisher, original tab hijacked to ad)", () => {
    expect(
      classifyPopupTarget(
        "https://reallifecam.to/video/123",
        "https://scam-tds.example/go",
        "https://www.reallifecam.to/video/123",
      ),
    ).toEqual({ kind: "tabunder", adTarget: "original_page" });
  });

  it("treats internal navigation and about:blank without off-origin exit as internal", () => {
    expect(
      classifyPopupTarget(
        "https://reallifecam.to/video/123",
        "https://reallifecam.to/video/123",
        "https://reallifecam.to/video/456",
      ),
    ).toEqual({ kind: "internal", adTarget: null });

    expect(
      classifyPopupTarget(
        "https://reallifecam.to/video/123",
        "https://reallifecam.to/video/123",
        "about:blank",
      ),
    ).toEqual({ kind: "internal", adTarget: null });
  });
});

describe("detectPopunderNetworks", () => {
  it("detects AdSpyGlass markers cleanly", () => {
    const html = `
      <script async src="//cdn.tapioni.com/asg_embed.js"></script>
      <div data-asg-ins data-spots="123456"></div>
    `;
    const result = detectPopunderNetworks(html);
    expect(result.networks).toEqual(["adspyglass"]);
    expect(result.matches.adspyglass).toContain("cdn.tapioni.com");
    expect(result.matches.adspyglass).toContain("asg_embed");
    expect(result.matches.adspyglass).toContain("data-asg-ins");
    expect(result.matches.adspyglass).toContain("data-spots");
  });

  it("detects direct ExoClick markers cleanly", () => {
    const html = `
      <script async src="https://a.magsrv.com/ad-provider.js"></script>
      <ins class="eas6a97888e" data-zoneid="555"></ins>
      <script>(AdProvider = window.AdProvider || []).push({"serve": {}});</script>
    `;
    const result = detectPopunderNetworks(html);
    expect(result.networks).toEqual(["exoclick"]);
    expect(result.matches.exoclick).toContain("a.magsrv.com");
  });

  it("detects TrafficStars markers cleanly", () => {
    const html = `
      <script src="//cdn.tsyndicate.com/sdk/v1/p.js"></script>
      <script>TSPopunder({ spot: "abc123" });</script>
    `;
    const result = detectPopunderNetworks(html);
    expect(result.networks).toEqual(["trafficstars"]);
    expect(result.matches.trafficstars).toContain("cdn.tsyndicate.com");
    expect(result.matches.trafficstars).toContain("sdk/v1/p.js");
    expect(result.matches.trafficstars).toContain("TSPopunder");
  });

  it("detects ClickAdilla markers cleanly", () => {
    const html = `
      <script async src="https://js.wpadmngr.com/static/adManager.js" data-admpid="123456"></script>
    `;
    const result = detectPopunderNetworks(html);
    expect(result.networks).toEqual(["clickadilla"]);
    expect(result.matches.clickadilla).toContain("js.wpadmngr.com");
    expect(result.matches.clickadilla).toContain("adManager.js");
    expect(result.matches.clickadilla).toContain("data-admpid");
  });

  it("detects HilltopAds markers cleanly", () => {
    const html = `
      <meta name="hilltopads-site-verification" content="abc123" />
      <script>(function(x){var d=document,s=d.createElement('script'),l=d.scripts[d.scripts.length-1];s.settings=x||{};s.src="//bruisedpollution.com/b.js";s.referrerPolicy='no-referrer-when-downgrade';l.parentNode.insertBefore(s,l);})({})</script>
    `;
    const result = detectPopunderNetworks(html);
    expect(result.networks).toEqual(["hilltopads"]);
    expect(result.matches.hilltopads).toContain("hilltopads-site-verification");
    expect(result.matches.hilltopads).toContain("bruisedpollution.com");
    expect(result.matches.hilltopads).toContain("hilltopads-inline-loader");
  });

  it("detects both networks when present and returns empty on clean HTML", () => {
    const both = detectPopunderNetworks(
      '<script src="//cdn.tapioni.com/v2-banner.js"></script><script src="//a.realsrv.com/ad.js"></script>',
    );
    expect(both.networks).toEqual(["adspyglass", "exoclick"]);

    const clean = detectPopunderNetworks("<html><body><h1>Hello world</h1></body></html>");
    expect(clean.networks).toEqual([]);
  });
});

describe("AdSpyGlass target resolution and validation", () => {
  it("falls back to default targets when omitted or empty", () => {
    const resolved = resolveAdSpyGlassTargets();
    expect(resolved).toHaveLength(FALLBACK_ADSPYGLASS_TARGETS.length);
    expect(resolved[0].maxClicks).toBe(DEFAULT_ADSPYGLASS_MAX_CLICKS);
    expect(resolved[0].maxPopups).toBe(DEFAULT_ADSPYGLASS_MAX_POPUPS);
  });

  it("deduplicates URLs and preserves object overrides", () => {
    const targets = resolveAdSpyGlassTargets([
      "https://www.Example.test/",
      "https://www.example.test",
      {
        name: "custom-site",
        url: "https://other.test/videos",
        clickSelector: "video.main",
        maxClicks: 3,
        maxPopups: 2,
      },
    ]);
    expect(targets).toHaveLength(2);
    expect(targets[0].name).toBe("example.test");
    expect(targets[1]).toEqual(
      createAdSpyGlassTarget({
        name: "custom-site",
        url: "https://other.test/videos",
        clickSelector: "video.main",
        maxClicks: 3,
        maxPopups: 2,
      }),
    );
  });

  it("rejects invalid adspyglassTargets config entries", () => {
    expect(() =>
      validateAdSpyGlassTargets([
        "https://reallifecam.to/",
        { url: "https://camcaps.tv/", maxClicks: 4, maxPopups: 2 },
      ]),
    ).not.toThrow();

    expect(() => validateAdSpyGlassTargets("not-array")).toThrow(/array/);
    expect(() => validateAdSpyGlassTargets(["ftp://bad.test/"])).toThrow(/http or https/);
    expect(() => validateAdSpyGlassTargets(["not a url"])).toThrow(/invalid URL/);
    expect(() =>
      validateAdSpyGlassTargets([{ url: "https://ok.test/", maxClicks: 0 }]),
    ).toThrow(/maxClicks/);
    expect(() =>
      validateAdSpyGlassTargets([{ url: "https://ok.test/", maxPopups: -1 }]),
    ).toThrow(/maxPopups/);
  });

  it("supports exoclickTargets validation, triggerOnHomepage, and default-disabled opt-in", () => {
    expect(() =>
      validatePopunderTargets(
        [
          "https://exo-site.test/",
          {
            url: "https://homepage-pop.test/",
            triggerOnHomepage: true,
            maxClicks: 2,
            maxPopups: 1,
          },
        ],
        "exoclickTargets",
      ),
    ).not.toThrow();

    expect(() =>
      validatePopunderTargets(
        [{ url: "https://ok.test/", triggerOnHomepage: "yes" }],
        "exoclickTargets",
      ),
    ).toThrow(/exoclickTargets\[0\]\.triggerOnHomepage/);

    const resolved = resolvePopunderTargets([
      { url: "https://homepage-pop.test/", triggerOnHomepage: true },
    ]);
    expect(resolved[0]).toEqual(
      createPopunderTarget({
        url: "https://homepage-pop.test/",
        triggerOnHomepage: true,
      }),
    );
    expect(resolved[0].triggerOnHomepage).toBe(true);

    const minimalConfig = {} as Config;
    expect(isHunterEnabled(minimalConfig, "exoclick")).toBe(false);
    expect(isHunterEnabled(minimalConfig, "trafficstars")).toBe(false);
    expect(isHunterEnabled(minimalConfig, "clickadilla")).toBe(false);
    expect(isHunterEnabled(minimalConfig, "hilltopads")).toBe(false);
    expect(isHunterEnabled(minimalConfig, "search")).toBe(false);
    expect(isHunterEnabled(minimalConfig, "pornhub")).toBe(false);
    expect(
      isHunterEnabled({ hunters: { exoclick: true } } as Config, "exoclick"),
    ).toBe(true);
    expect(
      isHunterEnabled(
        { hunters: { trafficstars: true } } as Config,
        "trafficstars",
      ),
    ).toBe(true);
    expect(
      isHunterEnabled(
        { hunters: { clickadilla: true } } as Config,
        "clickadilla",
      ),
    ).toBe(true);
    expect(
      isHunterEnabled(
        { hunters: { hilltopads: true } } as Config,
        "hilltopads",
      ),
    ).toBe(true);
  });
});
