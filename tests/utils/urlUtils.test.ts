import { describe, it, expect } from "vitest";
import {
  canonicalizeAdDestinationForDedupe,
  cleanCloakerUrl,
  extractAdDestinationUrl,
  hasStrictRedirectToken,
  redactIpFromUrl,
  sanitizeUrlForPublicReport,
  unwrapYahooClickUrl,
} from "../../src/utils/urlUtils.js";

describe("redactIpFromUrl", () => {
  // ── IPv4 ──────────────────────────────────────────────────────────────────

  it("redacts an IPv4 address in a query parameter value", () => {
    const result = redactIpFromUrl("https://example.com/path?src=203.0.113.4");
    expect(result).toBe("https://example.com/path?src=%5Bredacted%5D");
  });

  it("redacts IPv4 addresses across multiple query parameters", () => {
    const result = redactIpFromUrl(
      "https://example.com/?a=1.2.3.4&b=clean&c=5.6.7.8"
    );
    const url = new URL(result);
    expect(url.searchParams.get("a")).toBe("[redacted]");
    expect(url.searchParams.get("b")).toBe("clean");
    expect(url.searchParams.get("c")).toBe("[redacted]");
  });

  it("does NOT redact the hostname even when it is an IPv4 address", () => {
    const result = redactIpFromUrl("https://198.51.100.1/page?q=1");
    expect(result).toContain("198.51.100.1");
  });

  it("does not alter a URL with no IP addresses", () => {
    const input = "https://example.com/path?foo=bar&baz=qux";
    expect(redactIpFromUrl(input)).toBe(input);
  });

  it("redacts an IPv4 address embedded inside a longer query value", () => {
    const result = redactIpFromUrl(
      "https://example.com/?ref=from-203.0.113.4-via-proxy"
    );
    const url = new URL(result);
    expect(url.searchParams.get("ref")).toBe("from-[redacted]-via-proxy");
  });

  // ── IPv6 ──────────────────────────────────────────────────────────────────

  it("redacts a full-form IPv6 address in a query parameter value", () => {
    const result = redactIpFromUrl(
      "https://example.com/?ip=2001:0db8:85a3:0000:0000:8a2e:0370:7334"
    );
    const url = new URL(result);
    expect(url.searchParams.get("ip")).toBe("[redacted]");
  });

  it("redacts a compressed IPv6 address (::1) in a query parameter value", () => {
    const result = redactIpFromUrl("https://example.com/?src=::1");
    const url = new URL(result);
    expect(url.searchParams.get("src")).toBe("[redacted]");
  });

  it("redacts a compressed IPv6 address in a query parameter value", () => {
    const result = redactIpFromUrl("https://example.com/?host=2001:db8::1");
    const url = new URL(result);
    expect(url.searchParams.get("host")).toBe("[redacted]");
  });

  it("redacts a bracket-wrapped IPv6 address in a query parameter value", () => {
    const result = redactIpFromUrl("https://example.com/?addr=%5B2001%3Adb8%3A%3A1%5D");
    const url = new URL(result);
    // The decoded value [2001:db8::1] should be redacted
    expect(url.searchParams.get("addr")).toBe("[redacted]");
  });

  it("does NOT redact the IPv6 hostname", () => {
    const result = redactIpFromUrl("https://[2001:db8::1]/page?q=1");
    expect(result).toContain("[2001:db8::1]");
  });

  // ── Edge cases ────────────────────────────────────────────────────────────

  it("returns the original string unchanged when the input is not a valid URL", () => {
    const input = "not-a-url";
    expect(redactIpFromUrl(input)).toBe(input);
  });

  it("returns the input unchanged when there are no query parameters", () => {
    const input = "https://example.com/path";
    expect(redactIpFromUrl(input)).toBe(input);
  });

  it("handles a URL with both an IPv4 and IPv6 in separate params", () => {
    const result = redactIpFromUrl(
      "https://example.com/?v4=192.168.1.1&v6=2001:db8::42"
    );
    const url = new URL(result);
    expect(url.searchParams.get("v4")).toBe("[redacted]");
    expect(url.searchParams.get("v6")).toBe("[redacted]");
  });
});

describe("extractAdDestinationUrl", () => {
  const stripOptions = {
    fallbackToRawHref: true,
    stripTrackingParams: true,
  };

  it("decodes the adurl destination and strips tracking parameters", () => {
    const href =
      "https://www.googleadservices.com/pagead/aclk?sa=L&ai=Cin-7rwOuao3" +
      "&sig=AOD64_0q&client=ca-pub-9560180491300958&nb=0" +
      "&adurl=https://www.chinafy.com/chinafy-vs-cdn%3Fgbraid%3D0AAAAACoFX8miIWq5BxLWPNY8_9tohy-_R" +
      "%26gad_source%3D5%26gad_campaignid%3D21297091895%26gclid%3DEAIaIQobChMIzYHb";

    expect(extractAdDestinationUrl(href, stripOptions)).toEqual({
      url: "https://www.chinafy.com/chinafy-vs-cdn?gbraid=0AAAAACoFX8miIWq5BxLWPNY8_9tohy-_R&gad_campaignid=21297091895",
      source: "adurl",
    });
  });

  it("returns null when there is no adurl and raw fallback is disabled", () => {
    const href = "https://tracker.example/click?tn=1&gclid=abc";
    expect(
      extractAdDestinationUrl(href, {
        fallbackToRawHref: false,
        stripTrackingParams: true,
      }),
    ).toBeNull();
  });

  it("falls back to the raw href when adurl is missing", () => {
    const href = "https://tracenep.admaster.cc/ju/ic?tn=2ce2&gclid=abc";
    expect(extractAdDestinationUrl(href, stripOptions)).toEqual({
      url: "https://tracenep.admaster.cc/ju/ic?tn=2ce2",
      source: "raw",
    });
  });

  it("falls back to the raw href when adurl is empty", () => {
    const href = "https://tracker.example/ic?tn=1&adurl=&gclid=abc";
    expect(extractAdDestinationUrl(href, stripOptions)).toEqual({
      url: "https://tracker.example/ic?tn=1&adurl=",
      source: "raw",
    });
  });

  it("extracts ds_dest_url from DoubleClick search links", () => {
    const href =
      "https://ad.doubleclick.net/searchads/link/click?ds_dest_url=https%3A%2F%2Fscam.example%2Flanding";
    expect(extractAdDestinationUrl(href, stripOptions)).toEqual({
      url: "https://scam.example/landing",
      source: "ds_dest_url",
    });
  });

  it("rejects non-http hrefs", () => {
    for (const href of [
      "javascript:void(0)",
      "data:text/html,<script>alert(1)</script>",
      "mailto:someone@example.com",
      "/landing.html",
      "#",
    ]) {
      expect(extractAdDestinationUrl(href, stripOptions)).toBeNull();
    }
  });

  it("rejects ad utility links", () => {
    expect(
      extractAdDestinationUrl("https://adssettings.google.com/whythisad", stripOptions),
    ).toBeNull();
    expect(
      extractAdDestinationUrl("https://www.google.com/settings/ads", stripOptions),
    ).toBeNull();
  });

  it("rejects an adurl with a non-http destination", () => {
    const href = "https://tracker.example/click?adurl=javascript%3Aalert(1)";
    expect(extractAdDestinationUrl(href, stripOptions)).toBeNull();
  });

  it("extracts maxdest from Criteo click URLs", () => {
    const href =
      "https://cat.da1.us.criteo.com/delivery/ckn.php?cppv=3&cpp=abc" +
      "&maxdest=https%3A%2F%2Fretailer.example%2Fproduct%2F123" +
      "%3Futm_source%3Dcriteo%26utm_medium%3Ddisplay&tblci=TOKEN#tblciTOKEN";

    expect(extractAdDestinationUrl(href, stripOptions)).toEqual({
      url: "https://retailer.example/product/123?utm_source=criteo&utm_medium=display",
      source: "maxdest",
    });
  });

  it("extracts a double-encoded maxdest destination", () => {
    const href =
      "https://cat.da1.us.criteo.com/delivery/ckn.php?maxdest=" +
      "https%253A%252F%252Fscam.example%252Flanding%253Fa%253D1";

    expect(extractAdDestinationUrl(href, stripOptions)).toEqual({
      url: "https://scam.example/landing?a=1",
      source: "maxdest",
    });
  });

  it("extracts the redir destination from Taboola native click URLs", () => {
    const href =
      "https://api.taboola.com/2.0/json/yahoo-mail/recommendations.notify-click" +
      "?app.type=web&redir=https%3A%2F%2Flanding.example%2Fcl%3Fm315%3Dc%26q%3Dabc";

    // `q` is in the ad-tracking parameter list, so it is stripped.
    expect(extractAdDestinationUrl(href, stripOptions)).toEqual({
      url: "https://landing.example/cl?m315=c",
      source: "redir",
    });
  });
});

describe("canonicalizeAdDestinationForDedupe", () => {
  function greetingsAdUrl(clickId: string): string {
    return (
      "http://clickactivehub.com/" +
      `?extclickid=${clickId}` +
      "&t1=www.123greetings.com&t2=&adposition=&adid=%7Badid%7D" +
      "&matchtype=&campid=23947507120&target=&gad_source=5" +
      "&gad_campaignid=23937755010&gclid=" +
      clickId
    );
  }

  it("collapses rotating 123greetings click identifiers", () => {
    expect(canonicalizeAdDestinationForDedupe(greetingsAdUrl("AAA"))).toBe(
      "http://clickactivehub.com/",
    );
    expect(canonicalizeAdDestinationForDedupe(greetingsAdUrl("AAA"))).toBe(
      canonicalizeAdDestinationForDedupe(greetingsAdUrl("BBB")),
    );
  });

  it("strips Google Ads hsa_/smb_ parameters and click ids", () => {
    expect(
      canonicalizeAdDestinationForDedupe(
        "https://oneplan.io/?hsa_acc=4534488795&hsa_cam=20792189979&cid=abc&gad_campaignid=20798489885",
      ),
    ).toBe("https://oneplan.io/");
  });

  it("removes utm parameters and fragments", () => {
    expect(
      canonicalizeAdDestinationForDedupe(
        "https://landing.example/page?utm_source=taboola&utm_campaign=x&id=42#frag",
      ),
    ).toBe("https://landing.example/page?id=42");
  });

  it("keeps meaningful query parameters", () => {
    expect(
      canonicalizeAdDestinationForDedupe(
        "https://landing.example/product/123?variant=blue&gclid=abc",
      ),
    ).toBe("https://landing.example/product/123?variant=blue");
  });

  it("returns malformed input unchanged", () => {
    expect(canonicalizeAdDestinationForDedupe("not a url")).toBe("not a url");
  });
});

describe("unwrapYahooClickUrl", () => {
  it("unwraps a Yahoo /rurl/ wrapper and preserves the taboola token", () => {
    const wrapper =
      "https://pn.ybp.yahoo.com/cj/cd/TOKEN/rurl/" +
      "https://ad.doubleclick.net/ddm/trackclk/N123/B456;dc_trk_aid=1;dc_tdv=1" +
      "?tblci=ABC#tblciABC";

    expect(unwrapYahooClickUrl(wrapper)).toBe(
      "https://ad.doubleclick.net/ddm/trackclk/N123/B456;dc_trk_aid=1;dc_tdv=1" +
        "?tblci=ABC#tblciABC"
    );
  });

  it("decodes an encoded destination and appends the Yahoo query", () => {
    const wrapper =
      "https://pn.ybp.yahoo.com/cj/cd/TOKEN/rurl/" +
      "https%3A%2F%2Fexample.com%2Flanding%3Fa%3D1?tblci=ABC";

    expect(unwrapYahooClickUrl(wrapper)).toBe(
      "https://example.com/landing?a=1&tblci=ABC"
    );
  });

  it("returns null for non-Yahoo URLs", () => {
    expect(
      unwrapYahooClickUrl(
        "https://tracker.example/cj/cd/TOKEN/rurl/https://example.com"
      )
    ).toBeNull();
  });

  it("returns null when there is no /rurl/ segment", () => {
    expect(
      unwrapYahooClickUrl("https://pn.ybp.yahoo.com/cj/cd/TOKEN")
    ).toBeNull();
  });

  it("returns null for malformed URLs", () => {
    expect(unwrapYahooClickUrl("not a url")).toBeNull();
  });
});

describe("hasStrictRedirectToken", () => {
  it("detects Binom lp_key and lpkey query parameters case-insensitively", () => {
    expect(
      hasStrictRedirectToken(
        "https://landing.example/win/1/?lp_key=1797497b0868ba400569&convid=abc"
      )
    ).toBe(true);
    expect(
      hasStrictRedirectToken("https://landing.example/?LPKEY=deadbeef")
    ).toBe(true);
  });

  it("returns false for empty token values, normal URLs, and malformed URLs", () => {
    expect(hasStrictRedirectToken("https://landing.example/?lp_key=")).toBe(
      false
    );
    expect(
      hasStrictRedirectToken("https://landing.example/win/1/?convid=abc")
    ).toBe(false);
    expect(hasStrictRedirectToken("not a url")).toBe(false);
  });
});

describe("cleanCloakerUrl", () => {
  it("strips ephemeral Binom challenge params while preserving campaign key", () => {
    const raw =
      "https://tracker.example/click?key=71336a377518432d&__bcid=abc123&__bjs=eyJhIjoxfQ%3D%3D&__originalReferer=https%3A%2F%2Fsite.example";
    expect(cleanCloakerUrl(raw)).toBe(
      "https://tracker.example/click?key=71336a377518432d"
    );
  });

  it("leaves non-Binom URLs byte-for-byte unchanged", () => {
    const raw = "https://cloaker.example/go?ID=99&sub=test";
    expect(cleanCloakerUrl(raw)).toBe(raw);
  });

  it("returns malformed URLs unchanged", () => {
    expect(cleanCloakerUrl("not a url")).toBe("not a url");
  });
});

describe("sanitizeUrlForPublicReport", () => {
  it("strips ip, city, and isp query parameters while preserving campaign/redirect tokens", () => {
    const raw =
      "https://mychart.us.org/win/1/?lp_key=1797597b0868&convid=abc123&ip=107.174.186.147&city=Santa%20Clara&country=US&isp=HostPapa";
    const sanitized = sanitizeUrlForPublicReport(raw);
    expect(sanitized).toBe(
      "https://mychart.us.org/win/1/?lp_key=1797597b0868&convid=abc123&country=US"
    );
  });

  it("strips uppercase IP query params carrying IPv6 proxy addresses", () => {
    const raw =
      "https://ramateswu.shop/click?key=71336a377518&ID=1190539&REF=https%3A%2F%2Fjavrank.com%2F&IP=2600:1003:b036:b6e5:9f4:ad46:578:9da1&CAMPAIGNID=4072093";
    const sanitized = sanitizeUrlForPublicReport(raw);
    expect(sanitized).not.toContain("2600:1003");
    expect(sanitized).not.toMatch(/[?&]IP=/i);
    expect(sanitized).toContain("key=71336a377518");
    expect(sanitized).toContain("CAMPAIGNID=4072093");
  });

  it("strips unknown query parameters whose value contains an IPv4 or IPv6 address", () => {
    const raw =
      "https://scam.example/?sub1=keep&sub2=198.51.100.42&sub3=2001:db8::1&time=12:34:56";
    const sanitized = sanitizeUrlForPublicReport(raw);
    expect(sanitized).toContain("sub1=keep");
    expect(sanitized).toContain("time=12%3A34%3A56");
    expect(sanitized).not.toContain("198.51.100.42");
    expect(sanitized).not.toContain("2001:db8");
  });

  it("leaves clean URLs and malformed URLs unchanged", () => {
    const clean = "https://scam.example/win/1/?lp_key=abc&country=US";
    expect(sanitizeUrlForPublicReport(clean)).toBe(clean);
    expect(sanitizeUrlForPublicReport("not a url")).toBe("not a url");
  });
});
