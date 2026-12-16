import { describe, expect, it } from "vitest";
import {
  classifyTyposquatDns,
  generateTyposForDomain,
  generateTyposForSeeds,
  normalizeNsParent,
  normalizeSeedDomain,
} from "../../src/utils/typosquatDiscovery.js";

describe("typosquatDiscovery", () => {
  describe("normalizeSeedDomain", () => {
    it("normalizes bare brand names, URLs, and www prefixes", () => {
      expect(normalizeSeedDomain("Yahoo")).toBe("yahoo.com");
      expect(normalizeSeedDomain("https://www.Wikipedia.org/wiki/Main")).toBe(
        "wikipedia.org"
      );
      expect(normalizeSeedDomain("  AMAZON.COM. ")).toBe("amazon.com");
      expect(normalizeSeedDomain("")).toBe("");
    });
  });

  describe("normalizeNsParent", () => {
    it("extracts canonical parent domains from nameserver hostnames", () => {
      expect(normalizeNsParent("ns1.torresdns.com.")).toBe("torresdns.com");
      expect(normalizeNsParent("NS2.ABOVEDOMAINS.COM")).toBe(
        "abovedomains.com"
      );
      expect(normalizeNsParent("ns1.example.co.uk")).toBe("example.co.uk");
      expect(normalizeNsParent("")).toBeNull();
    });
  });

  describe("generateTyposForDomain", () => {
    it("generates substitutions, transpositions, omissions, doublings, and TLD typos without canonical domain", () => {
      const typos = generateTyposForDomain("yahoo.com");
      const domains = new Set(typos.map((t) => t.domain));

      expect(domains.has("yahoo.com")).toBe(false);
      // Adjacent QWERTY substitution (y -> t)
      expect(domains.has("tahoo.com")).toBe(true);
      // Visual digit swap (o -> 0)
      expect(domains.has("yah0o.com")).toBe(true);
      // Transposition (y <-> a)
      expect(domains.has("ayhoo.com")).toBe(true);
      // Omission (len 5 >= 5)
      expect(domains.has("yhoo.com")).toBe(true);
      // Doubling
      expect(domains.has("yyahoo.com")).toBe(true);
      // TLD typos
      expect(domains.has("yahoo.cm")).toBe(true);
      expect(domains.has("yahoo.co")).toBe(true);
    });

    it("guards short <=4-char labels from 1-char omissions and digit swaps", () => {
      const typos = generateTyposForDomain("aol.com");
      expect(typos.some((t) => t.mutation === "omission")).toBe(false);
      expect(typos.some((t) => t.mutation === "doubling")).toBe(false);
      expect(typos.some((t) => t.domain === "a0l.com")).toBe(false);
      expect(typos.some((t) => t.domain === "aol.cm")).toBe(true);
    });

    it("generates .com TLD typo for non-.com seeds like wikipedia.org", () => {
      const typos = generateTyposForDomain("wikipedia.org");
      const tlds = typos.filter((t) => t.mutation === "tld").map((t) => t.domain);
      expect(tlds).toContain("wikipedia.com");
      expect(tlds).toContain("wikipedia.cm");
    });
  });

  describe("generateTyposForSeeds", () => {
    it("deduplicates across seeds and excludes existing domains", () => {
      const candidates = generateTyposForSeeds(
        ["google.com", "gmail.com"],
        ["gookle.com", "https://www.gmaip.com/"]
      );
      const domains = candidates.map((c) => c.domain);
      expect(new Set(domains).size).toBe(domains.length);
      expect(domains).not.toContain("google.com");
      expect(domains).not.toContain("gmail.com");
      expect(domains).not.toContain("gookle.com");
      expect(domains).not.toContain("gmaip.com");
    });
  });

  describe("classifyTyposquatDns", () => {
    it("classifies proven Tier-1 monetization nameservers when an A record is present", () => {
      const res = classifyTyposquatDns(
        ["ns1.torresdns.com", "ns2.torresdns.com"],
        ["78.41.207.12"]
      );
      expect(res.tier).toBe("tier1");
      expect(res.matchReason).toBe("ns:torresdns.com");
      expect(res.nsParents).toEqual(["torresdns.com"]);
    });

    it("catches sister NS domains via proven Tier-1 monetization /24 IP prefix", () => {
      const res = classifyTyposquatDns(
        ["ns1.brandnewparkingdns.com"],
        ["162.4.84.215"]
      );
      expect(res.tier).toBe("tier1");
      expect(res.matchReason).toBe("ip:162.4.84.0/24");
    });

    it("classifies watchlist parking nameservers as tier2", () => {
      const res = classifyTyposquatDns(
        ["ns1.giantpanda.com"],
        ["96.126.111.165"]
      );
      expect(res.tier).toBe("tier2");
      expect(res.matchReason).toBe("ns:giantpanda.com");
    });

    it("filters defensive brand registrars and Route53 as defensive", () => {
      const googleDef = classifyTyposquatDns(
        ["ns-cloud-a1.googledomains.com"],
        []
      );
      expect(googleDef.tier).toBe("defensive");

      const awsDef = classifyTyposquatDns(
        ["ns-123.awsdns-15.com"],
        ["1.2.3.4"]
      );
      expect(awsDef.tier).toBe("defensive");
    });

    it("marks domains with no A record and non-defensive NS as unresolved", () => {
      const dead = classifyTyposquatDns(["ns1.torresdns.com"], []);
      expect(dead.tier).toBe("unresolved");

      const nx = classifyTyposquatDns([], []);
      expect(nx.tier).toBe("unresolved");
    });

    it("labels unknown active domains as unclassified", () => {
      const res = classifyTyposquatDns(["ns1.somehost.net"], ["93.184.216.34"]);
      expect(res.tier).toBe("unclassified");
      expect(res.matchReason).toBeNull();
    });
  });
});
