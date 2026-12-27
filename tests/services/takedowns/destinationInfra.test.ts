import { describe, expect, it, vi } from "vitest";
import {
  DestinationInfraService,
  buildCymruOriginQuery,
  classifyEdgeProvider,
  expandIpv6ToNibbles,
  isPublicIpv4,
  normalizeHostname,
  parseCymruAsTxt,
  parseCymruOriginTxt,
  parseRdapResponse,
  resolveRdapBaseUrlFromBootstrap,
  type DnsResolverLike,
  type FetchLike,
} from "../../../src/services/takedowns/destinationInfraService.js";

function makeResponse(
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
) {
  const lower = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])
  );
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (name: string) => lower[name.toLowerCase()] ?? null },
    json: async () => body,
    text: async () => (typeof body === "string" ? body : JSON.stringify(body)),
  };
}

function makeDns(overrides: Partial<DnsResolverLike> = {}): DnsResolverLike {
  return {
    resolve4: vi.fn(async () => ["104.21.62.171"]),
    resolve6: vi.fn(async () => []),
    resolveCname: vi.fn(async () => []),
    resolveNs: vi.fn(async () => ["johnny.ns.cloudflare.com", "zelda.ns.cloudflare.com"]),
    resolveTxt: vi.fn(async (name: string) => {
      if (name.includes(".origin.asn.cymru.com")) {
        return [["13335 | 104.21.0.0/16 | US | arin | 2010-07-14"]];
      }
      if (name === "AS13335.asn.cymru.com") {
        return [["13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US"]];
      }
      return [];
    }),
    ...overrides,
  };
}

const SAMPLE_BOOTSTRAP = {
  services: [
    [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
    [["example", "test"], ["https://rdap.centralnic.com/example/"]],
  ],
};

describe("destinationInfraService pure helpers", () => {
  it("normalizes URLs, hostnames, trailing dots, and IPv6 brackets", () => {
    expect(normalizeHostname("https://EXAMPLE.COM./path?x=1")).toBe("example.com");
    expect(normalizeHostname("[2606:4700::1]")).toBe("2606:4700::1");
    expect(normalizeHostname("   ")).toBeNull();
  });

  it("builds Team Cymru origin queries for IPv4 and compressed IPv6", () => {
    expect(buildCymruOriginQuery("104.21.62.171")).toBe(
      "171.62.21.104.origin.asn.cymru.com"
    );

    const nibbles = expandIpv6ToNibbles("2606:4700:3033::ac43:84f5");
    expect(nibbles).toBe("260647003033000000000000ac4384f5");
    expect(buildCymruOriginQuery("2606:4700:3033::ac43:84f5")).toBe(
      `${nibbles!.split("").reverse().join(".")}.origin6.asn.cymru.com`
    );

    expect(buildCymruOriginQuery("not-an-ip")).toBeNull();
  });

  it("parses Team Cymru origin and AS TXT records", () => {
    expect(
      parseCymruOriginTxt("13335 13336 | 104.21.0.0/16 | US | arin | 2010-07-14")
    ).toEqual({
      asn: 13335,
      bgpPrefix: "104.21.0.0/16",
      countryCode: "US",
    });

    expect(
      parseCymruAsTxt("13335 | US | arin | 2010-07-14 | CLOUDFLARENET, US")
    ).toEqual({
      asOrg: "CLOUDFLARENET, US",
      countryCode: "US",
    });

    expect(parseCymruOriginTxt("garbage")).toEqual({
      asn: null,
      bgpPrefix: null,
      countryCode: null,
    });
  });

  it("classifies CDN/edge/platform providers accurately without mislabeling generic VMs", () => {
    expect(
      classifyEdgeProvider({ hostname: "scam.example", asn: 13335 })
    ).toBe("cloudflare");
    expect(
      classifyEdgeProvider({
        hostname: "scam.example",
        nameservers: ["zelda.ns.cloudflare.com"],
      })
    ).toBe("cloudflare");
    expect(
      classifyEdgeProvider({ hostname: "foo.z03.azurefd.net", asn: 8075 })
    ).toBe("azure_front_door");
    expect(
      classifyEdgeProvider({
        hostname: "foo.azurestaticapps.net",
        asn: 8075,
      })
    ).toBe("azure_static_apps");
    expect(
      classifyEdgeProvider({
        hostname: "scam.example",
        cnames: ["d111111abcdef8.cloudfront.net"],
        asn: 16509,
      })
    ).toBe("cloudfront");
    expect(
      classifyEdgeProvider({ hostname: "app.on-forge.com" })
    ).toBe("forge");
    expect(
      classifyEdgeProvider({ hostname: "cdn.b-cdn.net" })
    ).toBe("bunny");
    expect(
      classifyEdgeProvider({ hostname: "direct-vm.example", asn: 16509 })
    ).toBeNull();
    // Grey-clouded Cloudflare DNS pointing directly to a non-CDN origin ASN
    expect(
      classifyEdgeProvider({
        hostname: "grey-cloud.example",
        nameservers: ["zelda.ns.cloudflare.com"],
        asn: 16509,
      })
    ).toBeNull();
    // Dedicated WAF/CDN ASNs are still filtered out
    expect(
      classifyEdgeProvider({ hostname: "waf.example", asn: 19551 })
    ).toBe("imperva");
    expect(
      classifyEdgeProvider({ hostname: "waf.example", asn: 30148 })
    ).toBe("sucuri");
    expect(
      classifyEdgeProvider({ hostname: "cdn.example", asn: 15133 })
    ).toBe("edgio");
  });

  it("validates globally routable public IPv4 addresses and rejects private/reserved ranges", () => {
    expect(isPublicIpv4("93.184.216.34")).toBe(true);
    expect(isPublicIpv4("1.1.1.1")).toBe(true);

    for (const nonPublic of [
      "127.0.0.1",
      "10.0.0.1",
      "172.16.0.1",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "0.0.0.0",
      "192.0.2.10",
      "198.51.100.12",
      "203.0.113.5",
      "198.18.0.1",
      "224.0.0.1",
      "255.255.255.255",
      "2001:db8::1",
      "not-an-ip",
    ]) {
      expect(isPublicIpv4(nonPublic)).toBe(false);
    }
  });

  it("resolves authoritative RDAP base URLs from IANA bootstrap JSON", () => {
    expect(resolveRdapBaseUrlFromBootstrap(SAMPLE_BOOTSTRAP, "COM")).toBe(
      "https://rdap.verisign.com/com/v1"
    );
    expect(resolveRdapBaseUrlFromBootstrap(SAMPLE_BOOTSTRAP, "unknown")).toBeNull();
  });

  it("parses RDAP registrar, IANA ID, dates, EPP statuses, and nameservers", () => {
    const parsed = parseRdapResponse({
      status: ["Client Transfer Prohibited", "add period"],
      nameservers: [
        { ldhName: "Zelda.NS.Cloudflare.com" },
        { ldhName: "johnny.ns.cloudflare.com" },
      ],
      events: [
        { eventAction: "registration", eventDate: "2026-12-21T14:07:42.0Z" },
        { eventAction: "last changed", eventDate: "2026-12-21T14:07:47.0Z" },
        { eventAction: "expiration", eventDate: "2027-12-21T23:59:59.0Z" },
      ],
      entities: [
        {
          roles: ["abuse"],
          vcardArray: ["vcard", [["fn", {}, "text", "Abuse Team"]]],
        },
        {
          roles: ["registrar"],
          handle: "1068",
          publicIds: [{ type: "IANA Registrar ID", identifier: "1068" }],
          vcardArray: ["vcard", [["fn", {}, "text", "NameCheap, Inc."]]],
        },
      ],
    });

    expect(parsed.registrar).toBe("NameCheap, Inc.");
    expect(parsed.registrarIanaId).toBe("1068");
    expect(parsed.domainCreatedAt?.toISOString()).toBe("2026-12-21T14:07:42.000Z");
    expect(parsed.domainUpdatedAt?.toISOString()).toBe("2026-12-21T14:07:47.000Z");
    expect(parsed.domainExpiresAt?.toISOString()).toBe("2027-12-21T23:59:59.000Z");
    expect(parsed.eppStatuses).toEqual(["add period", "client transfer prohibited"]);
    expect(parsed.rdapNameservers).toEqual([
      "johnny.ns.cloudflare.com",
      "zelda.ns.cloudflare.com",
    ]);
  });
});

describe("DestinationInfraService orchestration", () => {
  it("uses classifierProxy for RDAP when configured and falls back to direct on proxy failure", async () => {
    const fetchCalls: Array<{ url: string; hasDispatcher: boolean }> = [];
    let failProxyOnce = true;

    const fetchFn: FetchLike = vi.fn(async (input, init) => {
      const url = String(input);
      const hasDispatcher = init?.dispatcher != null;
      fetchCalls.push({ url, hasDispatcher });

      if (url.includes("data.iana.org")) {
        return makeResponse(200, SAMPLE_BOOTSTRAP);
      }
      if (hasDispatcher && failProxyOnce) {
        failProxyOnce = false;
        throw new Error("proxy refused");
      }
      return makeResponse(200, {
        status: ["active"],
        entities: [
          {
            roles: ["registrar"],
            handle: "1068",
            vcardArray: ["vcard", [["fn", {}, "text", "Example Registrar"]]],
          },
        ],
      });
    });

    const service = new DestinationInfraService({
      dnsResolver: makeDns(),
      fetchFn,
      queryFn: vi.fn(async () => ({ rows: [], rowCount: 1 })),
      readConfigFn: async () => ({ classifierProxy: "http://proxy.local:8080" }),
      sleepFn: async () => {},
      rdapSpacingMs: 0,
    });

    const snapshot = await service.inspectDestinationInfra("https://scam.com/path");
    expect(snapshot).not.toBeNull();
    expect(snapshot!.rdapStatus).toBe("ok");
    expect(snapshot!.registrar).toBe("Example Registrar");
    expect(snapshot!.asn).toBe(13335);
    expect(snapshot!.edgeProvider).toBe("cloudflare");

    const rdapCalls = fetchCalls.filter((c) => c.url.includes("rdap.verisign.com"));
    expect(rdapCalls).toEqual([
      { url: "https://rdap.verisign.com/com/v1/domain/scam.com", hasDispatcher: true },
      { url: "https://rdap.verisign.com/com/v1/domain/scam.com", hasDispatcher: false },
    ]);
  });

  it("skips RDAP for shared platforms while keeping DNS and ASN lookups", async () => {
    const fetchFn = vi.fn();
    const service = new DestinationInfraService({
      dnsResolver: makeDns({
        resolve4: vi.fn(async () => ["150.171.109.210"]),
        resolveTxt: vi.fn(async (name: string) => {
          if (name.includes("origin.asn.cymru.com")) {
            return [["8075 | 150.171.0.0/16 | US | arin | 2020-01-01"]];
          }
          return [["8075 | US | arin | 2020-01-01 | MICROSOFT-CORP-MSN-AS-BLOCK, US"]];
        }),
      }),
      fetchFn: fetchFn as FetchLike,
      queryFn: vi.fn(async () => ({ rows: [], rowCount: 1 })),
      readConfigFn: async () => ({ classifierProxy: "" }),
      sleepFn: async () => {},
    });

    const snapshot = await service.inspectDestinationInfra("https://foo.z03.azurefd.net/login");
    expect(fetchFn).not.toHaveBeenCalled();
    expect(snapshot!.isSharedPlatform).toBe(true);
    expect(snapshot!.edgeProvider).toBe("azure_front_door");
    expect(snapshot!.rdapStatus).toBe("skipped_platform");
    expect(snapshot!.asn).toBe(8075);
  });

  it("skips RDAP for raw IP URLs", async () => {
    const fetchFn = vi.fn();
    const service = new DestinationInfraService({
      dnsResolver: makeDns(),
      fetchFn: fetchFn as FetchLike,
      queryFn: vi.fn(async () => ({ rows: [], rowCount: 1 })),
      readConfigFn: async () => ({ classifierProxy: "" }),
      sleepFn: async () => {},
    });

    const snapshot = await service.inspectDestinationInfra("http://104.21.62.171/scam");
    expect(fetchFn).not.toHaveBeenCalled();
    expect(snapshot!.rdapStatus).toBe("skipped_ip");
    expect(snapshot!.primaryIp).toBe("104.21.62.171");
    expect(snapshot!.asn).toBe(13335);
  });

  it("records dns_status=nxdomain and rdap_status=not_found (404) on deleted domains", async () => {
    const notFoundErr = () => {
      const err = new Error("queryA ENOTFOUND") as NodeJS.ErrnoException;
      err.code = "ENOTFOUND";
      return Promise.reject(err);
    };
    const fetchFn: FetchLike = vi.fn(async (input) => {
      if (String(input).includes("data.iana.org")) {
        return makeResponse(200, SAMPLE_BOOTSTRAP);
      }
      return makeResponse(404, { errorCode: 404, title: "Object not found" });
    });

    const service = new DestinationInfraService({
      dnsResolver: makeDns({
        resolve4: notFoundErr,
        resolve6: notFoundErr,
        resolveCname: notFoundErr,
        resolveNs: notFoundErr,
      }),
      fetchFn,
      queryFn: vi.fn(async () => ({ rows: [], rowCount: 1 })),
      readConfigFn: async () => ({ classifierProxy: "" }),
      sleepFn: async () => {},
      rdapSpacingMs: 0,
    });

    const snapshot = await service.inspectDestinationInfra("https://deleted.com/");
    expect(snapshot!.dnsStatus).toBe("nxdomain");
    expect(snapshot!.rdapStatus).toBe("not_found");
    expect(snapshot!.rdapHttpStatus).toBe(404);
    expect(snapshot!.primaryIp).toBeNull();
  });

  it("retries once on HTTP 429 and records rate_limited if throttled again", async () => {
    let rdapCalls = 0;
    const sleepFn = vi.fn(async () => {});
    const fetchFn: FetchLike = vi.fn(async (input) => {
      if (String(input).includes("data.iana.org")) {
        return makeResponse(200, SAMPLE_BOOTSTRAP);
      }
      rdapCalls++;
      return makeResponse(429, "rate limited", { "Retry-After": "1" });
    });

    const service = new DestinationInfraService({
      dnsResolver: makeDns(),
      fetchFn,
      queryFn: vi.fn(async () => ({ rows: [], rowCount: 1 })),
      readConfigFn: async () => ({ classifierProxy: "" }),
      sleepFn,
      rdapSpacingMs: 0,
    });

    const snapshot = await service.inspectDestinationInfra("https://throttled.com/");
    expect(rdapCalls).toBe(2);
    expect(sleepFn).toHaveBeenCalledWith(1000);
    expect(snapshot!.rdapStatus).toBe("rate_limited");
    expect(snapshot!.rdapHttpStatus).toBe(429);
  });

  it("short-circuits duplicate snapshots and swallows DB/network errors safely", async () => {
    const fetchFn = vi.fn();
    const existingQuery = vi.fn(async () => ({ rows: [{ "?column?": 1 }], rowCount: 1 }));
    const service = new DestinationInfraService({
      dnsResolver: makeDns(),
      fetchFn: fetchFn as FetchLike,
      queryFn: existingQuery,
      readConfigFn: async () => ({ classifierProxy: "" }),
      sleepFn: async () => {},
    });

    const skipped = await service.captureSnapshotForDestination(
      42,
      "https://scam.com/",
      "discovery"
    );
    expect(skipped).toBeNull();
    expect(fetchFn).not.toHaveBeenCalled();

    const errorService = new DestinationInfraService({
      dnsResolver: makeDns(),
      fetchFn: fetchFn as FetchLike,
      queryFn: vi.fn(async () => {
        throw new Error("db down");
      }),
      readConfigFn: async () => ({ classifierProxy: "" }),
      sleepFn: async () => {},
    });
    await expect(
      errorService.captureSnapshotForDestination(42, "https://scam.com/", "discovery")
    ).resolves.toBeNull();
  });

  it("triggers origin IP discovery hook only for exposed public non-CDN discovery snapshots", async () => {
    const discovered: unknown[] = [];
    const runCapture = async (
      url: string,
      snapshotKind: "discovery" | "dns_down",
      ip: string,
      asn: number,
      ns: string[] = ["ns1.example.net"]
    ) => {
      const fetchFn: FetchLike = vi.fn(async () => makeResponse(404, {}));
      const service = new DestinationInfraService({
        dnsResolver: makeDns({
          resolve4: async () => [ip],
          resolveNs: async () => ns,
          resolveTxt: async (name) => {
            if (name.includes("origin.asn.cymru.com")) {
              return [[`${asn} | 93.184.216.0/24 | US | arin | 2000-01-01`]];
            }
            return [[`${asn} | US | arin | 2000-01-01 | EXAMPLE-HOST, US`]];
          },
        }),
        fetchFn,
        queryFn: vi.fn(async () => ({ rows: [], rowCount: 1 })),
        readConfigFn: async () => ({ classifierProxy: "" }),
        sleepFn: async () => {},
        rdapSpacingMs: 0,
        onOriginIpDiscoveredFn: async (input) => {
          discovered.push(input);
        },
      });
      await service.captureSnapshotForDestination(55, url, snapshotKind);
    };

    // Grey-clouded Cloudflare NS pointing straight to a public non-CDN origin -> triggers
    await runCapture(
      "https://grey.example.com/page/index.html",
      "discovery",
      "93.184.216.34",
      16509,
      ["zelda.ns.cloudflare.com"]
    );
    expect(discovered).toEqual([
      {
        destinationId: 55,
        sourceUrl: "https://grey.example.com/page/index.html",
        primaryIp: "93.184.216.34",
        asn: 16509,
        asOrg: "EXAMPLE-HOST, US",
      },
    ]);

    // CDN ASN (Cloudflare 13335), private IP, dns_down, and already-IP hostname -> all skipped
    discovered.length = 0;
    await runCapture("https://proxied.example.com/", "discovery", "93.184.216.34", 13335);
    await runCapture("https://internal.example.com/", "discovery", "10.0.0.5", 16509);
    await runCapture("https://down.example.com/", "dns_down", "93.184.216.34", 16509);
    await runCapture("http://93.184.216.34/page/index.html", "discovery", "93.184.216.34", 16509);
    expect(discovered).toHaveLength(0);
  });
});
