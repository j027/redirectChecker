import { describe, expect, it, vi } from "vitest";
import {
  SiblingDiscoveryService,
  buildOriginIpCandidateUrl,
  buildSiblingCandidateUrl,
  extractSiblingHostsFromHtml,
  isValidCandidateHostname,
  type ClientLike,
  type FetchLike,
} from "../../../src/services/takedowns/siblingDiscoveryService.js";
import { createEmptySignals } from "../../../src/services/classification/signalService.js";

// All test domains, analytics IDs, and paths below are strictly synthetic RFC 2606 fixtures
// using ICANN-reserved example.com / example.org / example.net domains.
describe("siblingDiscoveryService pure helpers", () => {
  it("validates ICANN hostnames via PSL and rejects files, i18n keys, and IPs", () => {
    expect(isValidCandidateHostname("Node-01.Example.Com.")).toBe(
      "node-01.example.com"
    );
    expect(isValidCandidateHostname("mirror.example.org")).toBe(
      "mirror.example.org"
    );

    expect(isValidCandidateHostname("mejs.fullscreen")).toBeNull();
    expect(isValidCandidateHostname("mejs.pause")).toBeNull();
    expect(isValidCandidateHostname("component.button.text.loading")).toBeNull();
    expect(isValidCandidateHostname("script.min.js")).toBeNull();
    expect(isValidCandidateHostname("banner.png")).toBeNull();
    expect(isValidCandidateHostname("198.51.100.12")).toBeNull();
  });

  it("swaps hostnames and strips single-use click params while preserving path and non-click params", () => {
    expect(
      buildSiblingCandidateUrl(
        "https://node-01.example.com/page/index.html?click_id=abc123&ref=promo1&key=token#frag",
        "node-02.example.com"
      )
    ).toBe("https://node-02.example.com/page/index.html?ref=promo1");

    expect(
      buildOriginIpCandidateUrl(
        "https://node-01.example.com/page/index.html?click_id=abc123&ref=promo1#frag",
        "93.184.216.34"
      )
    ).toBe("http://93.184.216.34/page/index.html?ref=promo1");
    expect(
      buildOriginIpCandidateUrl("https://node-01.example.com/", "169.254.169.254")
    ).toBeNull();
    expect(
      buildOriginIpCandidateUrl("https://node-01.example.com/", "127.0.0.1")
    ).toBeNull();
    expect(
      buildOriginIpCandidateUrl("https://node-01.example.com/", "198.51.100.12")
    ).toBeNull();
  });

  it("extracts sibling domains from anchored maps, arrays, and switch statements while rejecting unrelated maps", () => {
    // 1. Primary anchor: current host appears in object map
    const mapHtml = `
      <html><body>
        <script>
          const analyticsMap = {
            "samplekit01.example.com": "G-TEST000001",
            "samplekit02.example.com": "G-TEST000001",
            "SampleKit03.example.com": "G-TEST000001",
            "allowed.example.org": "G-TEST000001"
          };
          const h = window.location.hostname.toLowerCase();
        </script>
      </body></html>
    `;
    expect(
      extractSiblingHostsFromHtml(
        mapHtml,
        "https://samplekit01.example.com/page/index.html",
        { isWhitelisted: (u) => u.includes("allowed.example.org") }
      )
    ).toEqual(["samplekit02.example.com", "samplekit03.example.com"]);

    // 2. Secondary anchor: stale map no longer lists newest host, but inspects location.hostname + GA4/stem
    expect(
      extractSiblingHostsFromHtml(
        mapHtml,
        "https://samplekit99.example.com/page/index.html",
        { isWhitelisted: (u) => u.includes("allowed.example.org") }
      )
    ).toEqual([
      "samplekit01.example.com",
      "samplekit02.example.com",
      "samplekit03.example.com",
    ]);

    // 3. String array & switch(location.hostname)
    const arrayAndSwitchHtml = `
      <script>
        const mirrors = ["mirror-a.example.net", "mirror-b.example.net", "mirror-c.example.net"];
        switch (window.location.hostname) {
          case "mirror-a.example.net": break;
          case "mirror-d.example.net": break;
        }
      </script>
    `;
    expect(
      extractSiblingHostsFromHtml(
        arrayAndSwitchHtml,
        "https://mirror-a.example.net/alert/"
      )
    ).toEqual([
      "mirror-b.example.net",
      "mirror-c.example.net",
      "mirror-d.example.net",
    ]);

    // 4. False-positive rejection: i18n dictionary + external webmail redirect table (even with location.hostname present!)
    const benignHtml = `
      <script>
        const h = window.location.hostname;
        const i18n = {
          "mejs.fullscreen": "Fullscreen",
          "mejs.play": "Play",
          "mejs.menu": "Menu",
          "mejs.pause": "Pause",
          "mejs.mute": "Mute"
        };
        const mailProviders = {
          "provider-a.example.com": "https://mail.other-a.example.org",
          "provider-b.example.com": "https://mail.other-b.example.org",
          "provider-c.example.com": "https://mail.other-c.example.org"
        };
        const unrelatedDomains = ["alpha.example.com", "beta.example.com", "gamma.example.com"];
      </script>
    `;
    expect(
      extractSiblingHostsFromHtml(
        benignHtml,
        "https://unrelated-scam.example.com/"
      )
    ).toEqual([]);
  });
});

describe("SiblingDiscoveryService enqueue and drain lifecycle", () => {
  it("enqueues unknown sibling candidates and skips hostnames already in redirect_destinations", async () => {
    const inserted: unknown[][] = [];
    const queryFn = vi.fn(async (sql: string, params?: unknown[]) => {
      if (sql.includes("FROM redirect_destinations")) {
        return { rows: [{ hostname: "samplekit02.example.com" }], rowCount: 1 };
      }
      if (sql.includes("INSERT INTO sibling_domain_candidates")) {
        inserted.push(params ?? []);
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const service = new SiblingDiscoveryService({
      queryFn,
      readConfigFn: async () => ({}),
      isWhitelistedFn: () => false,
    });

    const count = await service.enqueueFromScamHtml({
      redirectId: 10,
      destinationId: 20,
      url: "https://samplekit01.example.com/page/index.html?click_id=abc123",
      html: `<script>const m = {"samplekit01.example.com":"G-TEST000001","samplekit02.example.com":"G-TEST000001","samplekit03.example.com":"G-TEST000001"};</script>`,
    });

    expect(count).toBe(1);
    expect(inserted).toHaveLength(1);
    expect(inserted[0]).toEqual([
      "samplekit03.example.com",
      "https://samplekit03.example.com/page/index.html",
      10,
      20,
      "samplekit01.example.com",
      1,
    ]);
  });

  it("applies maxCandidatesPerScam after deduplicating known hosts so growing maps do not drop newly appended entries", async () => {
    const inserted: unknown[][] = [];
    const mapEntries: string[] = [];
    for (let i = 1; i <= 12; i++) {
      const padded = String(i).padStart(2, "0");
      mapEntries.push(`"node-${padded}.example.com": "G-TEST000001"`);
    }
    const html = `<script>const m = {${mapEntries.join(",")}}; const h = location.hostname;</script>`;

    const queryFn = vi.fn(async (sql: string, params?: unknown[]) => {
      if (sql.includes("pending_count")) {
        return { rows: [{ pending_count: 0 }], rowCount: 1 };
      }
      if (sql.includes("FROM redirect_destinations")) {
        // First 5 siblings (02..06) are already promoted in redirect_destinations
        return {
          rows: [
            { hostname: "node-02.example.com" },
            { hostname: "node-03.example.com" },
            { hostname: "node-04.example.com" },
            { hostname: "node-05.example.com" },
            { hostname: "node-06.example.com" },
          ],
          rowCount: 5,
        };
      }
      if (
        sql.includes("FROM sibling_domain_candidates") &&
        sql.includes("ANY($1::text[])")
      ) {
        // Next 3 siblings (07..09) are already tracked in sibling_domain_candidates
        return {
          rows: [
            { hostname: "node-07.example.com" },
            { hostname: "node-08.example.com" },
            { hostname: "node-09.example.com" },
          ],
          rowCount: 3,
        };
      }
      if (sql.includes("INSERT INTO sibling_domain_candidates")) {
        inserted.push(params ?? []);
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    });

    const service = new SiblingDiscoveryService({
      queryFn,
      readConfigFn: async () => ({
        siblingDiscovery: { maxCandidatesPerScam: 2, maxPendingQueue: 500 },
      }),
      isWhitelistedFn: () => false,
    });

    const count = await service.enqueueFromScamHtml({
      redirectId: 10,
      destinationId: 20,
      url: "https://node-01.example.com/page/index.html",
      html,
    });

    // Even though maxCandidatesPerScam is 2 and 8 earlier entries were already known,
    // the 2 brand-new entries near the bottom (node-10, node-11) are still discovered.
    expect(count).toBe(2);
    expect(inserted.map((p) => p[0])).toEqual([
      "node-10.example.com",
      "node-11.example.com",
    ]);
  });

  it("enforces maxPendingQueue ceiling before inserting new sibling candidates", async () => {
    const inserted: unknown[][] = [];
    const html = `<script>const m = {"node-01.example.com":"G-TEST000001","node-02.example.com":"G-TEST000001","node-03.example.com":"G-TEST000001","node-04.example.com":"G-TEST000001"};</script>`;

    const makeService = (pendingCount: number) =>
      new SiblingDiscoveryService({
        queryFn: vi.fn(async (sql: string, params?: unknown[]) => {
          if (sql.includes("pending_count")) {
            return { rows: [{ pending_count: pendingCount }], rowCount: 1 };
          }
          if (sql.includes("INSERT INTO sibling_domain_candidates")) {
            inserted.push(params ?? []);
            return { rows: [], rowCount: 1 };
          }
          return { rows: [], rowCount: 0 };
        }),
        readConfigFn: async () => ({
          siblingDiscovery: { maxCandidatesPerScam: 100, maxPendingQueue: 10 },
        }),
        isWhitelistedFn: () => false,
      });

    // Full queue -> 0 inserted
    expect(
      await makeService(10).enqueueFromScamHtml({
        redirectId: 10,
        destinationId: 20,
        url: "https://node-01.example.com/page/index.html",
        html,
      })
    ).toBe(0);
    expect(inserted).toHaveLength(0);

    // 9 pending / 10 max -> only 1 slot left
    expect(
      await makeService(9).enqueueFromScamHtml({
        redirectId: 10,
        destinationId: 20,
        url: "https://node-01.example.com/page/index.html",
        html,
      })
    ).toBe(1);
    expect(inserted).toHaveLength(1);
    expect(inserted[0][0]).toBe("node-02.example.com");
  });

  it("enforces daily promotion cap before querying pending candidates", async () => {
    const queryFn = vi.fn(async (sql: string) => {
      if (sql.includes("checks_24h")) {
        return { rows: [{ checks_24h: 35, promotions_24h: 30 }], rowCount: 1 };
      }
      throw new Error("Should not query pending rows once cap is hit");
    });

    const service = new SiblingDiscoveryService({
      queryFn,
      readConfigFn: async () => ({
        siblingDiscovery: { maxPromotionsPerDay: 30 },
      }),
    });

    expect(await service.drainNextCandidate()).toEqual({
      action: "daily_promotion_cap",
    });
  });

  it("short-circuits dead DNS and HTTP 404 candidates without calling Playwright", async () => {
    const updates: unknown[][] = [];
    const classifyUrlFn = vi.fn();

    const makeService = (dnsOk: boolean, httpStatus: number) =>
      new SiblingDiscoveryService({
        queryFn: vi.fn(async (sql: string, params?: unknown[]) => {
          if (sql.includes("checks_24h")) {
            return { rows: [{ checks_24h: 0, promotions_24h: 0 }], rowCount: 1 };
          }
          if (sql.includes("FROM sibling_domain_candidates s")) {
            return {
              rows: [
                {
                  id: 5,
                  hostname: "dead-node.example.com",
                  candidate_url: "https://dead-node.example.com/page/index.html",
                  source_redirect_id: 10,
                  source_destination_id: 20,
                  source_hostname: "samplekit01.example.com",
                  attempts: 0,
                  redirect_source_url: "https://cloaker.example.org/go",
                },
              ],
              rowCount: 1,
            };
          }
          if (sql.includes("FROM redirect_destinations")) {
            return { rows: [], rowCount: 0 };
          }
          if (sql.includes("UPDATE sibling_domain_candidates")) {
            updates.push(params ?? []);
          }
          return { rows: [], rowCount: 1 };
        }),
        readConfigFn: async () => ({}),
        isWhitelistedFn: () => false,
        dnsResolveFn: async () => dnsOk,
        fetchFn: (async () => ({
          ok: httpStatus >= 200 && httpStatus < 300,
          status: httpStatus,
          headers: { get: () => null },
          body: null,
        })) as FetchLike,
        classifyUrlFn,
      });

    expect(await makeService(false, 200).drainNextCandidate()).toEqual({
      action: "dead",
      hostname: "dead-node.example.com",
      detail: "dns_unresolvable",
    });
    expect(await makeService(true, 404).drainNextCandidate()).toEqual({
      action: "dead",
      hostname: "dead-node.example.com",
      detail: "http_404",
    });
    expect(classifyUrlFn).not.toHaveBeenCalled();
    expect(updates[0][1]).toBe("dead");
    expect(updates[1][1]).toBe("dead");
  });

  it("verifies live candidates with Playwright and promotes confirmed scams with skipDiscourse=true and skipWebRisk=false", async () => {
    const reportSiteFn = vi.fn(async () => {});
    const initTakedownFn = vi.fn(async () => {});
    const updateDecisionSummaryFn = vi.fn(async () => {});
    const captureInfraFn = vi.fn(async () => {});
    const recordCampaignFn = vi.fn(async () => {});
    const txQueries: Array<{ sql: string; params?: unknown[] }> = [];

    const mockClient: ClientLike = {
      query: vi.fn(async (sql: string, params?: unknown[]) => {
        txQueries.push({ sql, params });
        if (sql.includes("INSERT INTO redirect_destinations")) {
          return { rows: [{ id: 901 }], rowCount: 1 };
        }
        return { rows: [], rowCount: 1 };
      }),
      release: vi.fn(),
    };

    const service = new SiblingDiscoveryService({
      queryFn: vi.fn(async (sql: string) => {
        if (sql.includes("checks_24h")) {
          return { rows: [{ checks_24h: 2, promotions_24h: 1 }], rowCount: 1 };
        }
        if (sql.includes("FROM sibling_domain_candidates s")) {
          return {
            rows: [
              {
                id: 77,
                hostname: "samplekit03.example.com",
                candidate_url: "https://samplekit03.example.com/page/index.html",
                source_redirect_id: 10,
                source_destination_id: 20,
                source_hostname: "samplekit01.example.com",
                attempts: 0,
                redirect_source_url: "https://cloaker.example.org/go",
              },
            ],
            rowCount: 1,
          };
        }
        if (sql.includes("FROM redirect_destinations")) {
          return { rows: [], rowCount: 0 };
        }
        return { rows: [], rowCount: 1 };
      }),
      connectFn: async () => mockClient,
      readConfigFn: async () => ({}),
      isWhitelistedFn: () => false,
      dnsResolveFn: async () => true,
      fetchFn: (async () => ({
        ok: true,
        status: 200,
        headers: { get: () => null },
        body: null,
      })) as FetchLike,
      classifyUrlFn: async (url) => ({
        isScam: true,
        confidenceScore: 0.96,
        screenshot: Buffer.from("fake-png"),
        html: "<html><body>Scam</body></html>",
        url,
        signals: { ...createEmptySignals(), keyboardLockRequested: true },
        bombDetected: false,
        decisionModel: null,
        visibleText: "Call +1-899-555-0201",
        telHrefs: [],
      }),
      reportSiteFn,
      initTakedownFn,
      logScamReportFn: vi.fn(async () => {}),
      logRedirectEventFn: vi.fn(async () => {}),
      updateDecisionSummaryFn,
      captureInfraFn,
      recordCampaignFn,
    });

    const outcome = await service.drainNextCandidate();
    expect(outcome).toEqual({
      action: "promoted",
      hostname: "samplekit03.example.com",
      destinationId: 901,
    });

    const insertCall = txQueries.find((q) =>
      q.sql.includes("INSERT INTO redirect_destinations")
    );
    expect(insertCall?.params?.[12]).toBe("dom_sibling");
    expect(insertCall?.params?.[13]).toBe(20);

    expect(initTakedownFn).toHaveBeenCalledWith(901, true, mockClient);
    expect(reportSiteFn).toHaveBeenCalledWith(
      "https://samplekit03.example.com/page/index.html",
      "https://cloaker.example.org/go",
      expect.any(Buffer),
      "<html><body>Scam</body></html>",
      expect.objectContaining({
        redirectDestinationId: 901,
        skipWebRisk: false,
        skipDiscourse: true,
        discoveryNote: "DOM sibling of samplekit01.example.com",
      })
    );
    expect(captureInfraFn).toHaveBeenCalledWith(
      901,
      "https://samplekit03.example.com/page/index.html",
      "discovery"
    );
    expect(recordCampaignFn).toHaveBeenCalledWith(
      expect.objectContaining({ redirectDestinationId: 901 })
    );
  });

  it("recursively enqueues newly discovered siblings from promoted scams until maxDepth is reached", async () => {
    const runPromotionAtDepth = async (depth: number, maxDepth: number) => {
      const insertedCandidates: unknown[][] = [];
      const mockClient: ClientLike = {
        query: vi.fn(async (sql: string) => {
          if (sql.includes("INSERT INTO redirect_destinations")) {
            return { rows: [{ id: 902 }], rowCount: 1 };
          }
          return { rows: [], rowCount: 1 };
        }),
        release: vi.fn(),
      };

      const service = new SiblingDiscoveryService({
        queryFn: vi.fn(async (sql: string, params?: unknown[]) => {
          if (sql.includes("checks_24h")) {
            return { rows: [{ checks_24h: 0, promotions_24h: 0 }], rowCount: 1 };
          }
          if (sql.includes("FROM sibling_domain_candidates s")) {
            return {
              rows: [
                {
                  id: 88,
                  hostname: "samplekit03.example.com",
                  candidate_url:
                    "https://samplekit03.example.com/page/index.html",
                  source_redirect_id: 10,
                  source_destination_id: 20,
                  source_hostname: "samplekit01.example.com",
                  depth,
                  attempts: 0,
                  redirect_source_url: "https://cloaker.example.org/go",
                },
              ],
              rowCount: 1,
            };
          }
          if (sql.includes("pending_count")) {
            return { rows: [{ pending_count: 2 }], rowCount: 1 };
          }
          if (sql.includes("FROM redirect_destinations")) {
            if (sql.includes("ANY($1::text[])")) {
              return {
                rows: [{ hostname: "samplekit01.example.com" }],
                rowCount: 1,
              };
            }
            return { rows: [], rowCount: 0 };
          }
          if (
            sql.includes("FROM sibling_domain_candidates") &&
            sql.includes("ANY($1::text[])")
          ) {
            return { rows: [], rowCount: 0 };
          }
          if (sql.includes("INSERT INTO sibling_domain_candidates")) {
            insertedCandidates.push(params ?? []);
            return { rows: [], rowCount: 1 };
          }
          return { rows: [], rowCount: 1 };
        }),
        connectFn: async () => mockClient,
        readConfigFn: async () => ({
          siblingDiscovery: { maxDepth },
        }),
        isWhitelistedFn: () => false,
        dnsResolveFn: async () => true,
        fetchFn: (async () => ({
          ok: true,
          status: 200,
          headers: { get: () => null },
          body: null,
        })) as FetchLike,
        classifyUrlFn: async (url) => ({
          isScam: true,
          confidenceScore: 0.97,
          screenshot: Buffer.from("fake-png"),
          html: `<html><body><script>const m = {"samplekit01.example.com":"G-TEST000001","samplekit03.example.com":"G-TEST000001","samplekit04.example.com":"G-TEST000001"};</script></body></html>`,
          url,
          signals: { ...createEmptySignals(), keyboardLockRequested: true },
          bombDetected: false,
          decisionModel: null,
          visibleText: "Call +1-899-555-0201",
          telHrefs: [],
        }),
        reportSiteFn: vi.fn(async () => {}),
        initTakedownFn: vi.fn(async () => {}),
        logScamReportFn: vi.fn(async () => {}),
        logRedirectEventFn: vi.fn(async () => {}),
        updateDecisionSummaryFn: vi.fn(async () => {}),
        captureInfraFn: vi.fn(async () => {}),
        recordCampaignFn: vi.fn(async () => {}),
      });

      const outcome = await service.drainNextCandidate();
      return { outcome, insertedCandidates };
    };

    // Depth 1 < maxDepth 5 -> recursively enqueues samplekit04 at depth 2
    const atDepth1 = await runPromotionAtDepth(1, 5);
    expect(atDepth1.outcome).toEqual({
      action: "promoted",
      hostname: "samplekit03.example.com",
      destinationId: 902,
    });
    expect(atDepth1.insertedCandidates).toEqual([
      [
        "samplekit04.example.com",
        "https://samplekit04.example.com/page/index.html",
        10,
        902,
        "samplekit03.example.com",
        2,
      ],
    ]);

    // Depth 5 === maxDepth 5 -> promoted, but does NOT recurse further
    const atMaxDepth = await runPromotionAtDepth(5, 5);
    expect(atMaxDepth.outcome).toEqual({
      action: "promoted",
      hostname: "samplekit03.example.com",
      destinationId: 902,
    });
    expect(atMaxDepth.insertedCandidates).toHaveLength(0);
  });

  it("enqueues exposed origin IPs for confirmed scams and skips non-scams, private IPs, or disabled config", async () => {
    const inserted: unknown[][] = [];
    const makeService = (opts: {
      isScam?: boolean;
      probeOriginIp?: boolean;
      alreadyKnown?: boolean;
    }) =>
      new SiblingDiscoveryService({
        queryFn: vi.fn(async (sql: string, params?: unknown[]) => {
          if (sql.includes("pending_count")) {
            return { rows: [{ pending_count: 1 }], rowCount: 1 };
          }
          if (sql.includes("SELECT redirect_id, destination_url")) {
            return {
              rows: [
                {
                  redirect_id: 10,
                  destination_url:
                    "https://node-01.example.com/page/index.html?click_id=xyz",
                  hostname: "node-01.example.com",
                  is_scam: opts.isScam ?? true,
                },
              ],
              rowCount: 1,
            };
          }
          if (sql.includes("FROM redirect_destinations WHERE LOWER(hostname)")) {
            return {
              rows: opts.alreadyKnown ? [{ "?column?": 1 }] : [],
              rowCount: opts.alreadyKnown ? 1 : 0,
            };
          }
          if (sql.includes("INSERT INTO sibling_domain_candidates")) {
            inserted.push(params ?? []);
            return { rows: [], rowCount: 1 };
          }
          return { rows: [], rowCount: 0 };
        }),
        readConfigFn: async () => ({
          siblingDiscovery: { probeOriginIp: opts.probeOriginIp ?? true },
        }),
        isWhitelistedFn: () => false,
      });

    expect(
      await makeService({ isScam: true }).enqueueOriginIpCandidate({
        destinationId: 20,
        sourceUrl: "https://node-01.example.com/page/index.html?click_id=xyz",
        primaryIp: "93.184.216.34",
        asn: 16509,
      })
    ).toBe(true);
    expect(inserted).toEqual([
      [
        "93.184.216.34",
        "http://93.184.216.34/page/index.html",
        10,
        20,
        "node-01.example.com",
      ],
    ]);

    inserted.length = 0;
    expect(
      await makeService({ isScam: false }).enqueueOriginIpCandidate({
        destinationId: 20,
        sourceUrl: "https://node-01.example.com/",
        primaryIp: "93.184.216.34",
      })
    ).toBe(false);
    expect(
      await makeService({ probeOriginIp: false }).enqueueOriginIpCandidate({
        destinationId: 20,
        sourceUrl: "https://node-01.example.com/",
        primaryIp: "93.184.216.34",
      })
    ).toBe(false);
    expect(
      await makeService({ isScam: true }).enqueueOriginIpCandidate({
        destinationId: 20,
        sourceUrl: "https://node-01.example.com/",
        primaryIp: "169.254.169.254",
      })
    ).toBe(false);
    expect(inserted).toHaveLength(0);
  });

  it("drains origin_ip candidates without DNS resolution, promotes with discovery_source='origin_ip', and skips DOM recursion", async () => {
    const dnsResolveFn = vi.fn(async () => false);
    const reportSiteFn = vi.fn(async () => {});
    const txQueries: Array<{ sql: string; params?: unknown[] }> = [];
    const candidateInserts: unknown[][] = [];

    const mockClient: ClientLike = {
      query: vi.fn(async (sql: string, params?: unknown[]) => {
        txQueries.push({ sql, params });
        if (sql.includes("INSERT INTO redirect_destinations")) {
          return { rows: [{ id: 950 }], rowCount: 1 };
        }
        return { rows: [], rowCount: 1 };
      }),
      release: vi.fn(),
    };

    const service = new SiblingDiscoveryService({
      queryFn: vi.fn(async (sql: string, params?: unknown[]) => {
        if (sql.includes("checks_24h")) {
          return { rows: [{ checks_24h: 0, promotions_24h: 0 }], rowCount: 1 };
        }
        if (sql.includes("FROM sibling_domain_candidates s")) {
          return {
            rows: [
              {
                id: 99,
                hostname: "93.184.216.34",
                candidate_url: "http://93.184.216.34/page/index.html",
                source_redirect_id: 10,
                source_destination_id: 20,
                source_hostname: "samplekit01.example.com",
                candidate_kind: "origin_ip",
                depth: 1,
                attempts: 0,
                redirect_source_url: "https://cloaker.example.org/go",
              },
            ],
            rowCount: 1,
          };
        }
        if (sql.includes("INSERT INTO sibling_domain_candidates")) {
          candidateInserts.push(params ?? []);
          return { rows: [], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      }),
      connectFn: async () => mockClient,
      readConfigFn: async () => ({}),
      isWhitelistedFn: () => false,
      dnsResolveFn,
      fetchFn: (async () => ({
        ok: true,
        status: 200,
        headers: { get: () => null },
        body: null,
      })) as FetchLike,
      classifyUrlFn: async (url) => ({
        isScam: true,
        confidenceScore: 0.96,
        screenshot: Buffer.from("fake-png"),
        html: `<html><body><script>const m = {"samplekit01.example.com":"G-TEST000001","samplekit02.example.com":"G-TEST000001","samplekit03.example.com":"G-TEST000001"}; const h = location.hostname;</script></body></html>`,
        url,
        signals: { ...createEmptySignals(), isIpAddress: true },
        bombDetected: false,
        decisionModel: null,
        visibleText: "Call +1-899-555-0201",
        telHrefs: [],
      }),
      reportSiteFn,
      initTakedownFn: vi.fn(async () => {}),
      logScamReportFn: vi.fn(async () => {}),
      logRedirectEventFn: vi.fn(async () => {}),
      updateDecisionSummaryFn: vi.fn(async () => {}),
      captureInfraFn: vi.fn(async () => {}),
      recordCampaignFn: vi.fn(async () => {}),
    });

    const outcome = await service.drainNextCandidate();
    expect(outcome).toEqual({
      action: "promoted",
      hostname: "93.184.216.34",
      destinationId: 950,
    });
    expect(dnsResolveFn).not.toHaveBeenCalled();

    const insertCall = txQueries.find((q) =>
      q.sql.includes("INSERT INTO redirect_destinations")
    );
    expect(insertCall?.params?.[12]).toBe("origin_ip");
    expect(insertCall?.params?.[13]).toBe(20);

    expect(reportSiteFn).toHaveBeenCalledWith(
      "http://93.184.216.34/page/index.html",
      "https://cloaker.example.org/go",
      expect.any(Buffer),
      expect.any(String),
      expect.objectContaining({
        redirectDestinationId: 950,
        skipDiscourse: true,
        discoveryNote: "Direct origin IP of samplekit01.example.com",
      })
    );
    expect(candidateInserts).toHaveLength(0);
  });
});
