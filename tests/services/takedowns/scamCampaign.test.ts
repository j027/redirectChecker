import sharp from "sharp";
import { describe, expect, it, vi } from "vitest";
import {
  ScamCampaignService,
  compareKitTokens,
  extractCloudflareNsPair,
  extractKitTokens,
  extractPlatformEnvKey,
  extractScamPhoneNumbers,
  extractUrlFingerprint,
  normalizeNanpPhone,
  parseVisionPhoneJson,
  type FetchLike,
} from "../../../src/services/takedowns/scamCampaignService.js";

function makeTinyPng(): Promise<Buffer> {
  return sharp({
    create: {
      width: 16,
      height: 16,
      channels: 3,
      background: { r: 200, g: 20, b: 20 },
    },
  })
    .png()
    .toBuffer();
}

// Note: NANP N9X area codes (e.g. 899, 799) are reserved for future expansion
// and never assigned to real subscribers, making them safe synthetic test fixtures.
describe("scamCampaignService phone extraction and validation", () => {
  it("normalizes valid NANP numbers and rejects dummies, N11, and fictional 555-01xx", () => {
    expect(normalizeNanpPhone("+1-899-555-0201")).toBe("+18995550201");
    expect(normalizeNanpPhone("(899) 555-0202")).toBe("+18995550202");
    expect(normalizeNanpPhone("899.555.0203")).toBe("+18995550203");
    expect(normalizeNanpPhone("1-899-555-0204")).toBe("+18995550204");

    expect(normalizeNanpPhone("8333333333")).toBeNull();
    expect(normalizeNanpPhone("8000000000")).toBeNull();
    expect(normalizeNanpPhone("1234567890")).toBeNull();
    expect(normalizeNanpPhone("800-555-0199")).toBeNull();
    expect(normalizeNanpPhone("911-555-1234")).toBeNull();
    expect(normalizeNanpPhone("12345")).toBeNull();
  });

  it("extracts phones across url_param, dom_tel, and dom_text while rejecting raw-HTML false positives", () => {
    const phones = extractScamPhoneNumbers({
      url: "https://scam.example/alert/index.html?ref=1-899-555-0204&phone=7995550206&id=100000000000001",
      telHrefs: ["tel:+1%20(899)%20555-0202"],
      visibleText:
        "Call Support at +1-899-555-0201 or 899.555.0203. " +
        "Ignore width 12.3456789012345 and beacon999888777666 and 833-333-3333.",
    });

    expect(phones).toEqual([
      { e164: "+18995550204", raw: "1-899-555-0204", source: "url_param" },
      { e164: "+17995550206", raw: "7995550206", source: "url_param" },
      { e164: "+18995550202", raw: "+1 (899) 555-0202", source: "dom_tel" },
      { e164: "+18995550201", raw: "+1-899-555-0201", source: "dom_text" },
      { e164: "+18995550203", raw: "899.555.0203", source: "dom_text" },
    ]);
  });

  it("parses JSON and fenced JSON responses from vision OCR models", () => {
    expect(
      parseVisionPhoneJson('```json\n{"phones": ["+1-799-555-0205", "800-555-0199"]}\n```')
    ).toEqual([
      { e164: "+17995550205", raw: "+1-799-555-0205", source: "vision_ocr" },
    ]);
    expect(parseVisionPhoneJson('{"phones": []}')).toEqual([]);
  });
});

describe("scamCampaignService fingerprint helpers", () => {
  it("extracts and compares kit tokens accurately across evolved templates", () => {
    const v1 = extractKitTokens(`
      <div id="header"></div>
      <div id="fullscreenBox">
        <div id="alertPanel"></div><div id="statusText"></div><div id="warningTitle"></div>
        <div id="exitPrompt"></div>
        <img src="assets/alert-ok.png"><img src="warn-badge.png"><img src="screen-bg.jpg">
        <img src="logo.png">
      </div>
    `);
    const v2 = extractKitTokens(`
      <div id="fullscreenBox">
        <img src="img/alert-ok.png"><img src="img/warn-badge.png"><img src="img/screen-bg.jpg">
      </div>
    `);
    const other = extractKitTokens(`
      <div id="callbackBanner"></div>
      <div id="modalBackdrop" onclick="onExitPrompt()"></div>
      <audio src="alarm-tone.mp3"></audio>
      <video><source src="loop-clip.mp4"></video>
    `);

    expect(v1).not.toContain("id:header");
    expect(v1).not.toContain("asset:logo.png");
    expect(compareKitTokens(v1, v2).matched).toBe(true);
    expect(compareKitTokens(v1, other).matched).toBe(false);
  });

  it("extracts platform env keys, Cloudflare NS pairs, and URL fingerprints", () => {
    expect(
      extractPlatformEnvKey(
        "https://app-1.sampleenv-0000aaaa.westus2.azurecontainerapps.io/alert/index.html"
      )
    ).toBe("sampleenv-0000aaaa.westus2.azurecontainerapps.io");
    expect(extractPlatformEnvKey("https://example.com/")).toBeNull();

    expect(
      extractCloudflareNsPair([
        "NS-Beta.NS.Cloudflare.com.",
        "ns-alpha.ns.cloudflare.com",
      ])
    ).toBe("ns-alpha.ns.cloudflare.com,ns-beta.ns.cloudflare.com");
    expect(extractCloudflareNsPair(["ns1.azure-dns.com"])).toBeNull();

    expect(
      extractUrlFingerprint(
        "https://example.test/landing/page/index.php?utm_camp=aaaaaaaaaaaaaaaa1111111111111111"
      )
    ).toEqual({
      urlPathTemplate: "/landing/page/index.php",
      urlCampaignId: "utm_camp=aaaaaaaaaaaaaaaa1111111111111111",
    });

    // Short generic campaign IDs are ignored
    expect(
      extractUrlFingerprint("https://example.test/?cid=123").urlCampaignId
    ).toBeNull();
  });
});

describe("ScamCampaignService vision fallback & auto-clustering", () => {
  it("walks the rolling OpenRouter model chain on failure using reasoning.effort='low' without temperature", async () => {
    const calledModels: string[] = [];
    const seenBodies: Record<string, unknown>[] = [];
    const fetchFn: FetchLike = vi.fn(async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      calledModels.push(body.model);
      seenBodies.push(body);

      if (calledModels.length === 1) {
        return {
          ok: false,
          status: 503,
          json: async () => ({}),
          text: async () => "unavailable",
        };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          choices: [{ message: { content: '{"phones": ["+1-799-555-0205"]}' } }],
        }),
        text: async () => "",
      };
    });

    const service = new ScamCampaignService({
      fetchFn,
      queryFn: vi.fn(async () => ({ rows: [], rowCount: 0 })),
      readConfigFn: async () => ({ openRouterApiKey: "test-key" }),
    });

    const phones = await service.extractPhonesViaVision(await makeTinyPng());
    expect(phones).toEqual([
      { e164: "+17995550205", raw: "+1-799-555-0205", source: "vision_ocr" },
    ]);
    expect(calledModels).toEqual([
      "~deepseek/deepseek-flash-latest",
      "~openai/gpt-luna-latest",
    ]);
    expect(seenBodies[0].reasoning).toEqual({ effort: "low" });
    expect(seenBodies[0].temperature).toBeUndefined();
  });

  it("clusters by priority order: phone -> platform_env -> kit_tokens -> new_campaign", async () => {
    const queries: Array<{ sql: string; params?: unknown[] }> = [];
    const queryFn = vi.fn(async (sql: string, params?: unknown[]) => {
      queries.push({ sql, params });
      if (sql.includes("FROM destination_fingerprints\n         WHERE redirect_destination_id")) {
        return { rows: [], rowCount: 0 };
      }
      if (sql.includes("FROM destination_phone_numbers dp")) {
        return { rows: [{ campaign_id: 7, phone_e164: "+18995550201" }], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    });

    const service = new ScamCampaignService({
      queryFn,
      readConfigFn: async () => ({ phoneExtraction: { visionFallbackEnabled: false } }),
    });

    const byPhone = await service.recordScamFingerprintAndCluster({
      redirectDestinationId: 101,
      url: "https://new-domain.example/",
      html: "<html><body>Support</body></html>",
      screenshot: null,
      visibleText: "Call +1-899-555-0201 immediately",
    });

    expect(byPhone!.campaignId).toBe(7);
    expect(byPhone!.matchReason).toBe("phone");
    expect(byPhone!.matchedValue).toBe("+18995550201");

    // Now test kit_tokens match when phone and env don't match
    const kitQueryFn = vi.fn(async (sql: string) => {
      if (sql.includes("WHERE redirect_destination_id = $1")) {
        return { rows: [], rowCount: 0 };
      }
      if (sql.includes("WHERE redirect_destination_id <> $1")) {
        return {
          rows: [
            {
              redirect_destination_id: 50,
              campaign_id: 12,
              kit_tokens: [
                "asset:alert-ok.png",
                "asset:screen-bg.jpg",
                "asset:warn-badge.png",
                "id:alertPanel",
                "id:fullscreenBox",
              ],
              html_tlsh: null,
              image_dhash: null,
              url_campaign_id: null,
              cloudflare_ns_pair: null,
              platform_env_key: null,
            },
          ],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 1 };
    });

    const service2 = new ScamCampaignService({
      queryFn: kitQueryFn,
      readConfigFn: async () => ({ phoneExtraction: { visionFallbackEnabled: false } }),
    });

    const byKit = await service2.recordScamFingerprintAndCluster({
      redirectDestinationId: 102,
      url: "https://another.example/",
      html: '<div id="fullscreenBox"><img src="alert-ok.png"><img src="warn-badge.png"><img src="screen-bg.jpg"></div>',
      screenshot: null,
      visibleText: "No phone visible",
    });
    expect(byKit!.campaignId).toBe(12);
    expect(byKit!.matchReason).toBe("kit_tokens");
  });

  it("merges a singleton new_campaign into an existing campaign when attachInfraSnapshot sees a matching Cloudflare NS pair", async () => {
    const updates: Array<{ sql: string; params?: unknown[] }> = [];
    const queryFn = vi.fn(async (sql: string, params?: unknown[]) => {
      updates.push({ sql, params });
      if (sql.includes("RETURNING campaign_id, match_reason")) {
        return {
          rows: [{ campaign_id: 99, match_reason: "new_campaign" }],
          rowCount: 1,
        };
      }
      if (sql.includes("WHERE cloudflare_ns_pair = $1")) {
        return { rows: [{ campaign_id: 5 }], rowCount: 1 };
      }
      if (sql.includes("SELECT COUNT(*)::int AS cnt")) {
        return { rows: [{ cnt: 1 }], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    });

    const onCampaignAttributedFn = vi.fn(async () => true);
    const service = new ScamCampaignService({
      queryFn,
      onCampaignAttributedFn,
    });
    await service.attachInfraSnapshot(200, [
      "ns-beta.ns.cloudflare.com",
      "ns-alpha.ns.cloudflare.com",
    ]);

    const reassign = updates.find((u) =>
      u.sql.includes("match_reason = 'cloudflare_ns'")
    );
    expect(reassign?.params).toEqual([
      200,
      5,
      "ns-alpha.ns.cloudflare.com,ns-beta.ns.cloudflare.com",
    ]);

    const deleteOld = updates.find((u) =>
      u.sql.includes("DELETE FROM scam_campaigns")
    );
    expect(deleteOld?.params).toEqual([99]);

    expect(onCampaignAttributedFn).toHaveBeenCalledWith({
      redirectDestinationId: 200,
      campaignId: 5,
      campaignLabel: null,
      matchReason: "cloudflare_ns",
    });
  });
});
