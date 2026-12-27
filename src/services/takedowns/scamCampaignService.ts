import path from "path";
import sharp from "sharp";
import { fetch as undiciFetch } from "undici";
import {
  readConfig,
  resolvePhoneExtractionConfig,
  type Config,
} from "../../config.js";
import pool from "../../dbPool.js";
import {
  calculateHexHammingDistance,
  calculateHtmlTlsh,
  calculateImageDhashHex,
  calculateTlshDistance,
} from "../../utils/trainingDataDedupe.js";
import {
  updateDiscordAlertWithCampaign,
  type DiscordCampaignAttribution,
} from "../reporting/reportService.js";

export type PhoneSource = "url_param" | "dom_tel" | "dom_text" | "vision_ocr";
export type CampaignMatchReason =
  | "phone"
  | "cloudflare_ns"
  | "platform_env"
  | "url_campaign"
  | "kit_tokens"
  | "html_tlsh"
  | "image_dhash"
  | "new_campaign";

export interface ExtractedPhone {
  e164: string;
  raw: string;
  source: PhoneSource;
}

export interface KitTokenComparison {
  shared: number;
  jaccard: number;
  overlap: number;
  matched: boolean;
}

export interface ScamFingerprintInput {
  redirectDestinationId: number;
  url: string;
  html: string;
  screenshot: Buffer | null;
  visibleText?: string;
  telHrefs?: string[];
  nameservers?: string[];
}

export interface ScamCampaignRecordResult {
  campaignId: number;
  matchReason: CampaignMatchReason;
  matchedValue: string | null;
  phones: ExtractedPhone[];
  kitTokens: string[];
}

export type QueryLike = (
  sql: string,
  params?: unknown[]
) => Promise<{ rows: Record<string, unknown>[]; rowCount?: number | null }>;

export type FetchLike = (
  input: string | URL,
  init?: RequestInit
) => Promise<{
  ok: boolean;
  status: number;
  json(): Promise<unknown>;
  text(): Promise<string>;
}>;

export interface ScamCampaignServiceDeps {
  queryFn?: QueryLike;
  fetchFn?: FetchLike;
  readConfigFn?: () => Promise<Partial<Config>>;
  onCampaignAttributedFn?: (
    attribution: DiscordCampaignAttribution
  ) => Promise<unknown>;
}

const OPENROUTER_CHAT_URL = "https://openrouter.ai/api/v1/chat/completions";
const HTML_TLSH_MATCH_THRESHOLD = 35;
const IMAGE_DHASH_MATCH_THRESHOLD = 8;
const KIT_TOKENS_MIN_SHARED = 4;
const KIT_TOKENS_MIN_JACCARD = 0.4;
const KIT_TOKENS_MIN_OVERLAP = 0.75;
const KIT_TOKENS_MAX_STORED = 80;
const VISION_IMAGE_MAX_SIDE = 1024;

const GENERIC_DOM_IDS = new Set([
  "app",
  "root",
  "main",
  "header",
  "footer",
  "content",
  "nav",
  "menu",
  "modal",
  "overlay",
  "container",
  "wrapper",
  "body",
  "page",
  "close",
  "btn",
  "button",
  "audio",
  "video",
  "form",
  "submit",
  "search",
  "login",
  "popup",
  "alert",
  "banner",
  "sidebar",
  "clarity-script",
  "gtag",
  "gtm",
]);

const CAMPAIGN_QUERY_KEYS = ["utm_camp", "utm_campaign", "camp", "cid"];
const PHONE_QUERY_KEY_HINTS = new Set([
  "phone",
  "ph0ne",
  "tel",
  "number",
  "num",
  "tfn",
  "call",
  "support",
]);

const SEQUENTIAL_DUMMY_NUMBERS = new Set([
  "1234567890",
  "0123456789",
  "2345678901",
  "9876543210",
]);

/**
 * Validates and normalizes a US/Canada NANP phone number to E.164 (`+1XXXXXXXXXX`),
 * rejecting invalid area codes/exchanges, repeating dummy digits, and 555-01xx
 * fictional numbers.
 */
export function normalizeNanpPhone(raw: string): string | null {
  const digits = raw.replace(/\D/g, "");
  let ten: string;
  if (digits.length === 10) {
    ten = digits;
  } else if (digits.length === 11 && digits.startsWith("1")) {
    ten = digits.slice(1);
  } else {
    return null;
  }

  // NANP: NXX-NXX-XXXX where N is 2-9
  if (!/^[2-9]\d{2}[2-9]\d{6}$/.test(ten)) {
    return null;
  }

  const area = ten.slice(0, 3);
  const exchange = ten.slice(3, 6);
  const line = ten.slice(6, 10);

  // Reject N11 service codes as area code or exchange (e.g. 911, 411, 811).
  if ((area[1] === "1" && area[2] === "1") || (exchange[1] === "1" && exchange[2] === "1")) {
    return null;
  }

  // Reject dummy repeating digits (e.g. 8333333333, 8000000000, 8888888888).
  if (/(\d)\1{6,}/.test(ten)) {
    return null;
  }

  if (SEQUENTIAL_DUMMY_NUMBERS.has(ten)) {
    return null;
  }

  // Reject NANP reserved fictional range (NXX-555-0100 through 0199).
  if (exchange === "555") {
    const lineNum = Number(line);
    if (lineNum >= 100 && lineNum <= 199) {
      return null;
    }
  }

  return `+1${ten}`;
}

const FORMATTED_NANP_REGEX =
  /(?<![0-9A-Za-z._])(?:\+?1[\s.\-]?)?(?:\([2-9]\d{2}\)[\s.\-]?[2-9]\d{2}[\s.\-]?\d{4}|[2-9]\d{2}[\s.\-][2-9]\d{2}[\s.\-]\d{4}|\+1[2-9]\d{2}[2-9]\d{6})(?![0-9A-Za-z])/g;

/**
 * Extracts formatted NANP phone numbers from visible rendered text (never raw
 * HTML source), requiring explicit phone separators or `+1` prefix so bare IDs,
 * timestamps, and CSS decimals cannot match.
 */
export function extractPhonesFromFormattedText(
  text: string
): Array<{ e164: string; raw: string }> {
  if (!text) {
    return [];
  }

  const found = new Map<string, string>();
  for (const match of text.matchAll(FORMATTED_NANP_REGEX)) {
    const raw = match[0].trim();
    const e164 = normalizeNanpPhone(raw);
    if (e164 && !found.has(e164)) {
      found.set(e164, raw);
    }
  }

  return [...found.entries()].map(([e164, raw]) => ({ e164, raw }));
}

export function extractPhonesFromUrlParams(
  rawUrl: string
): Array<{ e164: string; raw: string }> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return [];
  }

  const found = new Map<string, string>();
  for (const [key, value] of parsed.searchParams.entries()) {
    const trimmed = value.trim();
    if (!trimmed) continue;

    for (const hit of extractPhonesFromFormattedText(trimmed)) {
      if (!found.has(hit.e164)) {
        found.set(hit.e164, hit.raw);
      }
    }

    if (PHONE_QUERY_KEY_HINTS.has(key.toLowerCase()) && /^[\d+\-().\s]{10,20}$/.test(trimmed)) {
      const e164 = normalizeNanpPhone(trimmed);
      if (e164 && !found.has(e164)) {
        found.set(e164, trimmed);
      }
    }
  }

  return [...found.entries()].map(([e164, raw]) => ({ e164, raw }));
}

export function extractPhonesFromTelHrefs(
  telHrefs: string[]
): Array<{ e164: string; raw: string }> {
  const found = new Map<string, string>();
  for (const href of telHrefs) {
    const stripped = href.replace(/^tel:/i, "").trim();
    if (!stripped) continue;
    let decoded = stripped;
    try {
      decoded = decodeURIComponent(stripped);
    } catch {
      // Keep raw stripped string if malformed percent-encoding.
    }
    const e164 = normalizeNanpPhone(decoded);
    if (e164 && !found.has(e164)) {
      found.set(e164, decoded);
    }
  }
  return [...found.entries()].map(([e164, raw]) => ({ e164, raw }));
}

/**
 * Extracts deduplicated phone numbers across URL query parameters, `tel:`
 * links, and live rendered DOM text (in priority order).
 */
export function extractScamPhoneNumbers(input: {
  url: string;
  visibleText?: string;
  telHrefs?: string[];
}): ExtractedPhone[] {
  const byE164 = new Map<string, ExtractedPhone>();

  const addAll = (items: Array<{ e164: string; raw: string }>, source: PhoneSource) => {
    for (const item of items) {
      if (!byE164.has(item.e164)) {
        byE164.set(item.e164, { e164: item.e164, raw: item.raw, source });
      }
    }
  };

  addAll(extractPhonesFromUrlParams(input.url), "url_param");
  addAll(extractPhonesFromTelHrefs(input.telHrefs ?? []), "dom_tel");
  addAll(extractPhonesFromFormattedText(input.visibleText ?? ""), "dom_text");

  return [...byE164.values()];
}

/**
 * Extracts structural scam-kit tokens (non-generic element IDs, local media
 * filenames, and inline event-handler names) that remain stable across host
 * migrations, `<head>` script swaps, and phone number rotations.
 */
export function extractKitTokens(html: string): string[] {
  if (!html) {
    return [];
  }

  const tokens = new Set<string>();

  for (const m of html.matchAll(/\bid=["']([a-zA-Z][a-zA-Z0-9_-]{3,40})["']/g)) {
    const id = m[1];
    if (!GENERIC_DOM_IDS.has(id.toLowerCase()) && !/^\d+$/.test(id)) {
      tokens.add(`id:${id}`);
    }
  }

  for (const m of html.matchAll(
    /(?:src|href)=["']([^"'#?]+\.(?:mp3|mp4|wav|ogg|webm|gif|webp|png|jpg|jpeg))["']/gi
  )) {
    const base = path.posix.basename(m[1]).toLowerCase();
    if (
      base.length >= 6 &&
      !/^(logo|icon|favicon|banner|image|bg|index)\./.test(base)
    ) {
      tokens.add(`asset:${base}`);
    }
  }

  for (const m of html.matchAll(
    /\bon(?:click|load|beforeunload|keydown)=["']([a-zA-Z_$][a-zA-Z0-9_$]{3,35})\(/gi
  )) {
    tokens.add(`fn:${m[1]}`);
  }

  return [...tokens].sort().slice(0, KIT_TOKENS_MAX_STORED);
}

export function compareKitTokens(a: string[], b: string[]): KitTokenComparison {
  if (a.length === 0 || b.length === 0) {
    return { shared: 0, jaccard: 0, overlap: 0, matched: false };
  }
  const setA = new Set(a);
  const setB = new Set(b);
  let shared = 0;
  for (const token of setA) {
    if (setB.has(token)) {
      shared++;
    }
  }
  const union = setA.size + setB.size - shared;
  const minSize = Math.min(setA.size, setB.size);
  const jaccard = union > 0 ? shared / union : 0;
  const overlap = minSize > 0 ? shared / minSize : 0;
  const matched =
    shared >= KIT_TOKENS_MIN_SHARED &&
    (jaccard >= KIT_TOKENS_MIN_JACCARD || overlap >= KIT_TOKENS_MIN_OVERLAP);

  return { shared, jaccard, overlap, matched };
}

/**
 * Extracts shared multi-app hosting environment keys (e.g. an Azure Container
 * Apps environment `<env>.<region>.azurecontainerapps.io`).
 */
export function extractPlatformEnvKey(rawUrlOrHostname: string): string | null {
  let host = rawUrlOrHostname.trim().toLowerCase().replace(/\.$/, "");
  if (host.includes("://")) {
    try {
      host = new URL(host).hostname.toLowerCase().replace(/\.$/, "");
    } catch {
      return null;
    }
  }
  const acaMatch = host.match(
    /^[^.]+\.([a-z0-9-]+\.[a-z0-9-]+\.azurecontainerapps\.io)$/
  );
  if (acaMatch) {
    return acaMatch[1];
  }
  return null;
}

export function extractCloudflareNsPair(nameservers: string[]): string | null {
  const cfNs = [
    ...new Set(
      nameservers
        .map((ns) => ns.trim().toLowerCase().replace(/\.$/, ""))
        .filter((ns) => ns.endsWith(".ns.cloudflare.com"))
    ),
  ].sort();

  return cfNs.length >= 2 ? cfNs.join(",") : null;
}

export function extractUrlFingerprint(rawUrl: string): {
  urlPathTemplate: string | null;
  urlCampaignId: string | null;
} {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { urlPathTemplate: null, urlCampaignId: null };
  }

  const segments = parsed.pathname
    .split("/")
    .filter(Boolean)
    .map((seg) =>
      /^[0-9a-f]{16,}$/i.test(seg) ||
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg)
        ? ":id"
        : seg.toLowerCase()
    );
  const urlPathTemplate = segments.length > 0 ? `/${segments.join("/")}` : "/";

  let urlCampaignId: string | null = null;
  for (const key of CAMPAIGN_QUERY_KEYS) {
    const val = parsed.searchParams.get(key)?.trim();
    if (val && val.length >= 8 && val.length <= 128 && normalizeNanpPhone(val) == null) {
      urlCampaignId = `${key}=${val}`;
      break;
    }
  }

  return { urlPathTemplate, urlCampaignId };
}

export function parseVisionPhoneJson(content: string): ExtractedPhone[] {
  if (!content) {
    return [];
  }

  const cleaned = content
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/, "")
    .trim();

  let candidates: string[] = [];
  try {
    const parsed: unknown = JSON.parse(cleaned);
    if (
      parsed != null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      Array.isArray((parsed as { phones?: unknown }).phones)
    ) {
      candidates = (parsed as { phones: unknown[] }).phones.filter(
        (p): p is string => typeof p === "string"
      );
    } else if (Array.isArray(parsed)) {
      candidates = parsed.filter((p): p is string => typeof p === "string");
    }
  } catch {
    // Fallback to formatted-phone regex if model returned plain prose around JSON.
    const fromText = extractPhonesFromFormattedText(cleaned);
    return fromText.map((item) => ({ ...item, source: "vision_ocr" as const }));
  }

  const byE164 = new Map<string, ExtractedPhone>();
  for (const raw of candidates) {
    const trimmed = raw.trim();
    const e164 = normalizeNanpPhone(trimmed);
    if (e164 && !byE164.has(e164)) {
      byE164.set(e164, { e164, raw: trimmed, source: "vision_ocr" });
    }
  }
  return [...byE164.values()];
}

interface ExistingFingerprintRow {
  redirect_destination_id: number;
  campaign_id: number;
  kit_tokens: string[] | null;
  html_tlsh: string | null;
  image_dhash: string | null;
  url_campaign_id: string | null;
  cloudflare_ns_pair: string | null;
  platform_env_key: string | null;
}

export class ScamCampaignService {
  private readonly queryFn: QueryLike;
  private readonly fetchFn: FetchLike;
  private readonly readConfigFn: () => Promise<Partial<Config>>;
  private readonly onCampaignAttributedFn: (
    attribution: DiscordCampaignAttribution
  ) => Promise<unknown>;

  constructor(deps: ScamCampaignServiceDeps = {}) {
    this.queryFn =
      deps.queryFn ??
      (async (sql, params) => {
        const res = await pool.query(sql, params);
        return { rows: res.rows as Record<string, unknown>[], rowCount: res.rowCount };
      });
    this.fetchFn =
      deps.fetchFn ?? ((input, init) => undiciFetch(input as string, init as any));
    this.readConfigFn = deps.readConfigFn ?? (() => readConfig());
    this.onCampaignAttributedFn =
      deps.onCampaignAttributedFn ??
      ((attribution) => updateDiscordAlertWithCampaign(attribution));
  }

  /**
   * Calls OpenRouter vision fallback models in priority order when URL + DOM
   * extraction find 0 phone numbers. Never throws.
   */
  async extractPhonesViaVision(screenshot: Buffer): Promise<ExtractedPhone[]> {
    let config: Partial<Config>;
    try {
      config = await this.readConfigFn();
    } catch {
      return [];
    }

    const settings = resolvePhoneExtractionConfig(config.phoneExtraction);
    if (!settings.visionFallbackEnabled || !config.openRouterApiKey) {
      return [];
    }

    let jpegBuffer: Buffer;
    try {
      jpegBuffer = await sharp(screenshot)
        .resize(VISION_IMAGE_MAX_SIDE, VISION_IMAGE_MAX_SIDE, {
          fit: "inside",
          withoutEnlargement: true,
        })
        .jpeg({ quality: 85 })
        .toBuffer();
    } catch (error) {
      console.warn(
        `[scam-campaign] Failed to resize screenshot for vision phone OCR: ${error instanceof Error ? error.message : String(error)}`
      );
      return [];
    }

    const dataUri = `data:image/jpeg;base64,${jpegBuffer.toString("base64")}`;

    for (const model of settings.visionFallbackModels) {
      try {
        const response = await this.fetchFn(OPENROUTER_CHAT_URL, {
          method: "POST",
          headers: {
            Authorization: `Bearer ${config.openRouterApiKey}`,
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            model,
            reasoning: { effort: "low" },
            max_tokens: 256,
            messages: [
              {
                role: "user",
                content: [
                  {
                    type: "text",
                    text: 'Extract any customer-support or callback phone numbers visible in this webpage screenshot. Exclude error codes, IP addresses, and dates. Reply ONLY with JSON: {"phones": ["..."]} (use [] if none are visible).',
                  },
                  {
                    type: "image_url",
                    image_url: { url: dataUri },
                  },
                ],
              },
            ],
          }),
          signal: AbortSignal.timeout(settings.timeoutMs),
        });

        if (!response.ok) {
          console.warn(
            `[scam-campaign] Vision phone OCR model ${model} returned HTTP ${response.status}; trying next fallback`
          );
          continue;
        }

        const payload = (await response.json()) as {
          choices?: Array<{ message?: { content?: unknown } }>;
        };
        const rawContent = payload?.choices?.[0]?.message?.content;
        const content =
          typeof rawContent === "string"
            ? rawContent
            : Array.isArray(rawContent)
              ? rawContent
                  .map((part) =>
                    part && typeof part === "object" && "text" in part
                      ? String((part as { text?: unknown }).text ?? "")
                      : ""
                  )
                  .join("\n")
              : "";

        if (!content.trim()) {
          continue;
        }

        return parseVisionPhoneJson(content);
      } catch (error) {
        console.warn(
          `[scam-campaign] Vision phone OCR model ${model} failed (${error instanceof Error ? error.message : String(error)}); trying next fallback`
        );
      }
    }

    return [];
  }

  private async upsertPhoneNumbers(
    redirectDestinationId: number,
    phones: ExtractedPhone[]
  ): Promise<void> {
    for (const phone of phones) {
      await this.queryFn(
        `INSERT INTO destination_phone_numbers
           (redirect_destination_id, phone_e164, phone_raw, source)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (redirect_destination_id, phone_e164)
         DO UPDATE SET
           last_seen = CURRENT_TIMESTAMP,
           seen_count = destination_phone_numbers.seen_count + 1`,
        [redirectDestinationId, phone.e164, phone.raw, phone.source]
      );
    }
  }

  /**
   * Extracts phone numbers + fingerprints for a newly discovered scam
   * destination and automatically assigns it to a matching or new campaign.
   * Safe for fire-and-forget usage: catches and logs all errors.
   */
  async recordScamFingerprintAndCluster(
    input: ScamFingerprintInput
  ): Promise<ScamCampaignRecordResult | null> {
    try {
      let phones = extractScamPhoneNumbers({
        url: input.url,
        visibleText: input.visibleText,
        telHrefs: input.telHrefs,
      });

      if (phones.length === 0 && input.screenshot != null) {
        phones = await this.extractPhonesViaVision(input.screenshot);
      }

      if (phones.length > 0) {
        await this.upsertPhoneNumbers(input.redirectDestinationId, phones);
      }

      const existingRes = await this.queryFn(
        `SELECT campaign_id, match_reason, matched_value, kit_tokens
         FROM destination_fingerprints
         WHERE redirect_destination_id = $1`,
        [input.redirectDestinationId]
      );
      if (existingRes.rows.length > 0) {
        const row = existingRes.rows[0];
        if (row.campaign_id != null) {
          await this.queryFn(
            `UPDATE scam_campaigns SET last_seen = CURRENT_TIMESTAMP WHERE id = $1`,
            [Number(row.campaign_id)]
          );
        }
        return {
          campaignId: Number(row.campaign_id ?? 0),
          matchReason: (row.match_reason as CampaignMatchReason) ?? "new_campaign",
          matchedValue: (row.matched_value as string | null) ?? null,
          phones,
          kitTokens: Array.isArray(row.kit_tokens) ? (row.kit_tokens as string[]) : [],
        };
      }

      const kitTokens = extractKitTokens(input.html);
      const htmlTlsh = calculateHtmlTlsh(input.html);
      const imageDhash =
        input.screenshot != null
          ? await calculateImageDhashHex(input.screenshot).catch(() => null)
          : null;
      const { urlPathTemplate, urlCampaignId } = extractUrlFingerprint(input.url);
      const platformEnvKey = extractPlatformEnvKey(input.url);
      const cloudflareNsPair = extractCloudflareNsPair(input.nameservers ?? []);

      let matchedCampaignId: number | null = null;
      let matchReason: CampaignMatchReason = "new_campaign";
      let matchedValue: string | null = null;

      // Priority 1: shared E.164 callback phone number
      if (phones.length > 0) {
        const phoneRes = await this.queryFn(
          `SELECT df.campaign_id, dp.phone_e164
           FROM destination_phone_numbers dp
           JOIN destination_fingerprints df
             ON df.redirect_destination_id = dp.redirect_destination_id
           WHERE dp.phone_e164 = ANY($1::text[])
             AND dp.redirect_destination_id <> $2
             AND df.campaign_id IS NOT NULL
           ORDER BY df.created_at ASC
           LIMIT 1`,
          [phones.map((p) => p.e164), input.redirectDestinationId]
        );
        if (phoneRes.rows.length > 0) {
          matchedCampaignId = Number(phoneRes.rows[0].campaign_id);
          matchReason = "phone";
          matchedValue = String(phoneRes.rows[0].phone_e164);
        }
      }

      // Load all-time existing scam fingerprints for remaining match priorities.
      if (matchedCampaignId == null) {
        const fpRes = await this.queryFn(
          `SELECT redirect_destination_id, campaign_id, kit_tokens, html_tlsh,
                  image_dhash, url_campaign_id, cloudflare_ns_pair, platform_env_key
           FROM destination_fingerprints
           WHERE redirect_destination_id <> $1
             AND campaign_id IS NOT NULL
           ORDER BY created_at ASC`,
          [input.redirectDestinationId]
        );
        const candidates = fpRes.rows as unknown as ExistingFingerprintRow[];

        // Priority 2a: sticky Cloudflare account NS pair
        if (cloudflareNsPair) {
          const hit = candidates.find(
            (c) => c.cloudflare_ns_pair === cloudflareNsPair
          );
          if (hit) {
            matchedCampaignId = Number(hit.campaign_id);
            matchReason = "cloudflare_ns";
            matchedValue = cloudflareNsPair;
          }
        }

        // Priority 2b: shared hosting environment (e.g. Azure Container Apps env)
        if (matchedCampaignId == null && platformEnvKey) {
          const hit = candidates.find(
            (c) => c.platform_env_key === platformEnvKey
          );
          if (hit) {
            matchedCampaignId = Number(hit.campaign_id);
            matchReason = "platform_env";
            matchedValue = platformEnvKey;
          }
        }

        // Priority 3: shared high-entropy URL campaign parameter
        if (matchedCampaignId == null && urlCampaignId) {
          const hit = candidates.find(
            (c) => c.url_campaign_id === urlCampaignId
          );
          if (hit) {
            matchedCampaignId = Number(hit.campaign_id);
            matchReason = "url_campaign";
            matchedValue = urlCampaignId;
          }
        }

        // Priority 4: HTML kit_tokens overlap
        if (matchedCampaignId == null && kitTokens.length >= KIT_TOKENS_MIN_SHARED) {
          let best: { campaignId: number; peerId: number; jaccard: number; shared: number } | null = null;
          for (const candidate of candidates) {
            const peerTokens = Array.isArray(candidate.kit_tokens)
              ? candidate.kit_tokens
              : [];
            const cmp = compareKitTokens(kitTokens, peerTokens);
            if (
              cmp.matched &&
              (best == null ||
                cmp.jaccard > best.jaccard ||
                (cmp.jaccard === best.jaccard && cmp.shared > best.shared))
            ) {
              best = {
                campaignId: Number(candidate.campaign_id),
                peerId: Number(candidate.redirect_destination_id),
                jaccard: cmp.jaccard,
                shared: cmp.shared,
              };
            }
          }
          if (best != null) {
            matchedCampaignId = best.campaignId;
            matchReason = "kit_tokens";
            matchedValue = `dest:${best.peerId} (shared=${best.shared}, j=${best.jaccard.toFixed(2)})`;
          }
        }

        // Priority 5: HTML TLSH similarity
        if (matchedCampaignId == null && htmlTlsh) {
          let best: { campaignId: number; peerId: number; dist: number } | null = null;
          for (const candidate of candidates) {
            if (!candidate.html_tlsh) continue;
            try {
              const dist = calculateTlshDistance(htmlTlsh, candidate.html_tlsh, true);
              if (
                dist <= HTML_TLSH_MATCH_THRESHOLD &&
                (best == null || dist < best.dist)
              ) {
                best = {
                  campaignId: Number(candidate.campaign_id),
                  peerId: Number(candidate.redirect_destination_id),
                  dist,
                };
              }
            } catch {
              // Ignore malformed legacy hashes.
            }
          }
          if (best != null) {
            matchedCampaignId = best.campaignId;
            matchReason = "html_tlsh";
            matchedValue = `dest:${best.peerId} (dist=${best.dist})`;
          }
        }

        // Priority 6: perceptual screenshot dHash similarity
        if (matchedCampaignId == null && imageDhash) {
          let best: { campaignId: number; peerId: number; dist: number } | null = null;
          for (const candidate of candidates) {
            if (!candidate.image_dhash) continue;
            try {
              const dist = calculateHexHammingDistance(
                imageDhash,
                candidate.image_dhash
              );
              if (
                dist <= IMAGE_DHASH_MATCH_THRESHOLD &&
                (best == null || dist < best.dist)
              ) {
                best = {
                  campaignId: Number(candidate.campaign_id),
                  peerId: Number(candidate.redirect_destination_id),
                  dist,
                };
              }
            } catch {
              // Ignore malformed legacy hashes.
            }
          }
          if (best != null) {
            matchedCampaignId = best.campaignId;
            matchReason = "image_dhash";
            matchedValue = `dest:${best.peerId} (hamming=${best.dist})`;
          }
        }
      }

      let campaignLabel: string | null = null;
      if (matchedCampaignId == null) {
        const created = await this.queryFn(
          `INSERT INTO scam_campaigns DEFAULT VALUES RETURNING id`
        );
        matchedCampaignId = Number(created.rows[0].id);
        matchReason = "new_campaign";
        matchedValue = null;
      } else {
        const updated = await this.queryFn(
          `UPDATE scam_campaigns SET last_seen = CURRENT_TIMESTAMP WHERE id = $1 RETURNING label`,
          [matchedCampaignId]
        );
        campaignLabel =
          typeof updated.rows[0]?.label === "string"
            ? updated.rows[0].label
            : null;
      }

      await this.queryFn(
        `INSERT INTO destination_fingerprints
           (redirect_destination_id, campaign_id, match_reason, matched_value,
            kit_tokens, html_tlsh, image_dhash, url_path_template,
            url_campaign_id, cloudflare_ns_pair, platform_env_key)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
         ON CONFLICT (redirect_destination_id) DO NOTHING`,
        [
          input.redirectDestinationId,
          matchedCampaignId,
          matchReason,
          matchedValue,
          kitTokens,
          htmlTlsh,
          imageDhash,
          urlPathTemplate,
          urlCampaignId,
          cloudflareNsPair,
          platformEnvKey,
        ]
      );

      console.log(
        `[scam-campaign] dest=${input.redirectDestinationId} -> campaign #${matchedCampaignId} (${matchReason}${matchedValue ? `: ${matchedValue}` : ""}), phones=${phones.map((p) => `${p.e164}[${p.source}]`).join(",") || "none"}, kit_tokens=${kitTokens.length}`
      );

      void this.onCampaignAttributedFn({
        redirectDestinationId: input.redirectDestinationId,
        campaignId: matchedCampaignId,
        campaignLabel,
        matchReason,
        phones: phones.map((p) => p.e164),
      });

      return {
        campaignId: matchedCampaignId,
        matchReason,
        matchedValue,
        phones,
        kitTokens,
      };
    } catch (error) {
      console.error(
        `[scam-campaign] Failed to record fingerprint/campaign for dest ${input.redirectDestinationId}: ${error instanceof Error ? error.message : String(error)}`
      );
      return null;
    }
  }

  /**
   * Enriches an existing destination fingerprint with its sticky Cloudflare NS
   * pair once `destinationInfraService` finishes its discovery snapshot. If the
   * destination started a singleton `new_campaign` while an older campaign
   * already owns the exact same Cloudflare NS pair, merges it automatically.
   */
  async attachInfraSnapshot(
    redirectDestinationId: number,
    nameservers: string[]
  ): Promise<void> {
    const cfNsPair = extractCloudflareNsPair(nameservers);
    if (!cfNsPair) {
      return;
    }

    try {
      const currentRes = await this.queryFn(
        `UPDATE destination_fingerprints
         SET cloudflare_ns_pair = COALESCE(cloudflare_ns_pair, $2),
             updated_at = CURRENT_TIMESTAMP
         WHERE redirect_destination_id = $1
         RETURNING campaign_id, match_reason`,
        [redirectDestinationId, cfNsPair]
      );
      if (currentRes.rows.length === 0) {
        return;
      }

      const currentCampaignId = Number(currentRes.rows[0].campaign_id);
      const currentReason = String(currentRes.rows[0].match_reason ?? "");
      if (currentReason !== "new_campaign" || !currentCampaignId) {
        return;
      }

      const peerRes = await this.queryFn(
        `SELECT campaign_id
         FROM destination_fingerprints
         WHERE cloudflare_ns_pair = $1
           AND redirect_destination_id <> $2
           AND campaign_id IS NOT NULL
           AND campaign_id <> $3
         ORDER BY created_at ASC
         LIMIT 1`,
        [cfNsPair, redirectDestinationId, currentCampaignId]
      );
      if (peerRes.rows.length === 0) {
        return;
      }

      const targetCampaignId = Number(peerRes.rows[0].campaign_id);

      const countRes = await this.queryFn(
        `SELECT COUNT(*)::int AS cnt
         FROM destination_fingerprints
         WHERE campaign_id = $1`,
        [currentCampaignId]
      );
      if (Number(countRes.rows[0]?.cnt ?? 0) !== 1) {
        return;
      }

      await this.queryFn(
        `UPDATE destination_fingerprints
         SET campaign_id = $2,
             match_reason = 'cloudflare_ns',
             matched_value = $3,
             updated_at = CURRENT_TIMESTAMP
         WHERE redirect_destination_id = $1`,
        [redirectDestinationId, targetCampaignId, cfNsPair]
      );
      const mergedCampaign = await this.queryFn(
        `UPDATE scam_campaigns SET last_seen = CURRENT_TIMESTAMP WHERE id = $1 RETURNING label`,
        [targetCampaignId]
      );
      const mergedLabel =
        typeof mergedCampaign.rows[0]?.label === "string"
          ? mergedCampaign.rows[0].label
          : null;
      await this.queryFn(
        `DELETE FROM scam_campaigns
         WHERE id = $1
           AND label IS NULL
           AND NOT EXISTS (
             SELECT 1 FROM destination_fingerprints WHERE campaign_id = $1
           )`,
        [currentCampaignId]
      );

      console.log(
        `[scam-campaign] Merged singleton campaign #${currentCampaignId} -> #${targetCampaignId} for dest=${redirectDestinationId} via cloudflare_ns=${cfNsPair}`
      );

      void this.onCampaignAttributedFn({
        redirectDestinationId,
        campaignId: targetCampaignId,
        campaignLabel: mergedLabel,
        matchReason: "cloudflare_ns",
      });
    } catch (error) {
      console.error(
        `[scam-campaign] Failed to attach infra snapshot for dest ${redirectDestinationId}: ${error instanceof Error ? error.message : String(error)}`
      );
    }
  }
}

export const scamCampaignService = new ScamCampaignService();
