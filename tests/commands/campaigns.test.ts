import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
  },
}));

import pool from "../../src/dbPool.js";
import {
  campaignsCommand,
  handleCampaignComponent,
  isCampaignComponent,
  parseCampaignComponentId,
} from "../../src/commands/campaigns.js";

const mockQuery = vi.mocked(pool.query);

function makeInteraction(
  subcommand: "top" | "view" | "phone" | "rename",
  opts: {
    days?: number | null;
    number?: string;
    id?: number | null;
    label?: string | null;
    notes?: string | null;
    filter?: string | null;
  } = {}
) {
  return {
    deferReply: vi.fn(async () => {}),
    editReply: vi.fn(async () => {}),
    options: {
      getSubcommand: vi.fn(() => subcommand),
      getInteger: vi.fn((name: string) =>
        name === "days" ? (opts.days ?? null) : (opts.id ?? null)
      ),
      getString: vi.fn((name: string) => {
        if (name === "number") return opts.number ?? "";
        if (name === "label") return opts.label ?? null;
        if (name === "notes") return opts.notes ?? null;
        if (name === "filter") return opts.filter ?? null;
        return null;
      }),
    },
  } as any;
}

function makeSummaryRow(overrides: Record<string, unknown> = {}) {
  return {
    id: 1,
    label: "test-cluster-alpha",
    notes: "Cookie gate + fullscreen popup",
    first_seen: new Date("2026-12-20T00:00:00Z"),
    last_seen: new Date("2026-12-27T00:00:00Z"),
    total_count: 15,
    primary_count: 2,
    sibling_count: 12,
    origin_ip_count: 1,
    dns_down_count: 10,
    netcraft_count: 13,
    safebrowsing_count: 6,
    smartscreen_count: 4,
    cf_ns_pairs: ["ns-alpha.ns.cloudflare.com,ns-beta.ns.cloudflare.com"],
    platform_envs: [],
    url_templates: ["/page/index.html"],
    registrars: ["Example Registrar, Inc."],
    as_orgs: ["EXAMPLE-CLOUD, US"],
    exposed_ips: ["93.184.216.34"],
    ...overrides,
  };
}

function makeUrlRow(id: number, overrides: Record<string, unknown> = {}) {
  return {
    id,
    hostname: `node-${id}.example.com`,
    destination_url: `https://node-${id}.example.com/page/index.html`,
    discovery_source: "dom_sibling",
    last_seen: new Date("2026-12-27T00:00:00Z"),
    dns_unresolvable_at: null,
    netcraft_flagged_at: new Date("2026-12-27T01:00:00Z"),
    safebrowsing_flagged_at: null,
    smartscreen_flagged_at: null,
    urlscan_uuid: `scan-uuid-${id}`,
    ...overrides,
  };
}

describe("campaignsCommand", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("handles empty state and populated rows with select menu for /campaigns top", async () => {
    mockQuery.mockResolvedValueOnce({ rows: [] } as any);
    const emptyInt = makeInteraction("top", { days: 14 });
    await campaignsCommand.execute(emptyInt);
    expect(emptyInt.editReply).toHaveBeenCalledWith(
      "No scam campaigns tracked in the last 14 day(s)."
    );

    mockQuery.mockResolvedValueOnce({
      rows: [
        {
          id: 1,
          label: "test-cluster-alpha",
          last_seen: new Date(),
          domain_count: 12,
          dns_down_count: 9,
          phones: ["+18995550201", "+17995550205"],
          cf_ns_pair: "ns-alpha.ns.cloudflare.com,ns-beta.ns.cloudflare.com",
          platform_env: null,
          top_registrar: "Example Registrar, Inc.",
          sample_host: "example.test",
        },
      ],
    } as any);
    const topInt = makeInteraction("top", { days: 30 });
    await campaignsCommand.execute(topInt);

    const payload = topInt.editReply.mock.calls[0][0];
    const embed = payload.embeds[0].toJSON();
    expect(embed.title).toContain("last 30 day(s)");
    expect(embed.description).toContain("test-cluster-alpha");
    expect(embed.description).toContain("9 DNS down");
    expect(embed.description).toContain("+1-899-555-0201");
    expect(embed.description).toContain("Example Registrar, Inc.");
    expect(embed.description).toContain("ns-alpha.ns.cloudflare.com");

    // Interactive select menu to drill straight into a campaign
    expect(payload.components).toHaveLength(1);
    const menu = payload.components[0].toJSON().components[0];
    expect(menu.custom_id).toBe("campaigns:select:30");
    expect(menu.options[0].value).toBe("1");
  });

  it("renders rich detail view with recent URLs, phones, infra, and controls for /campaigns view", async () => {
    // Omitting id falls back to most recently active campaign
    mockQuery
      .mockResolvedValueOnce({ rows: [{ id: 1 }] } as any)
      .mockResolvedValueOnce({ rows: [makeSummaryRow()] } as any)
      .mockResolvedValueOnce({
        rows: [
          {
            phone_e164: "+18995550201",
            dest_count: 14,
            sources: ["dom_text"],
          },
        ],
      } as any)
      .mockResolvedValueOnce({
        rows: [
          makeUrlRow(101, {
            hostname: "93.184.216.34",
            discovery_source: "origin_ip",
          }),
          makeUrlRow(100, {
            dns_unresolvable_at: new Date("2026-12-27T02:00:00Z"),
          }),
        ],
      } as any);

    const viewInt = makeInteraction("view");
    await campaignsCommand.execute(viewInt);

    const payload = viewInt.editReply.mock.calls[0][0];
    const embed = payload.embeds[0].toJSON();
    expect(embed.title).toBe("🕵️ test-cluster-alpha (#1)");
    expect(embed.description).toContain("15");
    expect(embed.description).toContain("10");
    expect(embed.description).toContain("5");
    expect(embed.description).toContain("Cookie gate + fullscreen popup");

    const fields = embed.fields ?? [];
    const phonesField = fields.find((f: any) => f.name === "Phones");
    expect(phonesField?.value).toContain("+1-899-555-0201");
    expect(phonesField?.value).toContain("14x");

    const infraField = fields.find((f: any) => f.name === "Infrastructure");
    expect(infraField?.value).toContain("Example Registrar, Inc.");
    expect(infraField?.value).toContain("93.184.216.34");
    expect(infraField?.value).toContain("/page/index.html");

    expect(embed.description).toContain("**Recent Scam URLs (1–2 of 15)**");
    expect(embed.description).toContain("🖥️ `93.184.216.34`");
    expect(embed.description).toContain("🕸️ `node-100.example.com`");
    expect(embed.description).toContain(
      "[urlscan](https://urlscan.io/result/scan-uuid-101/)"
    );

    const buttons = payload.components[0].toJSON().components;
    expect(buttons.map((b: any) => b.custom_id)).toEqual([
      "campaigns:view:1:1:all:prev",
      "campaigns:view:1:2:all:next",
      "campaigns:view:1:1:live:toggle",
      "campaigns:view:1:1:all:refresh",
      "campaigns:top:30",
    ]);
    expect(buttons[0].disabled).toBe(true); // Page 1 -> Prev disabled
    expect(buttons[1].disabled).toBe(false); // 15 total -> Page 2 exists
  });

  it("routes select menu, pagination, and live filter interactions via handleCampaignComponent", async () => {
    expect(isCampaignComponent("campaigns:select:30")).toBe(true);
    expect(isCampaignComponent("netcraft_issue:approve:1")).toBe(false);
    expect(parseCampaignComponentId("campaigns:view:4:2:live")).toEqual({
      kind: "view",
      campaignId: 4,
      page: 2,
      filter: "live",
    });
    expect(parseCampaignComponentId("campaigns:view:4:2:all:refresh")).toEqual({
      kind: "view",
      campaignId: 4,
      page: 2,
      filter: "all",
    });
    expect(parseCampaignComponentId("campaigns:bad")).toBeNull();

    // Select menu opens campaign #1
    mockQuery
      .mockResolvedValueOnce({ rows: [makeSummaryRow()] } as any)
      .mockResolvedValueOnce({ rows: [] } as any)
      .mockResolvedValueOnce({ rows: [makeUrlRow(102)] } as any);

    const selectInteraction = {
      customId: "campaigns:select:30",
      values: ["1"],
      isStringSelectMenu: () => true,
      deferUpdate: vi.fn(async () => {}),
      editReply: vi.fn(async () => {}),
    } as any;

    await handleCampaignComponent(selectInteraction);
    expect(selectInteraction.deferUpdate).toHaveBeenCalled();
    expect(
      selectInteraction.editReply.mock.calls[0][0].embeds[0].toJSON().title
    ).toBe("🕵️ test-cluster-alpha (#1)");

    // Live-filter button applies dns_unresolvable_at IS NULL
    mockQuery.mockReset();
    mockQuery
      .mockResolvedValueOnce({ rows: [makeSummaryRow()] } as any)
      .mockResolvedValueOnce({ rows: [] } as any)
      .mockResolvedValueOnce({ rows: [makeUrlRow(103)] } as any);

    const filterInteraction = {
      customId: "campaigns:view:1:1:live:toggle",
      isStringSelectMenu: () => false,
      deferUpdate: vi.fn(async () => {}),
      editReply: vi.fn(async () => {}),
    } as any;

    await handleCampaignComponent(filterInteraction);
    const urlsQuerySql = String(mockQuery.mock.calls[2][0]);
    expect(urlsQuerySql).toContain("ts.dns_unresolvable_at IS NULL");
    const filterReply = filterInteraction.editReply.mock.calls[0][0];
    const updatedEmbed = filterReply.embeds[0].toJSON();
    expect(updatedEmbed.footer.text).toContain("Filter: Live only");
    // Ensure all button custom_ids remain unique even on a 1-page live view
    const liveButtonIds = filterReply.components[0]
      .toJSON()
      .components.map((b: any) => b.custom_id);
    expect(new Set(liveButtonIds).size).toBe(liveButtonIds.length);
  });

  it("validates phone input and lists matching domains for /campaigns phone", async () => {
    const badInt = makeInteraction("phone", { number: "not-a-phone" });
    await campaignsCommand.execute(badInt);
    expect(badInt.editReply).toHaveBeenCalledWith(
      "Could not parse a valid US/Canada phone number from `not-a-phone`."
    );
    expect(mockQuery).not.toHaveBeenCalled();

    mockQuery.mockResolvedValueOnce({
      rows: [
        {
          hostname: "scam1.example",
          campaign_id: 2,
          campaign_label: null,
          phone_raw: "+1-899-555-0201",
          source: "dom_text",
          seen_count: 3,
          first_seen: new Date(),
          last_seen: new Date(),
        },
      ],
    } as any);
    const okInt = makeInteraction("phone", { number: "(899) 555-0201" });
    await campaignsCommand.execute(okInt);
    expect(mockQuery.mock.calls[0][1]).toEqual(["+18995550201"]);

    const embed = okInt.editReply.mock.calls[0][0].embeds[0].toJSON();
    expect(embed.title).toContain("+1-899-555-0201");
    expect(embed.description).toContain("scam1.example");
    expect(embed.description).toContain("Campaign #2");
  });

  it("renames campaigns, updates optional notes, and handles missing ID or duplicate label gracefully", async () => {
    mockQuery.mockResolvedValueOnce({
      rows: [{ id: 3, label: "cluster-beta" }],
    } as any);
    const okInt = makeInteraction("rename", { id: 3, label: "cluster-beta" });
    await campaignsCommand.execute(okInt);
    expect(okInt.editReply).toHaveBeenCalledWith(
      "Renamed **Campaign #3** to **cluster-beta**."
    );

    mockQuery.mockResolvedValueOnce({
      rows: [{ id: 3, label: "cluster-beta", notes: "Cookie trap kit" }],
    } as any);
    const notesInt = makeInteraction("rename", {
      id: 3,
      notes: "Cookie trap kit",
    });
    await campaignsCommand.execute(notesInt);
    expect(notesInt.editReply).toHaveBeenCalledWith(
      "Updated notes for **cluster-beta** (`#3`)."
    );

    const emptyInt = makeInteraction("rename", { id: 3 });
    await campaignsCommand.execute(emptyInt);
    expect(emptyInt.editReply).toHaveBeenCalledWith(
      "Provide at least a `label` or `notes` to update."
    );

    mockQuery.mockResolvedValueOnce({ rows: [] } as any);
    const missingInt = makeInteraction("rename", { id: 999, label: "ghost" });
    await campaignsCommand.execute(missingInt);
    expect(missingInt.editReply).toHaveBeenCalledWith(
      "Campaign #999 not found."
    );

    const dupErr = Object.assign(new Error("duplicate"), { code: "23505" });
    mockQuery.mockRejectedValueOnce(dupErr);
    const dupInt = makeInteraction("rename", { id: 4, label: "cluster-beta" });
    await campaignsCommand.execute(dupInt);
    expect(dupInt.editReply).toHaveBeenCalledWith(
      "A campaign named **cluster-beta** already exists."
    );
  });
});
