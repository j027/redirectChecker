import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
  },
}));

import pool from "../../src/dbPool.js";
import { campaignsCommand } from "../../src/commands/campaigns.js";

const mockQuery = vi.mocked(pool.query);

function makeInteraction(
  subcommand: "top" | "phone" | "rename",
  opts: { days?: number | null; number?: string; id?: number; label?: string } = {}
) {
  return {
    deferReply: vi.fn(async () => {}),
    editReply: vi.fn(async () => {}),
    options: {
      getSubcommand: vi.fn(() => subcommand),
      getInteger: vi.fn((name: string) =>
        name === "days" ? (opts.days ?? null) : (opts.id ?? null)
      ),
      getString: vi.fn((name: string) =>
        name === "number" ? (opts.number ?? "") : (opts.label ?? "")
      ),
    },
  } as any;
}

describe("campaignsCommand", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("handles empty state and populated rows for /campaigns top", async () => {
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

    const embed = topInt.editReply.mock.calls[0][0].embeds[0].toJSON();
    expect(embed.title).toContain("last 30 day(s)");
    expect(embed.description).toContain("test-cluster-alpha");
    expect(embed.description).toContain("+1-899-555-0201");
    expect(embed.description).toContain("Example Registrar, Inc.");
    expect(embed.description).toContain("ns-alpha.ns.cloudflare.com");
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

  it("renames campaigns and handles missing ID or duplicate label gracefully", async () => {
    mockQuery.mockResolvedValueOnce({ rows: [{ id: 3, label: "cluster-beta" }] } as any);
    const okInt = makeInteraction("rename", { id: 3, label: "cluster-beta" });
    await campaignsCommand.execute(okInt);
    expect(okInt.editReply).toHaveBeenCalledWith(
      "Renamed **Campaign #3** to **cluster-beta**."
    );

    mockQuery.mockResolvedValueOnce({ rows: [] } as any);
    const missingInt = makeInteraction("rename", { id: 999, label: "ghost" });
    await campaignsCommand.execute(missingInt);
    expect(missingInt.editReply).toHaveBeenCalledWith("Campaign #999 not found.");

    const dupErr = Object.assign(new Error("duplicate"), { code: "23505" });
    mockQuery.mockRejectedValueOnce(dupErr);
    const dupInt = makeInteraction("rename", { id: 4, label: "cluster-beta" });
    await campaignsCommand.execute(dupInt);
    expect(dupInt.editReply).toHaveBeenCalledWith(
      "A campaign named **cluster-beta** already exists."
    );
  });
});
