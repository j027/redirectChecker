import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/dbPool.js", () => ({
  default: {
    query: vi.fn(),
  },
}));

import pool from "../../src/dbPool.js";
import {
  formatInfraDuration,
  infraStatsCommand,
} from "../../src/commands/infraStats.js";

const mockQuery = vi.mocked(pool.query);

function makeInteraction(days: number | null = 30) {
  return {
    deferReply: vi.fn(async () => {}),
    editReply: vi.fn(async () => {}),
    options: {
      getInteger: vi.fn(() => days),
    },
  } as any;
}

describe("infraStatsCommand", () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it("formats durations cleanly", () => {
    expect(formatInfraDuration(null)).toBe("n/a");
    expect(formatInfraDuration(45)).toBe("45s");
    expect(formatInfraDuration(1428)).toBe("24m");
    expect(formatInfraDuration(7200)).toBe("2.0h");
    expect(formatInfraDuration(172800)).toBe("2.0d");
  });

  it("replies with an empty-state message when no snapshots exist", async () => {
    mockQuery
      .mockResolvedValueOnce({
        rows: [
          {
            total: 0,
            rdap_ok: 0,
            rdap_not_found: 0,
            rdap_platform: 0,
            rdap_ip: 0,
            rdap_rate_limited: 0,
            rdap_unsupported: 0,
            rdap_error: 0,
          },
        ],
      } as any)
      .mockResolvedValueOnce({ rows: [] } as any)
      .mockResolvedValueOnce({ rows: [] } as any)
      .mockResolvedValueOnce({ rows: [] } as any);

    const interaction = makeInteraction(7);
    await infraStatsCommand.execute(interaction);

    expect(interaction.deferReply).toHaveBeenCalledWith({ flags: "Ephemeral" });
    expect(interaction.editReply).toHaveBeenCalledWith(
      "No infrastructure snapshots captured in the last 7 day(s)."
    );
  });

  it("formats registrars, ASNs, edge providers, and RDAP health within embed limits", async () => {
    mockQuery
      .mockResolvedValueOnce({
        rows: [
          {
            total: 12,
            rdap_ok: 10,
            rdap_not_found: 0,
            rdap_platform: 1,
            rdap_ip: 0,
            rdap_rate_limited: 1,
            rdap_unsupported: 0,
            rdap_error: 0,
          },
        ],
      } as any)
      .mockResolvedValueOnce({
        rows: [
          {
            registrar: "NameCheap, Inc.",
            total: 10,
            nc_flagged: 9,
            dns_down: 9,
            median_nc_to_dns_sec: 1428,
            deleted_404: 8,
            client_hold: 1,
            server_hold: 0,
          },
        ],
      } as any)
      .mockResolvedValueOnce({
        rows: [
          {
            asn: 13335,
            as_org: "CLOUDFLARENET, US",
            country_code: "US",
            edge_provider: "cloudflare",
            total: 10,
            nc_flagged: 9,
            dns_down: 9,
            median_nc_to_dns_sec: 1428,
          },
        ],
      } as any)
      .mockResolvedValueOnce({
        rows: [
          { provider: "cloudflare", total: 10 },
          { provider: "azure_front_door", total: 1 },
          { provider: "direct", total: 1 },
        ],
      } as any);

    const interaction = makeInteraction(30);
    await infraStatsCommand.execute(interaction);

    const callArg = interaction.editReply.mock.calls[0][0];
    const embed = callArg.embeds[0].toJSON();
    expect(embed.title).toContain("last 30 day(s)");
    expect(embed.fields[0].name).toBe("Registrars (discovery RDAP)");
    expect(embed.fields[0].value).toContain("NameCheap, Inc.");
    expect(embed.fields[0].value).toContain("med 24m");
    expect(embed.fields[0].value).toContain("8 404, 1 clientHold");
    expect(embed.fields[1].value).toContain("AS13335");
    expect(embed.fields[1].value).toContain("[edge: cloudflare]");
    expect(embed.fields[2].value).toContain("cloudflare");
    expect(embed.footer.text).toContain("12 snapshot(s)");
    expect(embed.footer.text).toContain("RDAP ok=10");
    expect(embed.footer.text).toContain("429=1");
    for (const field of embed.fields) {
      expect(field.value.length).toBeLessThanOrEqual(1024);
    }
  });
});
