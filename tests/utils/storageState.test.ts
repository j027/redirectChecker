import { describe, expect, it } from "vitest";
import {
  captureYahooStorageState,
  sanitizeYahooStorageState,
  StorageState,
} from "../../src/utils/storageState.js";

function cookie(
  name: string,
  domain: string
): StorageState["cookies"][number] {
  return {
    name,
    value: "value",
    domain,
    path: "/",
    expires: -1,
    httpOnly: true,
    secure: true,
    sameSite: "Lax",
  };
}

function state(
  cookies: StorageState["cookies"],
  origins: StorageState["origins"] = []
): StorageState {
  return { cookies, origins };
}

describe("sanitizeYahooStorageState", () => {
  it("keeps Yahoo login/consent cookies and drops ad-tech cookies", () => {
    const filtered = sanitizeYahooStorageState(
      state([
        cookie("A1", ".yahoo.com"),
        cookie("A3", ".yahoo.com"),
        cookie("A3", ".06yahoo.com"),
        cookie("A3", ".66yahoo.com"),
        cookie("A3", ".yahoodns.net"),
        cookie("AS", ".login.yahoo.com"),
        cookie("FS", ".login.yahoo.com"),
        cookie("ipqsd", "login.yahoo.com"),
        cookie("YM.TZ", "mail.yahoo.com"),
        cookie("YM.CLIENT.PARAMS", "mail.yahoo.com"),
        cookie("cmp", ".yahoo.com"),
        cookie("gpp", ".yahoo.com"),
        cookie("gpp_sid", ".yahoo.com"),
        cookie("tbla_id", ".yahoo.com"),
        cookie("IDSYNC", ".analytics.yahoo.com"),
        cookie("eids", ".pbs.yahoo.com"),
        cookie("__gads", ".yahoo.net"),
        cookie("axids", ".yahoo.net"),
        cookie("A1", ".yahoo.co.jp"),
        cookie("SID", ".smaato.net"),
      ])
    );

    expect(filtered.cookies.map((item) => item.name)).toEqual([
      "A1",
      "A3",
      "A3",
      "A3",
      "A3",
      "AS",
      "FS",
      "ipqsd",
      "YM.TZ",
      "YM.CLIENT.PARAMS",
      "cmp",
      "gpp",
      "gpp_sid",
    ]);
  });

  it("keeps only the Yahoo Mail origin", () => {
    const filtered = sanitizeYahooStorageState(
      state([], [
        {
          origin: "https://mail.yahoo.com",
          localStorage: [{ name: "windowIds", value: "1" }],
        },
        {
          origin: "https://www.yahoo.com",
          localStorage: [{ name: "ad-profile", value: "1" }],
        },
        {
          origin: "https://ads.example.com",
          localStorage: [{ name: "id", value: "1" }],
        },
      ])
    );

    expect(filtered.origins).toEqual([
      {
        origin: "https://mail.yahoo.com",
        localStorage: [{ name: "windowIds", value: "1" }],
      },
    ]);
  });

  it("handles an empty state", () => {
    expect(sanitizeYahooStorageState(state([]))).toEqual({
      cookies: [],
      origins: [],
    });
  });
});

describe("captureYahooStorageState", () => {
  it("reads cookies directly instead of calling storageState()", async () => {
    const context = {
      cookies: async () => [
        cookie("A1", ".yahoo.com"),
        cookie("tbla_id", ".yahoo.com"),
        cookie("SID", ".smaato.net"),
      ],
      pages: () => [
        {
          url: () => "https://mail.yahoo.com/n/inbox",
          evaluate: async () => [{ name: "windowIds", value: "1" }],
        },
        {
          url: () => "https://www.yahoo.com/",
          evaluate: async () => [{ name: "ad-profile", value: "1" }],
        },
      ],
      storageState: async () => {
        throw new Error("storageState() should not be called");
      },
    } as unknown as Parameters<typeof captureYahooStorageState>[0];

    const captured = await captureYahooStorageState(context);

    expect(captured.cookies.map((item) => item.name)).toEqual(["A1"]);
    expect(captured.origins).toEqual([
      {
        origin: "https://mail.yahoo.com",
        localStorage: [{ name: "windowIds", value: "1" }],
      },
    ]);
  });
});
