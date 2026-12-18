import { describe, it, expect, vi, beforeEach } from "vitest";
import type { Locator, Page } from "patchright";

vi.mock("../../../src/services/reporting/reportLogService.js", () => ({
  abandonStaleReports: vi.fn(),
  finishReport: vi.fn(),
  logSkippedReport: vi.fn(),
  markReportStarted: vi.fn(),
  reportInput: vi.fn((channel: string, category: string, url: string) => ({
    channel,
    category,
    url,
  })),
  startReport: vi.fn(),
  trackReport: vi.fn(async (_input: unknown, fn: () => Promise<unknown>) => fn()),
  updateReportProgress: vi.fn(),
}));

import { BrowserReportService } from "../../../src/services/reporting/browserReportService.js";

function makeLocator(overrides: Partial<{
  waitFor: () => Promise<void>;
  isVisible: () => Promise<boolean>;
  click: () => Promise<void>;
  pressSequentially: (text: string, opts?: unknown) => Promise<void>;
  check: () => Promise<void>;
}> = {}): Locator {
  return {
    waitFor: overrides.waitFor ?? vi.fn().mockRejectedValue(new Error("timeout")),
    isVisible: overrides.isVisible ?? vi.fn().mockResolvedValue(false),
    click: overrides.click ?? vi.fn().mockResolvedValue(undefined),
    pressSequentially: overrides.pressSequentially ?? vi.fn().mockResolvedValue(undefined),
    check: overrides.check ?? vi.fn().mockResolvedValue(undefined),
  } as unknown as Locator;
}

describe("BrowserReportService SmartScreen sign-in", () => {
  let service: BrowserReportService;

  beforeEach(() => {
    service = new BrowserReportService();
  });

  it("queries the Sign In button with exact: true and resolves silent SSO re-auth", async () => {
    let signedIn = false;

    const formLocator = makeLocator({
      waitFor: vi.fn(() =>
        signedIn ? Promise.resolve() : Promise.reject(new Error("form hidden")),
      ),
      isVisible: vi.fn(() => Promise.resolve(signedIn)),
    });

    const signInLocator = makeLocator({
      waitFor: vi.fn().mockResolvedValue(undefined),
      isVisible: vi.fn(() => Promise.resolve(!signedIn)),
      click: vi.fn(async () => {
        // Simulate silent SSO redirecting straight back to the report form
        signedIn = true;
      }),
    });

    const getByRole = vi.fn((role: string, options?: { name?: string; exact?: boolean }) => {
      if (role === "button" && options?.name === "Sign In" && options?.exact === true) {
        return signInLocator;
      }
      throw new Error(
        `Unexpected getByRole(${role}, ${JSON.stringify(options)})`,
      );
    });

    const page = {
      getByLabel: vi.fn(() => formLocator),
      getByRole,
      getByPlaceholder: vi.fn(() => makeLocator()),
      title: vi.fn().mockResolvedValue("Report an unsafe site - Microsoft Security Intelligence"),
      url: vi.fn().mockReturnValue("https://www.microsoft.com/en-us/wdsi/support/report-unsafe-site"),
    } as unknown as Page;

    const internal = service as unknown as {
      waitForSmartScreenLandingState: (p: Page, timeoutMs?: number) => Promise<"form" | "sign_in">;
      signIn: (p: Page) => Promise<boolean>;
    };

    const landingState = await internal.waitForSmartScreenLandingState(page, 100);
    expect(landingState).toBe("sign_in");
    expect(getByRole).toHaveBeenCalledWith("button", { name: "Sign In", exact: true });

    const didSignIn = await internal.signIn(page);
    expect(didSignIn).toBe(true);
    expect(signInLocator.click).toHaveBeenCalledTimes(1);
  });

  it("surfaces underlying locator errors instead of swallowing them", async () => {
    const strictModeError = new Error(
      "strict mode violation: getByRole('button', { name: 'Sign In' }) resolved to 2 elements",
    );

    const formLocator = makeLocator({
      waitFor: vi.fn().mockRejectedValue(new Error("form timeout")),
    });
    const signInLocator = makeLocator({
      waitFor: vi.fn().mockRejectedValue(strictModeError),
    });

    const page = {
      getByLabel: vi.fn(() => formLocator),
      getByRole: vi.fn(() => signInLocator),
      title: vi.fn().mockResolvedValue("Report an unsafe site - Microsoft Security Intelligence"),
    } as unknown as Page;

    const internal = service as unknown as {
      waitForSmartScreenLandingState: (p: Page, timeoutMs?: number) => Promise<"form" | "sign_in">;
      signIn: (p: Page) => Promise<boolean>;
    };

    await expect(internal.waitForSmartScreenLandingState(page, 50)).rejects.toThrow(
      /strict mode violation/,
    );
    await expect(internal.signIn(page)).rejects.toThrow(/strict mode violation/);
  });

  it("returns form directly when already signed in", async () => {
    const formLocator = makeLocator({
      waitFor: vi.fn().mockResolvedValue(undefined),
      isVisible: vi.fn().mockResolvedValue(true),
    });
    const signInLocator = makeLocator({
      waitFor: vi.fn().mockRejectedValue(new Error("sign-in hidden")),
    });

    const page = {
      getByLabel: vi.fn(() => formLocator),
      getByRole: vi.fn(() => signInLocator),
      title: vi.fn().mockResolvedValue("Report an unsafe site - Microsoft Security Intelligence"),
    } as unknown as Page;

    const internal = service as unknown as {
      waitForSmartScreenLandingState: (p: Page, timeoutMs?: number) => Promise<"form" | "sign_in">;
    };

    await expect(internal.waitForSmartScreenLandingState(page, 50)).resolves.toBe("form");
  });
});
