import { BrowserContext } from "patchright";

export type StorageState = Awaited<
  ReturnType<BrowserContext["storageState"]>
>;

/**
 * Cookie domains that can carry Yahoo login/session state. Keep this list
 * narrow: Yahoo's ad and analytics subdomains also set cookies under yahoo.com,
 * but none of those are needed to stay signed in.
 */
const YAHOO_SESSION_COOKIE_DOMAINS = new Set([
  ".yahoo.com",
  ".06yahoo.com",
  ".66yahoo.com",
  ".yahoodns.net",
  ".login.yahoo.com",
  "login.yahoo.com",
  "mail.yahoo.com",
]);

/**
 * First-party Yahoo auth/consent cookies. Everything else — especially ad
 * identity cookies such as tbla_id, IDSYNC, eids, uids, and axids — is dropped
 * so the Taboola profile can reset instead of being reused forever.
 */
const YAHOO_SESSION_COOKIE_NAMES = new Set([
  "A1",
  "A3",
  "A1S",
  "A3S",
  "Y",
  "T",
  "B",
  "G",
  "PH",
  "FS",
  "AS",
  "F",
  "OTHD",
  "OTH",
  "GUC",
  "ySID",
  "YM.TZ",
  "YM.CLIENT.PARAMS",
  "ipqsd",
  "cmp",
  "gpp",
  "gpp_sid",
]);

const YAHOO_MAIL_ORIGIN = "https://mail.yahoo.com";

/**
 * Reduces a full browser storage state to the small Yahoo login/consent
 * subset. This is applied both when loading and saving the session so old
 * bloated files cannot reintroduce ad-tech cookies.
 */
export function sanitizeYahooStorageState(state: StorageState): StorageState {
  const cookies = Array.isArray(state.cookies) ? state.cookies : [];
  const origins = Array.isArray(state.origins) ? state.origins : [];

  return {
    cookies: cookies.filter((cookie) => {
      const domain =
        typeof cookie.domain === "string" ? cookie.domain.toLowerCase() : "";
      return (
        YAHOO_SESSION_COOKIE_DOMAINS.has(domain) &&
        YAHOO_SESSION_COOKIE_NAMES.has(cookie.name)
      );
    }),
    origins: origins.filter((origin) => origin.origin === YAHOO_MAIL_ORIGIN),
  };
}

function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number
): Promise<T | null> {
  let timer: NodeJS.Timeout | undefined;
  return Promise.race([
    promise,
    new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), timeoutMs);
    }),
  ]).finally(() => {
    if (timer != null) {
      clearTimeout(timer);
    }
  });
}

async function captureOrigins(
  context: BrowserContext,
  includeOrigin: (origin: string) => boolean,
  timeoutMs: number = 5_000
): Promise<StorageState["origins"]> {
  const origins: StorageState["origins"] = [];
  const seen = new Set<string>();

  for (const page of context.pages()) {
    try {
      const url = page.url();
      if (!url.startsWith("http://") && !url.startsWith("https://")) {
        continue;
      }

      const origin = new URL(url).origin;
      if (!includeOrigin(origin) || seen.has(origin)) {
        continue;
      }

      const localStorageEntries = await withTimeout(
        page.evaluate(() =>
          Object.entries(localStorage).map(([name, value]) => ({
            name,
            value,
          }))
        ),
        timeoutMs
      );

      if (localStorageEntries != null && localStorageEntries.length > 0) {
        origins.push({ origin, localStorage: localStorageEntries });
        seen.add(origin);
      }
    } catch {
      // Best effort; cookies are enough for cookie-based auth.
    }
  }

  return origins;
}

/**
 * Captures browser storage state with a hard timeout.
 *
 * Playwright's storageState() can occasionally wait on a busy page. If it
 * does, fall back to reading cookies and localStorage directly.
 */
export async function captureStorageState(
  context: BrowserContext,
  timeoutMs: number = 3_000
): Promise<StorageState> {
  const viaPlaywright = await withTimeout(
    context.storageState().catch(() => null),
    timeoutMs
  );
  if (viaPlaywright != null) {
    return viaPlaywright;
  }

  console.warn(
    "storageState() timed out or failed; falling back to cookies/localStorage"
  );

  const cookies = await context.cookies();
  const origins = await captureOrigins(context, () => true);

  return { cookies, origins };
}

/**
 * Fast path for the Yahoo session: read cookies directly and keep only the
 * Yahoo Mail origin. This avoids storageState()'s timeout on a busy ad-laden
 * page and never touches the third-party cookie jar.
 */
export async function captureYahooStorageState(
  context: BrowserContext
): Promise<StorageState> {
  const cookies = await context.cookies();
  const origins = await captureOrigins(
    context,
    (origin) => origin === YAHOO_MAIL_ORIGIN
  );

  return sanitizeYahooStorageState({ cookies, origins });
}
