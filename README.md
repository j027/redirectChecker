# Tech Support Scam Hunter

An automated system that finds tech support scams across online ad networks and typosquatted domains, monitors scam redirect chains as they rotate, reports confirmed scams to security services and hosting providers, and tracks when they get blocked or taken down.

## Content Warning

**This software loads NSFW content.** Some hunters monitor ads on adult websites (including Pornhub) to catch tech support scams, and screenshots are captured for AI classification. Users must be of legal age in their jurisdiction.

## How It Works

The system runs three continuous loops managed through a Discord bot:

1. **Discover** — Automated hunters visit ad placements and typosquatted domains, follow redirect chains in a stealth browser, and identify scam redirectors (cloakers).
2. **Monitor** — The redirect checker watches discovered redirectors so that when scammers swap in a new landing page, it is caught and classified automatically.
3. **Detect, Report & Track** — Screenshots and suspicious browser behaviors (such as fullscreen traps, keyboard/pointer locks, or browser-freezing loops) are evaluated by a local AI classifier (with an optional second-stage vision model). Confirmed scams are reported to browser blocklists, threat-intelligence feeds, and hosting abuse contacts, then monitored for takedowns.

For full technical details on classification signals, proxy isolation, pacing schedules, reporting channels, and follow-up tracking, see [docs/architecture.md](docs/architecture.md).

## Hunters

Each hunter can be individually enabled or disabled under `hunters` in `config.json`:

| Hunter | Source | Default | What it does |
|--------|--------|---------|--------------|
| **Typosquat** | `typosquats.json` | Enabled | Visits misspelled popular domains and prioritizes active rotating redirectors |
| **AdSpyGlass** | `adspyglass.json` | Enabled | Triggers popunder/tabunder ads across AdSpyGlass-mediated sites and follows destinations |
| **ExoClick** | `exoclick.json` | Opt-in | Triggers popunder/tabunder ads across direct ExoClick publisher sites |
| **TrafficStars** | `trafficstars.json` | Opt-in | Triggers popunder/tabunder ads across direct TrafficStars (`tsyndicate.com`) publisher sites |
| **ClickAdilla** | `clickadilla.json` | Opt-in | Triggers popunder/tabunder ads across direct ClickAdilla (`wpadmngr.com`) publisher sites |
| **HilltopAds** | `hilltopads.json` | Opt-in | Triggers popunder/tabunder ads across direct HilltopAds publisher sites |
| **AdSense** | `adsenseTargets` (default: 123Greetings) | Enabled | Scans GPT/AdSense ad slots, unwraps click URLs, and follows landing pages |
| **Taboola** | Yahoo Mail | Opt-in | Signs into a configured mailbox and follows native ad placements |
| **Web Push** | Organic push traps (FCM inbox) | Opt-in | Discovers browser-notification push traps organically, subscribes via a persistent Chrome FCM inbox, extracts click URLs from Service Workers, and follows them during peak hours |
| **Search Ad** *(legacy)* | Third-party search ad portals | Opt-in | Follows sponsored links from syndicated search widgets — largely defunct after Google restricted/retired AFS/AFD third-party search arbitrage |
| **Pornhub Ad** *(legacy)* | Pornhub / TrafficJunky | Opt-in | Fetches and follows adult ad redirects — low/zero recent scam yield after upstream moderation tightened |

Legacy hunters remain in the codebase so historical database rows (`ads`, `search_ads`, `hunter_events`) stay queryable via `/ads` and `/hunterlogs`, and can still be re-enabled in `config.json` at any time.

Enabled popunder hunters (**AdSpyGlass**, **ExoClick**, **TrafficStars**, **ClickAdilla**, **HilltopAds**) automatically share a single scheduler slot and rotate round-robin across cycles so each mobile IP only visits one popunder network per cycle.

## Tech Stack & Prerequisites

- **Stack:** Node.js 24, TypeScript, PostgreSQL 18, Patchright (Chrome), ONNX Runtime, Discord.js, Vitest
- **Prerequisites:** Docker + Docker Compose (recommended) or Node.js 24 with Yarn, PostgreSQL, a Discord bot token, proxies for hunting/redirect checking/classification, and API keys for the reporting services you want enabled

## Quick Start

### Docker Compose (Recommended)

1. Clone the repository and create `config.json` (see `src/config.ts` for all fields) and `.env` (Postgres password and API keys).
2. Start the stack and apply database migrations:

```bash
git clone https://github.com/j027/redirectChecker.git
cd redirectChecker
docker compose up -d --build
docker compose exec app yarn migrate:dev
```

Google Chrome is pinned with SHA-256 verification in `Dockerfile`.

### Local Development

```bash
corepack enable
yarn install
yarn init-db:dev      # Initialize schema on a fresh database
yarn migrate:dev      # Apply incremental migrations
yarn start:dev        # Build/run in dev mode
```

For production builds outside Docker: `yarn build && yarn start`.

## Discord Commands

### Monitoring & Redirects

| Command | Description |
|---------|-------------|
| `/status` | View all active monitored redirects, recent destinations, and redirect checker pacing |
| `/add` | Add a redirect URL to monitor |
| `/remove` | Retire a monitored redirect |
| `/takedown_status` | View recent takedown timings across blocklists, DNS, and hosting probes |
| `/ads` | Browse recent ads captured by hunters (filterable by scam/clean) |

### Reporting & Review

| Command | Description |
|---------|-------------|
| `/report_log` | View recent outbound report submissions and responses |
| `/report_stats` | View report delivery rates, follow-up outcomes, and report-to-action timing |
| `/report_followups` | Check provider-tracked report status (Netcraft, Web Risk, CRDF Labs, URLScan, Cloudflare) |
| `/report_issue_review` | Review and approve/reject Netcraft misclassification issue candidates |
| `/abuse-reports` | View recent MSRC and XARF hosting abuse reports |
| `/drex` | Review and label candidates evaluated by the optional decision model |

### Stats & Diagnostics

| Command | Description |
|---------|-------------|
| `/scam-stats-daily` | Unique scams reported per day over the last 7 days |
| `/scam-stats-monthly` | Unique scams reported per month |
| `/proxy` | View hunter proxy IP, `/24` pool health & saturation, pacing status, and recent events |
| `/hunterlogs` | Inspect recent hunter event logs |
| `/redirectlogs` | Inspect recent redirect checker event logs |

## Testing

```bash
yarn test
```

Browser integration tests require a display (or `xvfb-run`).

## License

See [LICENSE](LICENSE).

## Disclaimer

This tool is intended for cybersecurity research to combat online scams. Users must comply with applicable laws. Some takedown status checks use undocumented APIs where no public alternatives exist.
