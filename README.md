# Tech Support Scam Hunter

An automated system that hunts tech support scams by following malicious ad redirects across the web. It monitors scam campaigns, classifies fraudulent sites with AI, reports them to security services, and tracks their takedown status.

## Content Warning

**This software loads NSFW content.** It monitors ads on adult sites (including Pornhub) as part of scam detection. Browser instances will display explicit content, and screenshots of adult sites are captured for AI analysis. Users must be of legal age in their jurisdiction.

## How It Works

1. **Hunters** crawl ads from search engines, adult sites, and typosquatted domains
2. **Browser automation** follows redirect chains using stealth techniques (Patchright, proxy rotation, fingerprint spoofing)
3. **AI classifier** (ResNet18 ONNX model) analyzes screenshots to detect scam pages
4. **Signal detection** identifies suspicious behaviors (fullscreen requests, keyboard/pointer lock, worker bombs)
5. **Scam decision** requires: classifier confidence ≥ 90% AND at least one weighted signal
6. **Reporting** submits confirmed scams to Google SafeBrowsing, Netcraft, and SmartScreen
7. **Takedown monitoring** tracks when security services flag the URLs
8. **Discord bot** provides management, alerts, and debugging via slash commands

### Hunters

| Hunter | Source | Method |
|--------|--------|--------|
| Search Ad | Syndicated search ad networks | Scrapes iframe ads from search result pages |
| Pornhub Ad | Pornhub ad API | Fetches and follows ad redirect URLs |
| AdSpyGlass | Adult sites using AdSpyGlass | Triggers popunder ads by clicking video players |
| Typosquat | Typosquatted domains | Visits domains from `typosquats.json` and follows redirects |
| AdSense | 123greetings GPT/AdPushup ad slots | Scans filled ad iframes, unwraps Google click URLs, and opens raw trackers when a destination cannot be unwrapped |
| Taboola | Yahoo Mail top-right/top-rail ad auctions | Logs in with the configured Yahoo account, intercepts Taboola OpenRTB responses, extracts destinations, and follows direct or click destinations |

## Tech Stack

- **Runtime**: Node.js 24 + TypeScript
- **Database**: PostgreSQL
- **Browser**: Patchright (stealth Playwright fork)
- **AI/ML**: ONNX Runtime (model trained with Ultralytics YOLO)
- **Bot**: Discord.js
- **Testing**: Vitest

## Prerequisites

- Node.js 24 with Yarn
- PostgreSQL
- Discord bot token
- Mobile proxy (unlimited data) for hunters + rotating residential proxy for the redirect checker
- Google Web Risk API credentials (for reporting)
- Chromium (installed via Playwright)

## Setup

```bash
git clone https://github.com/j027/redirectChecker.git
cd redirectChecker
corepack enable
yarn install
```

Create `config.json` following the structure in `src/config.ts`, and a `.env` with Postgres/API credentials.

```bash
yarn init-db:dev      # Initialize database
yarn deploy:dev       # Register Discord commands
yarn start:dev        # Start in dev mode
```

For production: `yarn build && yarn start`

## Discord Commands

| Command | Description |
|---------|-------------|
| `/add <url> <type>` | Add a redirect to monitor |
| `/remove <id>` | Remove a redirect |
| `/status` | View all redirects and their current status |
| `/takedown_status [count]` | View recent takedowns and timing |
| `/hunterlogs` | View hunter event logs (filterable by hunter/event type) |
| `/ads` | Browse detected ads with scam/clean filtering |
| `/redirectlogs` | View redirect checker logs (filterable by event/source) |
| `/proxy [days]` | View hunter proxy IP, `/24` pool health & saturation, pacing status, and recent events |
| `/report_log [channel] [status] [url] [count]` | View recent outbound report submissions and responses |
| `/report_stats [days]` | View report delivery rates and report-to-action timing |
| `/report_followups [channel] [origin] [status] [url] [days] [limit]` | Track Netcraft, Web Risk, CRDF Labs, URLScan, and Cloudflare URL Scanner report outcomes over time |
| `/report_issue_review [id] [action] [limit]` | Review and approve/reject Netcraft misclassification issue candidates |

### Report follow-ups

Successful Netcraft reports are tracked by their submission UUID. The follow-up
poller records classification changes, the `credited` tag, and Netcraft's
takedown state. Credit is only ever taken from Netcraft's explicit `credited`
tag; the system does not infer credit from timing or ordering.

Netcraft misclassification candidates are surfaced through
`/report_issue_review` for manual approval. Nothing is submitted to Netcraft
automatically. Screenshot evidence is retained only for redirect-checker
reports.

Web Risk submissions are tracked by their long-running operation. `SUCCEEDED`
means the URL was added to a Safe Browsing blocklist; `CLOSED` means no action
was taken. The follow-up also records whether Safe Browsing later flagged the
destination and how long it took.

CRDF Labs submissions use the v2 API (`POST /api/v2/submissions`) and are
tracked via `GET /api/v2/submissions/{ref}` under a shared rate limiter (to stay
within the default 2 req/min and 200 req/day quotas), recording URL state
(`accepted`, `rejected`, `pending`, `error`), verdict, and whether the URL was
newly added to CRDF's database.

URLScan (`GET /api/v1/result/{uuid}/`) and Cloudflare URL Scanner
(`GET .../urlscanner/v2/result/{uuid}`) follow-ups poll until the scan finishes,
recording the final malicious verdict, score, categories, and brands, and then
transition immediately to `completed`.

### Hunter pacing & proxy isolation

To reduce mobile proxy IP-pool burnout, the ad hunter scheduler uses
time-aware pacing with randomized jitter (configurable via `hunterPacing` in
`config.json`, defaulting to **2–4 min** delays Mon–Fri 9:00–17:00 ET and a
**20–30 min** off-peak trickle nights/weekends, clamping off-peak sleeps so
peak hours open promptly). The redirect checker uses the same scheduler
(configurable via `redirectPacing`, defaulting to **60–90s** delays Mon–Fri
8:00–20:00 ET and **25–35 min** off-peak) to save paid residential proxy
bandwidth overnight and on weekends. Background Netcraft and SmartScreen
takedown checks route through `classifierProxy` rather than `hunterProxy`.

## Testing

```bash
yarn test
```

Some tests require a display for non-headless browser instances.

## License

See [LICENSE](LICENSE).

## Disclaimer

This tool is for cybersecurity research to combat online scams. Users must comply with applicable laws. Some takedown status checks use undocumented APIs where no public alternatives exist.
