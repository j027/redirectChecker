# Architecture & Operations Guide

This document covers the internal pipeline, proxy layout, scheduling, reporting integrations, and database workflow behind Tech Support Scam Hunter.

## Pipeline Overview

```mermaid
flowchart LR
    H["Ad Hunters (hunterProxy)"] -->|"new cloaker"| RC["Redirect Checker (proxy)"]
    H -->|"screenshot + signals"| CL["Classifier + Decision Model (classifierProxy)"]
    RC -->|"new landing page"| CL
    CL -->|"confirmed scam"| REP["Reporting Services"]
    REP -->|"provider tracking ID"| FU["Report Follow-up Poller"]
    RC -->|"scam destination"| TD["Takedown Monitor"]
```

- **Hunters (`src/services/hunters/*Hunter.ts`):** Periodically browse configured ad sources (`typosquats.json`, `adspyglass.json`, `exoclick.json`, `trafficstars.json`, `clickadilla.json`, `hilltopads.json`, AdSense targets, Yahoo Mail/Taboola, and an opt-in Web Push FCM inbox `webPushInboxService.ts` + `webPushHunter.ts`). Enabled popunder hunters (`adspyglass`, `exoclick`, `trafficstars`, `clickadilla`, `hilltopads`) share one rotating scheduler slot (round-robin per cycle) to keep cycle length and per-IP popunder load flat. When `webpush` is enabled, non-scam push traps encountered by existing hunters are organically subscribed in a persistent Chrome profile (routing site traffic over `hunterProxy` while bypassing only Google's FCM endpoints), Service Worker click URLs are extracted via loopback CDP main-world `NotificationEvent('notificationclick')`, and queued clicks are evaluated during US peak hours. When a scam is detected, any intermediate cloaker/redirector is automatically added to the redirect checker (`src/services/redirects/redirectAddService.ts`).
- **Redirect Checker (`src/services/redirects/redirectMonitorService.ts`):** Polls active entries in `redirects` (`deleted_at IS NULL`) to catch rotating scam destinations and trigger reporting + takedown monitoring.
- **Takedown Monitor (`src/services/takedowns/takedownMonitorService.ts`):** Runs independent external checks (blocklists, DNS, and host probes) to measure how quickly each scam landing page goes down.
- **Report Follow-up Poller (`src/services/followups/reportFollowupService.ts`):** Polls providers that expose a status/result API for our specific submissions.

## Detection & Classification

1. **ONNX Screenshot Classifier (`aiClassifierService.ts`):** A ResNet18 ONNX model scores each captured screenshot (`is_scam`, `confidence_score`).
2. **Behavioral Signals (`signalService.ts` + `scamDecision.ts`):** Tracks fullscreen requests, keyboard/pointer lock, page freezes, worker bombs, third-party hosting, and raw IP destinations. By default, a scam verdict requires high classifier confidence (≥ 90%) combined with weighted signals.
3. **Optional Decision Model (`decisionModelService.ts`):** An OpenRouter vision model can run in `advisory` or `active` mode (configured under `decisionModel` in `config.json`) to rescue missed scams or veto false positives (such as affiliate scareware), logging telemetry to `decision_model_checks`.

## Proxies & Pacing

The system separates traffic across three proxy targets in `config.json`:

| Config Key | Typical Proxy Type | Used For |
|------------|--------------------|----------|
| `hunterProxy` | Unlimited mobile proxy (with optional `hunterProxyRotationUrl`) | Ad hunters, `hunterService.processAd()`, and low-volume Safe Browsing web form reports (`browserReportService.ts`) |
| `proxy` | Rotating residential proxy (per-GB) | Redirect checker (`browserRedirectService.ts`) |
| `classifierProxy` | Dedicated proxy independent of `hunterProxy` | AI classifier fetches, host-status probes, and background Netcraft/SmartScreen takedown checks |

### Time-Aware Pacing

Both the ad hunter and redirect checker use `src/utils/hunterSchedule.ts` to concentrate traffic during US call-center hours while throttling overnight and weekend runs (and clamping off-peak sleeps so peak hours open promptly):

- **`hunterPacing` (ad hunters):** Defaults to **Mon–Fri 9:00–17:00 ET** with **2–4 min** randomized delays during peak and a **20–30 min** off-peak trickle. Protects finite mobile carrier IP pools from burning out and keeps off-peak rotation grading alive for typosquats.
- **`redirectPacing` (redirect checker):** Defaults to **Mon–Fri 8:00–20:00 ET** with **60–90s** randomized delays during peak and **25–35 min** off-peak. Reduces paid residential proxy bandwidth overnight and on weekends.

Both blocks are optional in `config.json`; omitted fields inherit the defaults above. Use `/proxy [days]` to monitor mobile `/24` pool width, IP reuse rate, and recent typosquat scam yield.

### Typosquat Pool Tiering & Batched Hunting

`typosquatPoolService.ts` grades domains in `typosquats.json` using historical `ads` and `hunter_events` data into five tiers (`hot`, `normal`, `low`, `cold`, `unknown`) and tracks each domain's dominant recent upstream redirect gateway parent (`primaryGatewayParent`). During peak ET hours, sampling strongly favors `hot` (recent scam) and `normal` (multi-parent rotating) domains; during off-peak hours, `cold`/`unknown` domains receive higher exploration weight so newly active redirectors can be promoted while persistently failing domains back off automatically.

Per hunting cycle, `TyposquatHunter` runs a sequential staggered batch (defaults: `4` domains peak, `3` off-peak, `2–5s` stagger, configurable via `config.json` `typosquat`, with a 4-minute soft time budget and 5-minute scheduler hard timeout). Batch picks diversify across distinct upstream `primaryGatewayParent` networks so a single mobile IP avoids burning frequency caps on the same parking/zero-click gateway.

## Reporting, Follow-Ups & Takedown Monitoring

The codebase keeps a strict boundary between **provider-tracked report follow-ups** (`report_followups`) and **external takedown monitoring** (`takedown_status`):

### Report Follow-Ups (`report_followups`)

Only channels that return a submission ID and expose a status/result API are polled by `reportFollowupService.ts`:

- **Netcraft (`netcraft`):** Tracks submissions by UUID, recording classification changes, takedown state, and Netcraft's explicit `credited` tag (credit is never inferred from timing). Initial URL reports include the captured screenshot and a decision-model-based reason; screenshot evidence is retained only for redirect-checker reports. Misclassification candidates are surfaced in `/report_issue_review` for manual approval. A successful appeal gets its own seven-day polling window and closes as `resolved` or `no_effect`.
- **Google Web Risk (`web_risk`):** Polls the long-running submission operation (`SUCCEEDED` = added to blocklist, `CLOSED` = no action) and records whether Safe Browsing later flags the destination.
- **CRDF Labs (`crdf`):** Submits via API v2 (`POST /api/v2/submissions`) and polls `GET /api/v2/submissions/{ref}` under a shared rate limiter (spaced to stay within the default 2 req/min and 200 req/day quotas), recording URL state (`accepted`, `rejected`, `pending`, `error`), verdict, and database insertion status.
- **URLScan (`urlscan`) & Cloudflare URL Scanner (`cloudflare_urlscan`):** Poll their respective result endpoints (`GET /api/v1/result/{uuid}/` and `GET .../urlscanner/v2/result/{uuid}`) until scan completion, record verdict/score/categories/brands, and transition immediately to `completed`.

### External Takedown Checks (`takedown_status`)

`takedownMonitorService.ts` independently checks whether reported scam destinations have been blocked or removed:

- **Google Safe Browsing v5** (local hash-list sync via `safeBrowsingV5Service.ts`)
- **Netcraft extension API** and **Microsoft SmartScreen** (routed through `classifierProxy`)
- **DNS resolution** (`NXDOMAIN` / unresolvable)
- **Verified host suspension probes** (`on-forge.com`, `b-cdn.net`, `azurefd.net`, `azurestaticapps.net`)

### Submit-Only & Abuse Channels

Other reporting channels (such as MSRC Abuse API v3.0, XARF email, Discourse, Safe Browsing CRX/web form, VirusTotal, MetaDefender, CheckPhish, Hybrid Analysis, and Kaspersky) are logged in `report_submissions` (including MSRC ticket GUIDs in `external_id`) without per-report status polling.

## Database & Migrations

- Full baseline schema lives in `src/schema.sql`.
- Incremental migrations live in `migrations/` and are applied with `yarn migrate:dev` (or `docker compose exec app yarn migrate:dev`). See [migrations/README.md](../migrations/README.md) for migration conventions.
- Whenever a migration modifies tables or views, keep `src/schema.sql` in sync so fresh `yarn init-db:dev` runs match migrated databases.
