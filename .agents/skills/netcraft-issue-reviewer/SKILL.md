---
name: netcraft-issue-reviewer
description: Review Netcraft false-negative ("no threats" / "rejected") tech-support scam appeal candidates queued in redirectChecker, visually inspect stored report-time screenshots and evidence, approve legitimate scams using the standard appeal template with audit notes, and reject false positives with tagged reasons.
---

# Netcraft Issue Reviewer

Use this skill whenever asked to review pending Netcraft issue candidates (manually or via the scheduled review script).

## Commands

Run from the repository root via Docker (`app` service) or locally:

```bash
# List pending candidates (also reclaims stale in_review claims automatically)
docker compose exec -T app node dist/scripts/netcraftIssueQueue.js list --status candidate --reclaim-stale --limit 20 --json

# Inspect full evidence for one candidate (add --fetch-urlscan only if screenshot/evidence is ambiguous)
docker compose exec -T app node dist/scripts/netcraftIssueQueue.js inspect <id> --json

# Claim before investigating (prevents duplicate review across overlapping runs)
docker compose exec -T app node dist/scripts/netcraftIssueQueue.js claim <id> --reviewer agent

# Approve and submit the standard appeal to Netcraft API v3 (attaches local screenshot automatically)
# Always record a concise, factual audit explanation in --notes.
docker compose exec -T app node dist/scripts/netcraftIssueQueue.js submit <id> --reviewer agent --notes "<brief factual audit explanation>"

# Reject a false positive, broken capture, or ambiguous candidate with a leading tag in --notes
docker compose exec -T app node dist/scripts/netcraftIssueQueue.js reject <id> --reviewer agent --notes "[<fp_tag>] <brief factual reason>"

# View queue totals and overturn counts
docker compose exec -T app node dist/scripts/netcraftIssueQueue.js stats
```

## Review Procedure

1. Run `netcraftIssueQueue.js list --status candidate --reclaim-stale --limit 20 --json`. If the list is empty, report `0 pending` and stop.
2. For each candidate (up to the requested batch limit):
   - Run `claim <id> --reviewer agent` first. If claiming fails (already claimed or handled elsewhere), skip it.
   - Visually inspect the stored report-time screenshot at `./<screenshot_path>` (relative to the repository root, e.g. `./data/evidence/screenshots/<sha256>.png`) using `read_file`.
   - Review the candidate's structured evidence (`classifier`, `decision_model`, `signals`, `phones`, `campaign_id`, `discovery_source`, `infra`, `links`). Only run `inspect <id> --fetch-urlscan --json` if the local screenshot and metadata are ambiguous and a URLScan check is needed to decide.
3. Decide **Approve (Submit)** vs. **Reject**:
   - **Approve (`submit <id> --reviewer agent --notes "<audit explanation>"`):**
     - ONLY when the screenshot (and supporting evidence) clearly confirms a real tech-support scam that Netcraft misclassified:
       - Fake Microsoft/Windows Defender, Windows Security Center, Apple/iCloud, or browser virus/infection/device-locked alert, fake BSOD or fake scan overlay, or coercive "call support" / helpline popup.
       - Interactive consent/cookie/age-gate decoy where the captured screenshot already shows the triggered tech-support scam overlay, OR where strong corroborating evidence (active browser lock signals, extracted toll-free callback phone number, campaign match, and URLScan/DOM proof) confirms an active tech-support scam.
     - **Auditability:** Always pass a concise, factual `--notes` explanation describing what you observed in the screenshot and evidence (for example: `"Confirmed fake Windows Security Center virus warning with helpline prompt, keyboard lock signal, and extracted callback number"`). The standard appeal template is submitted automatically.
   - **Reject (`reject <id> --reviewer agent --notes "[<tag>] <reason>"`):**
     - When it is a false positive, unappealable, blank/broken, or lacks clear visual proof for a Netcraft analyst, using one of these leading tags:
       - `[affiliate_scareware]` — Legitimate or gray-area antivirus affiliate / renewal / download lead-gen lander (no remote-support tech-support scam workflow).
       - `[benign_or_decoy]` — Legitimate brand site, benign parked/404/error page, Cloudflare challenge interstitial, or unrelated commercial/media page with no tech-support scam content.
       - `[blank_or_broken]` — Blank screen, half-rendered background, or broken load with no visible scam content that a Netcraft analyst could verify from the screenshot.
       - `[not_tech_support]` — Unrelated spam, ad-network redirect, or non-scam page outside target scope.
       - `[ambiguous]` — Insufficient visual and technical evidence to confidently assert misclassification.
4. Finish with a concise summary: counts of submitted vs. rejected candidates (grouped by rejection tag) and any notable recurring false-positive patterns.
