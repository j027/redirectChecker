#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:/usr/local/bin:/usr/bin:/bin:${PATH:-}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="${REPO_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
DOCKER_SERVICE="${DOCKER_SERVICE:-app}"
AGY_BIN="${AGY_BIN:-$(command -v agy || true)}"
AGY_MODEL="${AGY_MODEL:-gemini-helium-xhigh}"
LOCK_FILE="${LOCK_FILE:-${TMPDIR:-/tmp}/redirect-checker-netcraft-issue-review.lock}"
LOG_FILE="${LOG_FILE:-$REPO_DIR/data/netcraft-issue-review-cron.log}"
PRINT_TIMEOUT="${PRINT_TIMEOUT:-20m}"
BATCH_LIMIT="${BATCH_LIMIT:-20}"
MAX_LOG_BYTES="${MAX_LOG_BYTES:-5242880}"

mkdir -p "$(dirname "$LOG_FILE")"

# Single-file rotation if log exceeds MAX_LOG_BYTES (default 5 MB)
if [[ -f "$LOG_FILE" ]]; then
  log_size="$(stat -c%s "$LOG_FILE" 2>/dev/null || wc -c < "$LOG_FILE" 2>/dev/null || echo 0)"
  if (( log_size > MAX_LOG_BYTES )); then
    mv -f "$LOG_FILE" "${LOG_FILE}.1"
  fi
fi

# Prevent overlapping scheduled runs
exec 9>"$LOCK_FILE"
if ! flock -n 9; then
  exit 0
fi

cd "$REPO_DIR"

# Skip quietly if the app container is not running
if ! docker compose ps --status running --services 2>/dev/null | grep -qx "$DOCKER_SERVICE"; then
  echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] ${DOCKER_SERVICE} container not running; skipping." >> "$LOG_FILE"
  exit 0
fi

# Pre-check pending queue (and reclaim stale in_review claims) before waking the agent
pending_json="$(docker compose exec -T "$DOCKER_SERVICE" node dist/scripts/netcraftIssueQueue.js list --status candidate --reclaim-stale --limit 1 --json 2>/dev/null || echo '[]')"
if ! grep -q '"id"' <<<"$pending_json"; then
  exit 0
fi

if [[ -z "${AGY_BIN}" || ! -x "${AGY_BIN}" ]]; then
  echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] ERROR: agent CLI not found (set AGY_BIN or add agy to PATH)" >> "$LOG_FILE"
  exit 1
fi

{
  echo "================================================================================"
  echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] Starting scheduled Netcraft issue review (model=${AGY_MODEL:-default}, limit=${BATCH_LIMIT})"
  echo "================================================================================"
} >> "$LOG_FILE"

PROMPT="Use the netcraft-issue-reviewer skill (.agents/skills/netcraft-issue-reviewer/SKILL.md) to review up to ${BATCH_LIMIT} pending Netcraft issue candidates right now. Inspect each stored screenshot and structured evidence carefully, submit confirmed tech-support scams using the standard appeal template with a brief factual audit explanation in --notes, reject false positives or broken captures with tagged --notes, and finish with a concise summary."

cmd=(
  "$AGY_BIN"
  --dangerously-skip-permissions
  --print-timeout "$PRINT_TIMEOUT"
  -p "$PROMPT"
)

if [[ -n "${AGY_MODEL:-}" ]]; then
  cmd+=(--model "$AGY_MODEL")
fi

set +e
"${cmd[@]}" >> "$LOG_FILE" 2>&1
rc=$?
set -e

echo "[$(date -u '+%Y-%m-%d %H:%M:%S UTC')] Finished scheduled review (exit=${rc})" >> "$LOG_FILE"
exit "$rc"
