#!/usr/bin/env bash
# allowforge composite-action runner. Inputs arrive as ALLOWFORGE_* env vars
# (never interpolated into the shell by the workflow, so paths cannot inject
# commands). Also runnable locally: set the same vars and GITHUB_OUTPUT /
# GITHUB_STEP_SUMMARY to temp files to dry-run the exact CI behaviour.
set -uo pipefail

ACTION_PATH="${ALLOWFORGE_ACTION_PATH:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
HISTORY="${ALLOWFORGE_HISTORY:-}"
SETTINGS="${ALLOWFORGE_SETTINGS:-.claude/settings.json}"
CONFIG="${ALLOWFORGE_CONFIG:-}"
OUT="${ALLOWFORGE_OUT:-allowforge-report}"
FAIL_ON="${ALLOWFORGE_FAIL_ON:-unsafe}"
ANONYMISE="${ALLOWFORGE_ANONYMISE:-false}"
CLI="$ACTION_PATH/dist/cli.js"

fail() { echo "::error::allowforge: $1" >&2; exit 2; }

case "$FAIL_ON" in unsafe|review|never) ;; *) fail "fail-on must be unsafe, review or never (got: $FAIL_ON)";; esac
[ -f "$CLI" ] || fail "dist/cli.js not found under $ACTION_PATH — build step did not run"
[ -n "$SETTINGS" ] && [ ! -f "$SETTINGS" ] && fail "settings file not found: $SETTINGS"
[ -n "$HISTORY" ] && [ ! -f "$HISTORY" ] && fail "history file not found: $HISTORY"
[ -n "$CONFIG" ] && [ ! -f "$CONFIG" ] && fail "config file not found: $CONFIG"

mkdir -p "$OUT"
ARGS=()
[ -n "$SETTINGS" ] && ARGS+=(--settings "$SETTINGS")
[ -n "$CONFIG" ] && ARGS+=(--config "$CONFIG")
[ "$ANONYMISE" = "true" ] && ARGS+=(--anonymise)

VERDICT="AUDIT"
SAVED=""
if [ -n "$HISTORY" ]; then
  node "$CLI" analyze --history "$HISTORY" "${ARGS[@]}" --out "$OUT" > "$OUT/console.md"
  CODE=$?
  # 0 SAFE / 1 REVIEW / 2 UNSAFE are verdicts, not crashes; report.json
  # distinguishes a real verdict from a usage error.
  [ -f "$OUT/report.json" ] || { cat "$OUT/console.md" >&2; fail "analyze produced no report (exit $CODE)"; }
  REPORT_JSON="$(node -e 'process.stdout.write(require("node:path").resolve(process.argv[1]))' "$OUT/report.json")"
  VERDICT="$(node -e 'const r=JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(r.verdict)' "$REPORT_JSON")"
  SAVED="$(node -e 'const r=JSON.parse(require("node:fs").readFileSync(process.argv[1],"utf8"));process.stdout.write(String(r.replay.saved))' "$REPORT_JSON")"
  case "$VERDICT" in SAFE|REVIEW|UNSAFE) ;; *) fail "could not read verdict from $OUT/report.json";; esac
else
  node "$CLI" audit --settings "$SETTINGS" > "$OUT/findings.json"
  CODE=$?
  VERDICT="SAFE"; [ "$CODE" -eq 1 ] && VERDICT="REVIEW"; [ "$CODE" -ge 2 ] && VERDICT="UNSAFE"
  {
    echo "# allowforge audit"
    echo
    echo "**Verdict: $VERDICT** (settings audit only; supply a history file for rule synthesis + replay proof)"
    echo
    echo '```json'
    cat "$OUT/findings.json"
    echo '```'
  } > "$OUT/report.md"
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  {
    echo "verdict=$VERDICT"
    echo "report-dir=$OUT"
    echo "prompts-saved=$SAVED"
  } >> "$GITHUB_OUTPUT"
fi
if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -f "$OUT/report.md" ]; then
  cat "$OUT/report.md" >> "$GITHUB_STEP_SUMMARY"
fi

echo "allowforge verdict: $VERDICT${SAVED:+ (prompts saved on history: $SAVED)}"
case "$FAIL_ON:$VERDICT" in
  unsafe:UNSAFE|review:UNSAFE|review:REVIEW)
    echo "::error::allowforge verdict $VERDICT meets fail-on=$FAIL_ON — see $OUT/report.md" >&2
    exit 1 ;;
esac
exit 0
