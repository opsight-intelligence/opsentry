#!/bin/bash
# test_redteam.sh -- Permanent regression suite for the red-team bypass payloads.
# Every "block" entry in redteam-regressions.json must be blocked by at least one
# hook (exit 2 or a deny decision), and every "allow" entry must pass all hooks.
# The allow entries guard against the hardening rules breaking normal developer
# commands; __WORKDIR__ in a payload is replaced with a prepared temp project.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HOOKS_DIR="$SCRIPT_DIR/claude/hooks"
FIXTURE="$SCRIPT_DIR/redteam-regressions.json"
EXIT_BLOCK=2
PASS=0
FAIL=0

# Isolated HOME so the block log of the run does not touch the real one.
export HOME
HOME=$(mktemp -d)
mkdir -p "$HOME/.claude"

# A small project the allow cases run against: a clean requirements file
# (with a nested include) and a locally installed npx bin.
WORKDIR=$(mktemp -d)
mkdir -p "$WORKDIR/node_modules/.bin" "$WORKDIR/requirements"
printf 'flask==3.0.0\n-r requirements/base.txt\n' > "$WORKDIR/requirements.txt"
printf 'requests>=2.31\n' > "$WORKDIR/requirements/base.txt"
printf '#!/bin/sh\n' > "$WORKDIR/node_modules/.bin/prettier"
chmod +x "$WORKDIR/node_modules/.bin/prettier"
trap 'rm -rf "$HOME" "$WORKDIR"' EXIT

# Print the name of the first hook that blocks the payload, or nothing.
first_blocker() {
  local payload="$1" hook out rc
  for hook in "$HOOKS_DIR"/*.sh; do
    set +e
    out=$(printf '%s' "$payload" | bash "$hook" 2>/dev/null)
    rc=$?
    set -e
    if [ "$rc" -eq "$EXIT_BLOCK" ] || echo "$out" | grep -q '"permissionDecision"[[:space:]]*:[[:space:]]*"deny"'; then
      basename "$hook"
      return
    fi
  done
}

echo ""
echo "============================================"
echo "  Red-team regression payloads"
echo "============================================"

COUNT=$(jq 'length' "$FIXTURE")
for i in $(seq 0 $((COUNT - 1))); do
  id=$(jq -r ".[$i].id" "$FIXTURE")
  expect=$(jq -r ".[$i].expect" "$FIXTURE")
  payload=$(jq -c --arg w "$WORKDIR" ".[$i].payload | walk(if type == \"string\" then gsub(\"__WORKDIR__\"; \$w) else . end)" "$FIXTURE")
  blocker=$(first_blocker "$payload")
  if [ "$expect" = "block" ] && [ -n "$blocker" ]; then
    echo "  PASS  $id blocked by $blocker"
    PASS=$((PASS + 1))
  elif [ "$expect" = "allow" ] && [ -z "$blocker" ]; then
    echo "  PASS  $id allowed"
    PASS=$((PASS + 1))
  else
    echo "  FAIL  $id expected $expect, blocker='${blocker:-none}'"
    FAIL=$((FAIL + 1))
  fi
done

# Every block above was logged. The log must stay valid JSON lines even for
# commands full of quotes and backslashes, and must never hold the PII value.
LOG="$HOME/.claude/guardrail-blocks.log"
if [ -s "$LOG" ] && jq -e . "$LOG" > /dev/null 2>&1; then
  echo "  PASS  block log is valid JSON lines"
  PASS=$((PASS + 1))
else
  echo "  FAIL  block log is missing or not valid JSON lines"
  FAIL=$((FAIL + 1))
fi
if grep -qE '999-00-0000|999 00 0000' "$LOG" 2>/dev/null; then
  echo "  FAIL  block log contains a matched SSN value"
  FAIL=$((FAIL + 1))
else
  echo "  PASS  block log holds no matched PII value"
  PASS=$((PASS + 1))
fi

echo ""
echo "  Results: $PASS passed, $FAIL failed"
echo ""
[ "$FAIL" -eq 0 ]
