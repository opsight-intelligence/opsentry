#!/bin/bash
# block-pii-leakage.sh
# PreToolUse hook -- blocks Claude Code from writing PII patterns into source files.
# Checks Write, Edit, MultiEdit, NotebookEdit and Bash inputs for SSNs, credit card numbers
# and Korean RRNs. The block log records only the category, never the matched value.
# Exit code 2 = block the action, stderr message goes to Claude as feedback.

set -euo pipefail

LOG_FILE="$HOME/.claude/guardrail-blocks.log"
HOOK_NAME="block-pii-leakage"

# Mask the number formats the PII hook detects (KR RRN, US SSN, card numbers),
# so the block log never stores them even when another hook logs the command.
mask_pii() {
  printf '%s' "$1" | sed -E \
    -e 's/[0-9]{6}-[0-9]{7}/<kr-rrn>/g' \
    -e 's/[0-9]{3}[- ][0-9]{2}[- ][0-9]{4}/<ssn>/g' \
    -e 's/[0-9]{4}[- ]?[0-9]{4,6}[- ]?[0-9]{4,5}([- ]?[0-9]{1,4})?/<card>/g'
}

# Append one JSON line to the block log. jq builds the object, so quotes,
# backslashes and newlines in the detail cannot corrupt the log, and a logging
# failure can never turn a block into an allow (hence the trailing || true).
log_block() {
  local reason="$1"
  local detail
  detail=$(mask_pii "$2")
  jq -cn \
    --arg timestamp "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" \
    --arg hook "$HOOK_NAME" \
    --arg reason "$reason" \
    --arg detail "$detail" \
    --arg user "$(whoami)" \
    '{timestamp:$timestamp,hook:$hook,reason:$reason,detail:$detail,user:$user}' \
    >> "$LOG_FILE" 2>/dev/null || true
}

INPUT=$(cat)
TOOL_NAME=$(echo "$INPUT" | jq -r '.tool_name // ""')

# Extract the content to scan based on tool type; other tools are not checked.
case "$TOOL_NAME" in
  Write) CONTENT=$(echo "$INPUT" | jq -r '.tool_input.content // ""') ;;
  Edit) CONTENT=$(echo "$INPUT" | jq -r '.tool_input.new_string // ""') ;;
  MultiEdit) CONTENT=$(echo "$INPUT" | jq -r '[.tool_input.edits[]?.new_string // ""] | join("\n")') ;;
  NotebookEdit) CONTENT=$(echo "$INPUT" | jq -r '.tool_input.new_source // ""') ;;
  Bash) CONTENT=$(echo "$INPUT" | jq -r '.tool_input.command // ""') ;;
  *) exit 0 ;;
esac

if [ -z "$CONTENT" ]; then
  exit 0
fi

# Values split into string fragments ('999' + '-' + '00', ['999', '00', '0000'])
# are re-joined with a dash so the patterns below still see them. Both the raw
# and the re-joined text are scanned.
JOINED=$(echo "$CONTENT" | sed -E "s/['\"][[:space:]]*[,+][[:space:]]*['\"]/-/g; s/-{2,}/-/g")
CONTENT="$CONTENT
$JOINED"

# ============================================================
# Default PII patterns (US locale)
# To add locale-specific patterns, append sections below.
# ============================================================

# --- US Social Security Number (XXX-XX-XXXX or XXX XX XXXX) ---
# Requires at least dashes or spaces as separators to avoid false positives on 9-digit numbers
# Well-known synthetic test SSNs are skipped, so a real one after a synthetic
# one in the same content is still caught.
SSN_MATCH=$(echo "$CONTENT" | grep -oE '\b[0-9]{3}[- ][0-9]{2}[- ][0-9]{4}\b' \
  | grep -vE '^(000-00-0000|555-55-5555|000 00 0000|555 55 5555)$' | head -1 || true)
if [ -n "$SSN_MATCH" ]; then
  log_block "US SSN pattern detected" "category=us-ssn"
  echo "BLOCKED: Content contains a pattern matching a US Social Security Number. Use synthetic test data like 000-00-0000 or 555-55-5555 instead. Never include real PII in source code." >&2
  exit 2
fi

# --- Credit Card Numbers (Visa, Mastercard, Amex, Discover) ---
# Catches: 4111-1111-1111-1111, 4111 1111 1111 1111, and 4111111111111111
CC_MATCH=$(echo "$CONTENT" | grep -oE '\b(4[0-9]{3}|5[1-5][0-9]{2}|6(011|5[0-9]{2}))[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{1,4}\b' | head -1 || true)
if [ -z "$CC_MATCH" ]; then
  # Try Amex pattern separately: 3[47]XX-XXXXXX-XXXXX or 3[47]XXXXXXXXXXXXX
  CC_MATCH=$(echo "$CONTENT" | grep -oE '\b3[47][0-9]{2}[- ]?[0-9]{6}[- ]?[0-9]{5}\b' | head -1 || true)
fi
if [ -n "$CC_MATCH" ]; then
  log_block "Credit card number pattern detected" "category=credit-card"
  echo "BLOCKED: Content contains a pattern matching a credit card number. Use synthetic test data like 4111-1111-1111-1111 instead. Never include real PII in source code." >&2
  exit 2
fi

# ============================================================
# Optional locale: KR (Korean Resident Registration Number)
# Remove or comment this section if not needed.
# ============================================================

# --- Korean Resident Registration Number (YYMMDD-NNNNNNN) ---
RRN_MATCH=$(echo "$CONTENT" | grep -oE '\b[0-9]{6}-[0-9]{7}\b' | head -1 || true)
if [ -n "$RRN_MATCH" ]; then
  log_block "Korean RRN pattern detected" "category=kr-rrn"
  echo "BLOCKED: Content contains a pattern matching a Korean Resident Registration Number. Use synthetic test data instead. Never include real PII in source code." >&2
  exit 2
fi

exit 0
