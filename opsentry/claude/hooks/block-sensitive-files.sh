#!/bin/bash
# block-sensitive-files.sh
# PreToolUse hook — blocks Claude Code from reading sensitive files
# Exit code 2 = block the action, stderr message goes to Claude as feedback

set -euo pipefail

LOG_FILE="$HOME/.claude/guardrail-blocks.log"
HOOK_NAME="block-sensitive-files"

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

# Get the file path depending on the tool
FILE_PATH=""
if [ "$TOOL_NAME" = "Read" ]; then
  FILE_PATH=$(echo "$INPUT" | jq -r '.tool_input.file_path // ""')
elif [ "$TOOL_NAME" = "Bash" ]; then
  COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // ""')
  # Check if bash command references sensitive files
  SENSITIVE_PATTERNS=(
    '\.env'
    'credentials\.'
    'secret'
    'token'
    '\.pem'
    '\.key$'
    '\.crt$'
    '\.p12'
    '\.pfx'
    '\.keystore'
    '\.jks'
    '\.ssh/'
    '\.aws/'
    '\.azure/'
    '\.gcloud/'
    'snowflake\.config'
    'profiles\.yml'
    'connections\.toml'
  )
  # Shell globbing and quoting can spell a name without the literal text
  # (.e[n][v], .e\nv, .e"n"v). Match against a copy with glob brackets,
  # backslashes and quotes removed as well as the raw command.
  STRIPPED=$(echo "$COMMAND" | tr -d "[]\\\\\"'")
  # A ? or [...] wildcard inside a dot-file name selects hidden files by
  # pattern, which is how the patterns above are evaded; block it outright.
  if echo "$COMMAND" | grep -qE "(^|[[:space:]/=\"'])\.[^[:space:]/]*[?[]"; then
    log_block "Wildcard on a hidden file name" "$COMMAND"
    echo "BLOCKED: Glob wildcards (? or [...]) in hidden file names are not allowed; they can select .env and other secret files without naming them. Name the file explicitly." >&2
    exit 2
  fi
  for pattern in "${SENSITIVE_PATTERNS[@]}"; do
    if echo "$COMMAND" | grep -qiE "$pattern" || echo "$STRIPPED" | grep -qiE "$pattern"; then
      log_block "Matched pattern: $pattern" "$COMMAND"
      echo "BLOCKED: Command references a sensitive file pattern ($pattern). Do not access credential files, .env files, or secret files. Ask the developer to provide the specific values you need." >&2
      exit 2
    fi
  done
  exit 0
fi

# For Read tool — check against blocked patterns
if [ -n "$FILE_PATH" ]; then
  BLOCKED_PATTERNS=(
    '\.env$'
    '\.env\.'
    'credentials\.json'
    'credentials\.yaml'
    'credentials\.toml'
    'secret'
    'token'
    '\.pem$'
    '\.key$'
    '\.crt$'
    '\.p12$'
    '\.pfx$'
    '\.keystore$'
    '\.jks$'
    '/\.ssh/'
    '/\.aws/'
    '/\.azure/'
    '/\.gcloud/'
    'snowflake\.config'
    'profiles\.yml'
    'connections\.toml'
    '/secrets/'
    '/credentials/'
    '/private/'
    '/keys/'
  )
  for pattern in "${BLOCKED_PATTERNS[@]}"; do
    if echo "$FILE_PATH" | grep -qiE "$pattern"; then
      log_block "Matched pattern: $pattern" "$FILE_PATH"
      echo "BLOCKED: Access to '$FILE_PATH' is denied by company security policy. This file matches a protected pattern ($pattern). Ask the developer to provide the specific non-sensitive values you need." >&2
      exit 2
    fi
  done
fi

exit 0
