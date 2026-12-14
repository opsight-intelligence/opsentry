#!/bin/bash
# block-git-commands.sh
# PreToolUse hook — blocks Claude Code from executing any git commands
# Exit code 2 = block the action, stderr message goes to Claude as feedback

set -euo pipefail

LOG_FILE="$HOME/.claude/guardrail-blocks.log"
HOOK_NAME="block-git-commands"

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

# Only check Bash commands
if [ "$TOOL_NAME" != "Bash" ]; then
  exit 0
fi

COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // ""')

# Block any command that starts with git or contains git as a chained command
# Also catches full-path invocations like /usr/bin/git
if echo "$COMMAND" | grep -qE '(^|\s|;|&&|\|\|)(/\S+/)?git\s'; then
  log_block "Git command detected" "$COMMAND"
  echo "BLOCKED: Git commands are not allowed. Write the git command as text for the developer to review and run manually." >&2
  exit 2
fi

# Storing git in a variable only makes sense to run it later as $VAR.
if echo "$COMMAND" | grep -qE "=[\"']?(/\S+/)?git([\"';[:space:]]|$)"; then
  log_block "git assigned to a variable" "$COMMAND"
  echo "BLOCKED: Assigning git to a variable is not allowed. Git commands are run by the developer." >&2
  exit 2
fi

# === GITHUB CLI ===
# gh changes repositories server-side (merge, delete branches, releases), so
# only read-only subcommands are allowed.
GH_CALL="(^|[[:space:];&|(\`])(/\S+/)?gh[[:space:]]+"
GH_READ_ONLY='^((pr|issue|run|release|repo|workflow|gist|label|cache|ruleset)[[:space:]]+(view|list|status|diff|checks|watch)|auth[[:space:]]+status|status|search|browse|help|version|--version|--help)([[:space:]]|$)'
GH_API_WRITE='(-X|--method)[[:space:]=]*(POST|PUT|PATCH|DELETE)|(^|[[:space:]])(-f|-F|--field|--raw-field|--input)([[:space:]=]|$)'
while IFS= read -r call; do
  [ -z "$call" ] && continue
  sub=$(echo "$call" | sed -E 's/^.*gh[[:space:]]+//')
  case "$sub" in
    api*) echo "$COMMAND" | grep -qiE "$GH_API_WRITE" || continue ;;
    *) echo "$sub" | grep -qE "$GH_READ_ONLY" && continue ;;
  esac
  log_block "gh write operation" "$COMMAND"
  echo "BLOCKED: 'gh $sub' can change the repository on GitHub. Only read-only gh commands (view, list, status, diff, checks) are allowed; write the command out for the developer to run." >&2
  exit 2
done < <(echo "$COMMAND" | grep -oE "${GH_CALL}[a-z-]+([[:space:]]+[a-z-]+)?" || true)

exit 0
