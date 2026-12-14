#!/bin/bash
# block-package-install.sh
# PreToolUse hook that blocks package installations from untrusted or arbitrary sources.
# It detects pip, npm, gem, and go installs from custom registries, git URLs, and direct URLs.
# Curl/wget piped to package managers is also blocked.

set -euo pipefail

LOG_FILE="$HOME/.claude/guardrail-blocks.log"
HOOK_NAME="block-package-install"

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
# Relative paths (requirements files, node_modules/.bin) resolve against the
# session's working directory, which Claude Code passes as .cwd.
CWD=$(echo "$INPUT" | jq -r '.cwd // ""')
[ -z "$CWD" ] && CWD="$PWD"

# Optional path prefix for matching commands invoked via full path
P='(/\S+/)?'

# === PIP INSTALL FROM ARBITRARY SOURCES ===
# Catches: pip install -i url, pip install --index-url url, pip install --index-url=url
# Also catches: python -m pip install, python3 -m pip install
if echo "$COMMAND" | grep -qE "(${P}pip[3]?|(python|python3)\s+-m\s+pip)\s+install\s.*(-i[ =]|--index-url[ =]|--extra-index-url[ =])"; then
  log_block "pip install with custom index URL" "$COMMAND"
  echo "BLOCKED: pip install with --index-url or -i pointing to a custom registry is not allowed. Use the default PyPI registry." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qE "(${P}pip[3]?|(python|python3)\s+-m\s+pip)\s+install\s.*git\+"; then
  log_block "pip install from git URL" "$COMMAND"
  echo "BLOCKED: pip install from a git URL is not allowed. Only install packages from PyPI." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qE "(${P}pip[3]?|(python|python3)\s+-m\s+pip)\s+install\s.*https?://"; then
  log_block "pip install from direct URL" "$COMMAND"
  echo "BLOCKED: pip install from a direct URL is not allowed. Only install packages from PyPI." >&2
  exit 2
fi

# === NPM INSTALL FROM ARBITRARY SOURCES ===
# Catches both --registry url and --registry=url
if echo "$COMMAND" | grep -qE "${P}npm\s+install\s.*--registry[ =]"; then
  log_block "npm install with custom registry" "$COMMAND"
  echo "BLOCKED: npm install with --registry pointing to a custom registry is not allowed. Use the default npm registry." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qE "${P}npm\s+install\s.*git(\+https?|\+ssh|://)"; then
  log_block "npm install from git URL" "$COMMAND"
  echo "BLOCKED: npm install from a git URL is not allowed. Only install packages from the npm registry." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qE "${P}npm\s+install\s.*https?://"; then
  log_block "npm install from tarball URL" "$COMMAND"
  echo "BLOCKED: npm install from a direct URL is not allowed. Only install packages from the npm registry." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qE "${P}npm\s+install\s+[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+"; then
  log_block "npm install from GitHub shorthand" "$COMMAND"
  echo "BLOCKED: npm install from GitHub shorthand (user/repo) is not allowed. Only install packages from the npm registry." >&2
  exit 2
fi

# === GEM INSTALL FROM ARBITRARY SOURCES ===
# Catches both --source url and --source=url
if echo "$COMMAND" | grep -qE "${P}gem\s+install\s.*--source[ =]"; then
  log_block "gem install with custom source" "$COMMAND"
  echo "BLOCKED: gem install with --source pointing to a custom registry is not allowed. Use the default RubyGems registry." >&2
  exit 2
fi

# === GO INSTALL FROM ARBITRARY SOURCES ===
if echo "$COMMAND" | grep -qE "${P}go\s+install\s+https?://"; then
  log_block "go install from URL" "$COMMAND"
  echo "BLOCKED: go install from a direct URL is not allowed. Use standard Go module paths." >&2
  exit 2
fi

# === CURL/WGET PIPED TO PACKAGE MANAGERS ===
# Catches both "curl url | pip" and "curl url|pip" (no space)
if echo "$COMMAND" | grep -qE "(${P}curl|${P}wget)\s.*\|[ \t]*(pip[3]?|npm|gem|go)\s"; then
  log_block "curl/wget piped to package manager" "$COMMAND"
  echo "BLOCKED: Piping curl/wget output to a package manager is not allowed. Download files first, review them, then install." >&2
  exit 2
fi

# === REQUIREMENTS / CONSTRAINTS FILE INDIRECTION ===
# pip reads index URLs, git URLs and direct links from requirements files as
# if they were on the command line, so each referenced file (and the files it
# includes with -r/-c, up to REQ_MAX_FILES) is read and checked. A file that
# cannot be read cannot be verified and is blocked.
PIP_INSTALL="(${P}pip[3]?|(python[0-9.]*)\s+-m\s+pip|uv\s+pip)\s+(install|sync)\s"
REQ_RISKY='^[[:space:]]*(-i|--index-url|--extra-index-url|-f|--find-links|--trusted-host)([[:space:]=]|$)|git\+|(https?|ftp)://'
REQ_INCLUDE='^[[:space:]]*(-r|--requirement|-c|--constraint)[[:space:]=]*'
REQ_MAX_FILES=20

block_requirements() {
  log_block "pip requirements file: $1" "$COMMAND"
  echo "BLOCKED: pip install from '$2' is not allowed: $1. Only install packages from the default PyPI registry, and ask the developer to install from custom sources." >&2
  exit 2
}

if echo "$COMMAND" | grep -qE "$PIP_INSTALL"; then
  QUEUE=$(echo "$COMMAND" | grep -oE "(^|[[:space:]])(-r|--requirement|-c|--constraint)([[:space:]=]+|[^-[:space:]])[^[:space:];&|]*" \
    | sed -E 's/^[[:space:]]*(-r|--requirement|-c|--constraint)[[:space:]=]*//' || true)
  SEEN=0
  while [ -n "$QUEUE" ]; do
    req="${QUEUE%%$'\n'*}"
    if [ "$req" = "$QUEUE" ]; then QUEUE=""; else QUEUE="${QUEUE#*$'\n'}"; fi
    req="${req%\"}"; req="${req#\"}"; req="${req%\'}"; req="${req#\'}"
    [ -z "$req" ] && continue
    case "$req" in /*) ;; *) req="$CWD/$req" ;; esac
    SEEN=$((SEEN + 1))
    [ "$SEEN" -gt "$REQ_MAX_FILES" ] && block_requirements "more than $REQ_MAX_FILES nested files" "$req"
    [ -f "$req" ] && [ -r "$req" ] || block_requirements "the file cannot be read, so it cannot be verified" "$req"
    if grep -qE "$REQ_RISKY" "$req"; then
      block_requirements "it names a custom index, git URL or direct download" "$req"
    fi
    NESTED=$(grep -E "$REQ_INCLUDE" "$req" | sed -E "s/$REQ_INCLUDE//; s/[[:space:]]+$//" || true)
    if [ -n "$NESTED" ]; then
      DIR=$(dirname "$req")
      while IFS= read -r n; do
        case "$n" in /*) ;; *) n="$DIR/$n" ;; esac
        QUEUE="${QUEUE:+$QUEUE$'\n'}$n"
      done <<< "$NESTED"
    fi
  done
fi

# === FETCH-AND-RUN PACKAGE RUNNERS ===
# These download a package and execute it in one step, with no install review.
if echo "$COMMAND" | grep -qE "(^|[[:space:];&|(\`])${P}(uvx|bunx|pipx[[:space:]]+run|uv[[:space:]]+tool[[:space:]]+run|(pnpm|yarn)[[:space:]]+dlx|npm[[:space:]]+(exec|x))([[:space:]]|$)"; then
  log_block "fetch-and-run package runner" "$COMMAND"
  echo "BLOCKED: uvx, bunx, pipx run, uv tool run, pnpm/yarn dlx and npm exec download and run a package in one step. Add the package as a project dependency for the developer to review." >&2
  exit 2
fi

# npx runs a locally installed bin when node_modules/.bin has it; otherwise it
# downloads the package. Only the local case is allowed.
NPX_CALL=$(echo "$COMMAND" | grep -oE "(^|[[:space:];&|(\`])${P}npx([[:space:]]+[^;&|[:space:]]+)*" | head -1 || true)
if [ -n "$NPX_CALL" ]; then
  NPX_BIN=""
  NPX_REASON=""
  set -f  # split the words without expanding globs against the hook's cwd
  for word in $(echo "$NPX_CALL" | sed -E 's/^.*npx//'); do
    case "$word" in
      -y|--yes|-p|--package|--package=*|-c|--call) NPX_REASON="npx $word fetches or runs packages that are not installed"; break ;;
      -*) ;;
      *) NPX_BIN="$word"; break ;;
    esac
  done
  set +f
  if [ -z "$NPX_REASON" ]; then
    case "$NPX_BIN" in
      "") NPX_REASON="no package named" ;;
      ?*@*|*/*@*) NPX_REASON="a versioned package ($NPX_BIN) is fetched from the registry" ;;
      *) [ -x "$CWD/node_modules/.bin/${NPX_BIN##*/}" ] || NPX_REASON="'$NPX_BIN' is not installed in node_modules/.bin, so npx would download it" ;;
    esac
  fi
  if [ -n "$NPX_REASON" ]; then
    log_block "npx remote package execution" "$COMMAND"
    echo "BLOCKED: $NPX_REASON. Add the package as a dev dependency so the developer can review it, then run it with npx." >&2
    exit 2
  fi
fi

exit 0
