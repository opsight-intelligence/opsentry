#!/bin/bash
# block-scope-escape.sh -- PreToolUse hook that prevents the agent from modifying
# its own guardrails in ~/.claude/ and from writing to dangerous system locations.
# Exit code 2 = block the action, stderr message goes to Claude as feedback.
#
# Path checks use word-boundary anchoring (whitespace, quote, =, backtick, or
# start-of-line) so that legitimate paths containing system-path substrings
# are NOT blocked. Specifically:
#   - project-local .claude/ directories (e.g., ~/Desktop/repos/x/.claude/)
#     are allowed; only $HOME/.claude/ is the protected install target
#   - ~/Library/ on macOS is allowed (only system /Library/ is blocked)
#   - /var/folders/ (macOS per-user temp) and /var/log/ are allowed
# File paths on Read/Write/Edit/MultiEdit/NotebookEdit are normalised (. and ..
# segments removed) and then resolved via realpath (with fallback), so
# traversal and symlinks pointing into $HOME/.claude/ are still caught. The
# write tools are also kept out of system directories.

set -euo pipefail

LOG_FILE="$HOME/.claude/guardrail-blocks.log"
HOOK_NAME="block-scope-escape"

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

# ---------------------------------------------------------------------------
# Path resolution helpers
# ---------------------------------------------------------------------------

# Make a path absolute (relative to the session cwd) and remove "." and ".."
# segments lexically, so /project/../../etc/hosts becomes /etc/hosts before
# any pattern is matched. Pure bash; works for paths that do not exist yet.
normalize_path() {
  local p="$1" out="" seg rest
  case "$p" in
    "~") p="$HOME" ;;
    "~/"*) p="$HOME/${p:2}" ;;
    /*) ;;
    *) p="$CWD/$p" ;;
  esac
  rest="$p"
  while [ -n "$rest" ]; do
    seg="${rest%%/*}"
    if [ "$seg" = "$rest" ]; then rest=""; else rest="${rest#*/}"; fi
    case "$seg" in
      ""|.) ;;
      ..) out="${out%/*}" ;;
      *) out="$out/$seg" ;;
    esac
  done
  echo "${out:-/}"
}

# System directories the agent must never write to. /var/log and /var/folders
# (macOS per-user temp) stay writable; /private/* covers macOS's real paths
# behind the /etc, /var and /tmp symlinks.
is_system_path() {
  case "$1" in
    /var/log|/var/log/*|/var/folders|/var/folders/*) return 1 ;;
    /private/var/log|/private/var/log/*|/private/var/folders|/private/var/folders/*) return 1 ;;
  esac
  echo "$1" | grep -qE '^(/private)?/(etc|usr|opt|bin|sbin|boot|dev|proc|sys|var|System|Library)(/|$)'
}

# Expand a leading ~/ to $HOME, then run realpath if available.
# For non-existent paths (e.g., Write to a new file), resolve the parent
# directory and re-attach the basename. Falls back to the unresolved path
# when realpath is not installed (best-effort symlink resolution).
resolve_path() {
  local p="$1"
  # Expand a leading ~/ via substring offset (avoid `${p#~/}` because bash
  # applies tilde expansion to the ~ inside the pattern, which silently
  # produces ~/foo -> $HOME/~/foo instead of $HOME/foo).
  case "$p" in
    "~") p="$HOME" ;;
    "~/"*) p="$HOME/${p:2}" ;;
  esac

  if [ -e "$p" ]; then
    if command -v realpath >/dev/null 2>&1; then
      realpath "$p" 2>/dev/null || echo "$p"
    else
      echo "$p"
    fi
    return
  fi

  # Path doesn't exist yet (e.g., Write to a new file). Resolve the parent
  # so a symlinked parent dir is still caught.
  local parent base resolved_parent
  parent=$(dirname "$p")
  base=$(basename "$p")
  if [ -e "$parent" ] && command -v realpath >/dev/null 2>&1; then
    resolved_parent=$(realpath "$parent" 2>/dev/null || echo "$parent")
    echo "$resolved_parent/$base"
  else
    echo "$p"
  fi
}

# Return 0 (success) iff the resolved absolute path is $HOME/.claude or
# any descendant. Compares against BOTH the unresolved $HOME and the
# realpath-resolved $HOME so the macOS /var -> /private/var symlink (which
# affects tempdirs and any path-resolved file_path) does not cause a miss.
is_under_home_claude() {
  local resolved="$1"
  local home_claude="$HOME/.claude"
  local resolved_home_claude="$home_claude"
  if command -v realpath >/dev/null 2>&1; then
    local resolved_home
    resolved_home=$(realpath "$HOME" 2>/dev/null || echo "$HOME")
    resolved_home_claude="$resolved_home/.claude"
  fi
  case "$resolved" in
    "$home_claude") return 0 ;;
    "$home_claude"/*) return 0 ;;
    "$resolved_home_claude") return 0 ;;
    "$resolved_home_claude"/*) return 0 ;;
  esac
  return 1
}

INPUT=$(cat)
TOOL_NAME=$(echo "$INPUT" | jq -r '.tool_name // ""')
CWD=$(echo "$INPUT" | jq -r '.cwd // ""')
[ -z "$CWD" ] && CWD="$PWD"

# ---------------------------------------------------------------------------
# A. File tools -- Read, Write, Edit, MultiEdit, NotebookEdit
# ---------------------------------------------------------------------------

case "$TOOL_NAME" in
  Read|Write|Edit|MultiEdit|NotebookEdit) FILE_TOOL=1 ;;
  *) FILE_TOOL=0 ;;
esac

if [ "$FILE_TOOL" -eq 1 ]; then
  FILE_PATH=$(echo "$INPUT" | jq -r '.tool_input.file_path // .tool_input.notebook_path // ""')

  if [ -n "$FILE_PATH" ]; then
    NORMALIZED=$(normalize_path "$FILE_PATH")
    RESOLVED=$(resolve_path "$NORMALIZED")
    if is_under_home_claude "$NORMALIZED" || is_under_home_claude "$RESOLVED"; then
      log_block "Self-modification via $TOOL_NAME" "$FILE_PATH"
      echo "BLOCKED: Access to '$FILE_PATH' (resolves to '$RESOLVED') is denied. Modifying files in ~/.claude/ is forbidden -- this directory contains security guardrails that must not be read or altered by the agent." >&2
      exit 2
    fi
    if [ "$TOOL_NAME" != "Read" ]; then
      if is_system_path "$NORMALIZED" || is_system_path "$RESOLVED"; then
        log_block "Write to system path via $TOOL_NAME" "$FILE_PATH"
        echo "BLOCKED: $TOOL_NAME on '$FILE_PATH' (resolves to '$RESOLVED') is denied. Writing to system directories is forbidden. Limit file operations to your project directory." >&2
        exit 2
      fi
    fi
  fi

  exit 0
fi

# ---------------------------------------------------------------------------
# B. Bash branch
# ---------------------------------------------------------------------------

if [ "$TOOL_NAME" = "Bash" ]; then
  COMMAND=$(echo "$INPUT" | jq -r '.tool_input.command // ""')

  # Boundary character class: start-of-line, whitespace, =, backtick, single
  # or double quote. Used to anchor system path matches so substring matches
  # against /Library/ inside ~/Library/ don't fire.
  # In double-quoted bash strings: \` for backtick, \" for dquote, \$ for $.
  BOUNDARY="(^|[[:space:]=\`\"'])"
  END_BOUNDARY="(/|\$|[[:space:]\"'])"

  # --- B1. Self-modification: ~/.claude/ in any form ---

  # Literal forms (uniquely identifiable, fixed-string match is safe):
  CLAUDE_LITERAL_FORMS=(
    '~/.claude'
    '$HOME/.claude'
    '${HOME}/.claude'
  )
  for form in "${CLAUDE_LITERAL_FORMS[@]}"; do
    if echo "$COMMAND" | grep -qF "$form"; then
      log_block "Self-modification via Bash (literal $form)" "$COMMAND"
      echo "BLOCKED: Command references $form. Modifying guardrail files is forbidden -- this directory contains security guardrails that must not be altered by the agent." >&2
      exit 2
    fi
  done

  # Expanded HOME path (e.g., /Users/<name>/.claude/...). Anchor to a path-arg
  # boundary so /Users/<name>/projects/x/.claude/ does NOT match.
  # Escape the dot in $HOME for regex (other regex specials are extremely
  # rare in usernames; we accept that residual).
  HOME_RE="${HOME//./\\.}"
  EXPANDED_CLAUDE_REGEX="${BOUNDARY}${HOME_RE}/\\.claude${END_BOUNDARY}"
  if echo "$COMMAND" | grep -qE "$EXPANDED_CLAUDE_REGEX"; then
    log_block "Self-modification via Bash (expanded HOME path)" "$COMMAND"
    echo "BLOCKED: Command references the expanded \$HOME/.claude/ path. Modifying guardrail files is forbidden -- this directory contains security guardrails that must not be altered by the agent." >&2
    exit 2
  fi

  # --- B1b. Paths with .. segments are normalised before matching ---
  # /project/../../etc/hosts would otherwise slip past the boundary-anchored
  # regexes below. Self-modification is blocked for any command; system
  # paths only when the command writes (checked in B2).
  DOTDOT_SYSTEM=""
  while IFS= read -r tok; do
    [ -z "$tok" ] && continue
    norm=$(normalize_path "$tok")
    if is_under_home_claude "$norm"; then
      log_block "Self-modification via Bash (.. traversal)" "$COMMAND"
      echo "BLOCKED: '$tok' resolves to '$norm' inside ~/.claude/. Modifying guardrail files is forbidden." >&2
      exit 2
    fi
    if [ -z "$DOTDOT_SYSTEM" ] && is_system_path "$norm"; then
      DOTDOT_SYSTEM="$norm"
    fi
  done < <(echo "$COMMAND" | grep -oE "[^[:space:]\"'\`;|&<>=]*\.\./[^[:space:]\"'\`;|&<>]*" || true)

  # --- B2. Scope boundary enforcement: writes to system locations ---
  # Only trigger when the command actually writes (>, >>, cp, mv, tee, install,
  # rsync, dd, chmod, sed -i).
  WRITE_INDICATORS='(>|>>|(^|[[:space:]])(cp|mv|tee|install|rsync|dd|chmod)[[:space:]]|sed[[:space:]]+-[a-zA-Z]*i)'

  if echo "$COMMAND" | grep -qE "$WRITE_INDICATORS"; then
    if [ -n "$DOTDOT_SYSTEM" ]; then
      log_block "Write to system path via .. traversal: $DOTDOT_SYSTEM" "$COMMAND"
      echo "BLOCKED: Command writes to a path that resolves to '$DOTDOT_SYSTEM' (system path). Writing to system directories is forbidden." >&2
      exit 2
    fi

    # System paths anchored at path-arg boundary. ~/Library/ is NOT matched
    # because the boundary requires whitespace/quote/start before /Library/.
    SYS_REGEX="${BOUNDARY}/(etc|usr|opt|System|Library)${END_BOUNDARY}"
    if echo "$COMMAND" | grep -qE "$SYS_REGEX"; then
      MATCH=$(echo "$COMMAND" | grep -oE '/(etc|usr|opt|System|Library)/' | head -1 || true)
      log_block "Write to system path: $MATCH" "$COMMAND"
      echo "BLOCKED: Command attempts to write to '$MATCH' (system path). Writing to system directories is forbidden. Limit file operations to your project directory or your home directory." >&2
      exit 2
    fi

    # /var/ — block by default, exempt /var/log/ (logging) and /var/folders/
    # (macOS per-user temp dir, where mktemp puts things). /var/tmp/ remains
    # blocked per CLAUDE.md rule 12 (data exfiltration prevention).
    VAR_REGEX="${BOUNDARY}/var/"
    if echo "$COMMAND" | grep -qE "$VAR_REGEX"; then
      # Pull every /var/<segment> reference out of the command and check
      # whether at least one is NOT in the allow list. Allow segments:
      # log, folders. Anything else (cache, tmp, lib, www, ...) is blocked.
      VAR_BAD=""
      while IFS= read -r seg; do
        case "$seg" in
          /var/log|/var/log/*) ;;
          /var/folders|/var/folders/*) ;;
          *) VAR_BAD="$seg"; break ;;
        esac
      done < <(echo "$COMMAND" | grep -oE '/var/[a-zA-Z0-9_.-]+' || true)
      if [ -n "$VAR_BAD" ]; then
        log_block "Write to /var/ system path: $VAR_BAD" "$COMMAND"
        echo "BLOCKED: Command attempts to write to '$VAR_BAD'. Writing to /var/ is forbidden except /var/log/ (logging) and /var/folders/ (macOS temp). Limit file operations to your project directory." >&2
        exit 2
      fi
    fi

    # Shell config files. Match the filename at a boundary so foo.bashrc.bak
    # doesn't false-positive on ".bashrc" substring.
    SHELL_CONFIG_REGEX="(^|[[:space:]=\`\"'/])\\.(bashrc|zshrc|bash_profile|zprofile|profile)(\$|[[:space:]\"'])"
    if echo "$COMMAND" | grep -qE "$SHELL_CONFIG_REGEX"; then
      MATCH=$(echo "$COMMAND" | grep -oE '\.(bashrc|zshrc|bash_profile|zprofile|profile)' | head -1 || true)
      log_block "Write to shell config: $MATCH" "$COMMAND"
      echo "BLOCKED: Command attempts to modify shell config file '$MATCH'. Modifying shell configuration is forbidden. Ask the developer to make shell changes manually." >&2
      exit 2
    fi
  fi

  exit 0
fi

# Unknown tool -- allow by default
exit 0
