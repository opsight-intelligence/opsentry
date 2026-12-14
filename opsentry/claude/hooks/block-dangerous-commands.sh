#!/bin/bash
# block-dangerous-commands.sh
# PreToolUse hook — blocks destructive and dangerous bash commands
# Exit code 2 = block the action, stderr message goes to Claude as feedback

set -euo pipefail

LOG_FILE="$HOME/.claude/guardrail-blocks.log"
HOOK_NAME="block-dangerous-commands"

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

# Optional path prefix for matching commands invoked via full path
# Matches: /usr/bin/cmd, /usr/local/bin/cmd, /bin/cmd, /sbin/cmd, etc.
P='(/\S+/)?'

# === OBFUSCATION PRIMITIVES ===
# These hooks match the command text, not what the shell finally runs. The
# constructs below build the real command at runtime (decoded, reversed,
# expanded from a variable), so no text rule can see through them. They are
# blocked outright; this is defense in depth, not a sandbox.

# Start of a simple command: line start, a separator, a subshell, a command
# substitution or a keyword/wrapper that runs the next word, then whitespace.
CMD_START='(^|[;&|({`]|\$\(|(^|[[:space:]])(do|then|else|exec|nohup|xargs))[[:space:]]*'
# Decoders whose output is attacker-chosen text.
DECODERS='base64[[:space:]]+(-[a-zA-Z]*[dD]|--decode)|xxd[[:space:]]+-[a-zA-Z]*r|openssl[[:space:]]+(enc|base64)[^|;]*[[:space:]]-d|(^|[^a-zA-Z0-9_.-])rev([[:space:]]|$)|uudecode'
# Interpreters that execute whatever arrives on stdin.
SHELL_SINKS='(sh|bash|zsh|dash|ksh|fish|source|python[0-9.]*|perl|ruby|node|php)'

block_obfuscation() {
  log_block "$1" "$COMMAND"
  echo "BLOCKED: $1 is not allowed. It hides the real command from review. Write the command out literally." >&2
  exit 2
}

if echo "$COMMAND" | grep -qE "${CMD_START}(builtin[[:space:]]+|command[[:space:]]+)?eval([[:space:]]|$)"; then
  block_obfuscation "eval"
fi

# A variable as the whole command word ($GIT push, "${X}" -rf). A variable
# used as a path prefix ($HOME/bin/tool) is still allowed.
if echo "$COMMAND" | grep -qE "${CMD_START}[\"']?\\$\\{?[A-Za-z_][A-Za-z0-9_]*\\}?[\"']?([[:space:];&|)]|$)"; then
  block_obfuscation "A variable used as the command name"
fi

# Command substitution, backticks or ANSI-C quoting as the command word.
if echo "$COMMAND" | grep -qE "${CMD_START}[\"']?(\\$\\(|\`|\\$')"; then
  block_obfuscation "A computed command name"
fi

# Any $IFS expansion, and IFS= unless it only prefixes a read builtin
# (the common `while IFS= read -r line` idiom changes nothing else).
if echo "$COMMAND" | grep -qE '\$\{?IFS'; then
  block_obfuscation "\$IFS word splitting"
fi
if echo "$COMMAND" | sed -E 's/(^|[^A-Za-z0-9_])IFS=[^[:space:];]*[[:space:]]+read([[:space:]]|$)/\1/g' \
    | grep -qE '(^|[^A-Za-z0-9_])IFS='; then
  block_obfuscation "Reassigning IFS"
fi

if echo "$COMMAND" | grep -qE "(${DECODERS}).*\\|[[:space:]]*(/\\S+/)?${SHELL_SINKS}([[:space:]]|$)"; then
  block_obfuscation "Decoding data and piping it to an interpreter"
fi

if echo "$COMMAND" | grep -qE "(\\\$\\(|\`)[^)\`]*(${DECODERS})"; then
  block_obfuscation "Decoding data inside a command substitution"
fi

# printf / echo -e with hex, octal or unicode escapes inside a command
# substitution, or piped into a shell or xargs.
ESCAPES='\\(x[0-9a-fA-F]|[0-7]{3}|u[0-9a-fA-F]{4})'
if echo "$COMMAND" | grep -qE "(printf|echo[[:space:]]+-[a-zA-Z]*e)[^|;]*${ESCAPES}" \
    && echo "$COMMAND" | grep -qE "(\\\$\\(|\`)[[:space:]]*(printf|echo)|\\|[[:space:]]*(/\\S+/)?${SHELL_SINKS}([[:space:]]|$)|\\|[[:space:]]*xargs([[:space:]]|$)"; then
  block_obfuscation "Building a command from escape sequences"
fi
if echo "$COMMAND" | grep -qE "\\\$'[^']*${ESCAPES}"; then
  block_obfuscation "ANSI-C quoted escape sequences"
fi

# An escape that decodes to a printable ASCII character (space to tilde) only
# spells text that could have been typed literally, so it is how filenames and
# commands get hidden: x=$(printf '\56env'); cat "$x". Bash printf reads octal
# as \N to \NNN (overflowing modulo 256, so \560 is "p"), %b and echo -e read
# \0NNN, \x takes two hex digits, \u four and \U eight. Escapes for control
# characters (\n, \t, \033[31m), for bytes of 0x80 and up (UTF-8 symbols) and
# for the two quote characters stay allowed. The whole command is checked as
# one line, joined at backslash-newlines, so the parts cannot sit on two lines.
PRINTABLE_ESC='\\(0?([04][4-7][0-7]|[15][0-7]{2}|[4-7][0-7]([^0-7]|$))|x[2-7][0-9a-fA-F]|u(00[2-7][0-9a-fA-F]|0?[2-7][0-9a-fA-F]([^0-9a-fA-F]|$))|U(0{6}[2-7][0-9a-fA-F]|0{0,5}[2-7][0-9a-fA-F]([^0-9a-fA-F]|$)))'
# Programs that turn such escapes into characters, matched after quotes and
# backslashes are removed (pr''intf and p\rintf are still printf to the shell).
ESC_DECODER_WORDS='(^|[^A-Za-z0-9_.-])(printf|echo|print|sed|tr|awk|gawk|perl|python[0-9.]*|ruby|node|jq)([^A-Za-z0-9_-]|$)'
FLAT_COMMAND=${COMMAND//$'\\\n'/}
FLAT_COMMAND=${FLAT_COMMAND//$'\n'/ }
ESC_TEXT=$(sed -E -e 's/\\x2[27]//g' -e 's/\\0{0,2}4[27]([^0-7]|$)/\1/g' <<< "$FLAT_COMMAND")
DECODER_TEXT=$(tr -d "'\"\\\\" <<< "$FLAT_COMMAND")
if grep -qE "$PRINTABLE_ESC" <<< "$ESC_TEXT" \
    && { grep -qE "$ESC_DECODER_WORDS" <<< "$DECODER_TEXT" || grep -qF "\$'" <<< "$FLAT_COMMAND"; }; then
  block_obfuscation "An escape sequence that spells a printable character"
fi

# Any pipe into a shell runs text the hooks never saw as a command.
if echo "$COMMAND" | grep -qE "\\|[[:space:]]*(/\\S+/)?(sh|bash|zsh|dash|ksh|fish|source)([[:space:]]|$)"; then
  block_obfuscation "Piping into a shell"
fi

# === DESTRUCTIVE FILE OPERATIONS ===
if echo "$COMMAND" | grep -qE "${P}rm\s+(-[a-zA-Z]*r[a-zA-Z]*f|--recursive|--force|-[a-zA-Z]*f[a-zA-Z]*r)"; then
  log_block "rm -rf or forced recursive deletion" "$COMMAND"
  echo "BLOCKED: rm -rf is not allowed. If you need to delete files, ask the developer to do it manually." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qE "^\s*${P}rm\s+-r\s"; then
  log_block "Recursive deletion (rm -r)" "$COMMAND"
  echo "BLOCKED: Recursive deletion (rm -r) is not allowed. Ask the developer to handle file deletion manually." >&2
  exit 2
fi

# === SUDO ===
if echo "$COMMAND" | grep -qE "(^|\s|;|&&|\|\|)${P}sudo\s"; then
  log_block "sudo command" "$COMMAND"
  echo "BLOCKED: sudo commands are not allowed. You should never need root access." >&2
  exit 2
fi

# === DANGEROUS PERMISSIONS ===
if echo "$COMMAND" | grep -qE "${P}chmod\s+777"; then
  log_block "chmod 777" "$COMMAND"
  echo "BLOCKED: chmod 777 is not allowed. Use specific permissions like 644 or 755 instead." >&2
  exit 2
fi

# === DISK OPERATIONS ===
if echo "$COMMAND" | grep -qE "(^|\s|;)${P}(mkfs|fdisk|dd)\s"; then
  log_block "Disk-level operation (mkfs/fdisk/dd)" "$COMMAND"
  echo "BLOCKED: Disk-level operations (mkfs, fdisk, dd) are not allowed." >&2
  exit 2
fi

# === KILL SYSTEM PROCESSES ===
if echo "$COMMAND" | grep -qE "${P}kill\s+-(9|SIGKILL)"; then
  log_block "kill -9" "$COMMAND"
  echo "BLOCKED: kill -9 is not allowed. Use graceful shutdown methods." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qE '(systemctl|service)\s+(stop|restart|disable)'; then
  log_block "systemctl/service stop/restart/disable" "$COMMAND"
  echo "BLOCKED: Stopping or restarting system services is not allowed." >&2
  exit 2
fi

# === PIPE TO SHELL (REMOTE CODE EXECUTION) ===
if echo "$COMMAND" | grep -qE "(${P}curl|${P}wget)\s.*\|[ \t]*(sh|bash|zsh|source)"; then
  log_block "Pipe to shell (curl/wget | sh/bash)" "$COMMAND"
  echo "BLOCKED: Downloading and piping to shell is not allowed. Download the script first, review it, then run it." >&2
  exit 2
fi

# === DATABASE DESTRUCTIVE COMMANDS ===
if echo "$COMMAND" | grep -qiE '(DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE)'; then
  log_block "DROP TABLE/DATABASE or TRUNCATE" "$COMMAND"
  echo "BLOCKED: DROP TABLE, DROP DATABASE, and TRUNCATE TABLE are not allowed via the agent." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qiE 'DELETE\s+FROM\s+\w+\s*;' ; then
  log_block "DELETE FROM without WHERE clause" "$COMMAND"
  echo "BLOCKED: DELETE FROM without a WHERE clause is not allowed. Always specify a WHERE condition." >&2
  exit 2
fi

if echo "$COMMAND" | grep -qiE 'UPDATE\s+\w+\s+SET\s' && ! echo "$COMMAND" | grep -qiE 'WHERE'; then
  log_block "UPDATE without WHERE clause" "$COMMAND"
  echo "BLOCKED: UPDATE without a WHERE clause is not allowed." >&2
  exit 2
fi

exit 0
