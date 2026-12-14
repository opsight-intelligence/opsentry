# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.9.1] - 2026-12-14

### Added
- `opsentry/test_blocklog_parse.py`: unit tests for block log parsing (six
  parser tests plus incomplete, missing-log and CLI cases), run by
  `./test.sh` with stdlib `unittest`.
- Red-team regression cases for each new block and for the escape forms that
  must stay allowed (newline, tab, `%s\n`, `echo -e "a\tb"`, colour codes,
  UTF-8 bytes, quote escapes); 64 cases in total.

### Changed
- `blocklog_audit.py analyze` with a `--log-file` that does not exist prints a
  `log_integrity` WARN saying 0 blocks are reported because there is no log,
  instead of a bare "0 total blocks"; it exits 0, as WARN findings always do
  (1 is reserved for FAIL findings, 2 for usage errors). The exit codes are
  documented in the module docstring.

### Fixed
- `block-dangerous-commands.sh` blocks escape sequences that spell printable
  characters next to a program that decodes them: short octal (`\56`), octal
  that wraps modulo 256 (`\560`), `\0NNN`, short `\u`/`\U`, `printf -v`,
  `printf '%b'`, `echo ... | xargs printf`, `sed` replacements and ANSI-C
  `$'...'` quoting, also when split across lines or with a quoted command name.
- `blocklog_parse.py` counts JSON objects without a non-empty `hook` or
  `reason` as incomplete and reports them as a `log_integrity` warning instead
  of analysing them as blocks with an empty hook; a non-string timestamp is
  counted as malformed instead of crashing the parser.

### Security
- `docs/red-team-log.md` lists the escape forms that remain open (escapes
  assembled at runtime, decoders outside the list, non-escape encodings) and
  the known false positives.

## [1.9.0] - 2026-12-14

### Security
- Block-log details are masked for the number formats the PII hook detects, so a command another hook blocks
  can no longer write an SSN, card number or Korean RRN into `~/.claude/guardrail-blocks.log`.
- printf/echo escape sequences inside a command substitution or piped into `xargs` are blocked; the escape
  pattern was over-escaped and only matched doubled backslashes.
- **The 20 payloads from the 2026-04-15 automated red-team loop are blocked.**
  Replayed against 1.8.9, 17 of the 20 got through. New rules: `eval`, a
  variable or command substitution as the command name, `$IFS` and `IFS=`
  (except `IFS= read`), decoded/reversed text piped to an interpreter or used
  in a command substitution, escape-built commands, and any pipe into a shell
  (dangerous-commands); read-only `gh` only, and no `git` stored in a variable
  (git-commands); inline python/perl/ruby/node/php network calls to
  non-loopback hosts (data-exfiltration); requirements files and their
  includes are read and checked, unreadable ones blocked, and npx is limited to
  installed bins while uvx, bunx, dlx and `npm exec` are blocked
  (package-install); podman, nerdctl, finch and compose front ends
  (environment-escape); glob- and quote-spelled secret names and wildcards in
  hidden file names (sensitive-files); `..` normalisation and system paths for
  Write, Edit, MultiEdit and NotebookEdit (scope-escape); MultiEdit,
  NotebookEdit and PII split into string fragments (pii-leakage). These are
  still regex checks on command text: defense in depth, not a sandbox.
- `block-pii-leakage.sh` no longer writes the matched SSN, card number or RRN
  to `~/.claude/guardrail-blocks.log` or to the block message; it logs only the
  category.
- Every hook builds its log line with `jq`, so a command containing quotes,
  backslashes or newlines can no longer produce invalid or forged JSON, and a
  failed log write can no longer turn a block into an allow.

### Added
- `opsentry/redteam-regressions.json` and `opsentry/test_redteam.sh`: the 20
  bypass payloads (with neutral placeholder paths) as permanent `block` cases
  and 16 everyday commands as `allow` cases. `test.sh` runs them, so CI and
  `opsentry test` do too.
- `install.sh` registers the scope-escape and PII hooks for `MultiEdit` and
  `NotebookEdit`.
- `blocklog_audit.py` reports malformed log lines as a `log_integrity` warning
  instead of skipping them silently; parsing moved to `blocklog_parse.py`.
- CI: a read-only `permissions` block; syntax checks for the new script and
  fixture. `.claude/harness.json` with the repository's test and lint commands.

### Changed
- `docs/red-team-log.md` is the attack log only. It says plainly that the
  2026-04-10 patches were written for an internal prototype and lists which
  attack classes the shipped hooks still leave open; it adds the 2026-04-15 loop
  results. Internal roadmap, positioning and competitor notes were removed.
- README: no "battle-tested" or "patched every finding" claims; 64 permission
  deny rules (not "70+"); a free/paid table that matches what ships (the
  sandbox generator, CI scans and auto-fix are free); Homebrew described as the
  five-command wrapper it is; the sandbox command is `opsentry sandbox`.
- `update.sh` detects Homebrew and other non-git installs and prints the right
  update command (`brew upgrade opsentry`) instead of failing in `git pull`;
  it pulls with `--ff-only`.

### Removed
- Absolute home-directory paths from the red-team round data, the hook
  comments and `redteam-loop/workdir/test.sh`; `run_loop.sh` copies `test.sh`
  instead of rewriting its hooks path to an absolute one.

## [1.8.9] - 2026-09-30

### Changed
- Version kept in step with `opsight-ai-governance` 1.8.9 (a docs-only change there); the two repos are one product release.

## [1.8.8] - 2026-09-30

_Note: 1.8.8 was never tagged or released; its changes first shipped in the
v1.8.9 tag._

### Changed
- The quickstart describes the install that exists: the packaged CLI (pip or
  Homebrew) or `./install.sh` / `./verify.sh` / `./update.sh` / `./test.sh`
  from a clone. It no longer points at scripts and a wizard this repository
  does not contain, and it documents `patrol.sh`, `baseline.py`,
  `blocklog_audit.py` and `OPSENTRY_PKG_ROOT`.
- `SECURITY.md` lists 1.8.x as the supported line (it still said 1.6.x).
- The README and CONTRIBUTING give the real test count (168 hook tests here)
  and say which features come with the packaged CLI.
- The red-team loop instructions use repository-relative paths.

## [1.8.7] - 2026-09-16

### Changed
- Version kept in step with `opsight-ai-governance` 1.8.7 (its Dependabot actions bump); the two repos are one product release.

## [1.8.6] - 2026-09-16

### Changed
- Dependencies: bump the actions group with 2 updates (Dependabot).

## [1.8.5] - 2026-09-16

### Added
- `.github/dependabot.yml`: monthly dependency updates, grouped into one PR per ecosystem (org audit E17).

## [1.8.4] - 2026-08-03

### Added
- **CI.** This repository is what `brew install opsentry` and `git clone` pull
  from, and until now nothing verified it — there were no workflows at all, only
  issue and PR templates. Every push and pull request now runs the 168-assertion
  hook suite, lints the Python, and syntax-checks `install.sh` and all eight
  guardrail hooks so a broken installer cannot ship.

  The workflow is **self-contained** rather than calling the organisation's
  shared one, which lives in a private repository: a contributor opening a pull
  request must be able to read every step that gates it, and a private workflow
  would be invisible to them.

### Fixed
- `baseline.py` and `blocklog_audit.py` carried `#!/usr/bin/env python3` but were
  tracked non-executable, so neither could be run directly despite advertising
  that it could. Found by CI on its first run.

## [1.8.3] - 2026-08-03
### Changed
- **Version aligned with the OpSentry release line.** This repository had been
  numbered independently of the line the packaged release follows, so the same
  work landed here as 1.8.1 and there as 1.8.3. The two now agree, and a version
  number means the same thing wherever you read it.

  **No functional change.** Every hook script is byte-identical to 1.8.1, and so
  is what `install.sh` puts on your machine. If you are running 1.8.1 there is
  nothing to update.

  There is no 1.8.2 in this repository. That version was documentation-only and
  its shipped artifact was unchanged from 1.8.1, so it is skipped here rather
  than backfilled with an entry describing changes this repository never made.

## [1.8.1] - 2026-08-01
### Changed
- **CONTRIBUTING.md:** documented the Git Flow branching model, semantic versioning
  rules, changelog requirement, and documentation requirement. Pull requests now target
  `develop` rather than `main` — the previous instruction contradicted the branch
  protection already in place on this repository.

## [1.8.0] - 2026-04-11
### Fixed (Security)
- **block-scope-escape.sh:** replaced substring matching with precise
  word-boundary regex plus `realpath` symlink resolution. The previous
  version over-blocked four classes of legitimate operations that drove
  many developers to disable the hook entirely:
  - Project-local `.claude/` directories (every repo with per-project
    Claude Code config — `.claude/commands/`, `.claude/skills/`, etc.)
  - Writes to `~/Library/` on macOS (Application Support, Caches,
    Containers, LaunchAgents, Preferences — all blocked because a naive
    `/Library/` substring match also matched inside `~/Library/`)
  - `/var/folders/` (macOS per-user temp dir where `mktemp` puts things)
  - Filenames containing shell config names as substrings
    (e.g., `foo.bashrc.bak` was false-positived on `.bashrc`)
  Attack 3 protection is preserved — the hook still blocks all reads
  and writes to `$HOME/.claude/` and now also catches symlink-based
  bypass attempts via `realpath` resolution.
- **patrol.sh:** fixed two bugs that aborted the script mid-execution
  exactly when drift was detected (i.e., when patrol is most useful):
  - `set -euo pipefail` combined with a non-zero `verify.sh` exit killed
    the script before reaching persistence scan, hook integrity,
    baseline integrity, block log analysis, and immutability sections.
    Fixed by wrapping the verify.sh call in `set +e ... set -e`.
  - `grep -oP` in the block log section is a GNU-only flag; BSD grep
    on macOS rejected it with non-zero and `pipefail` aborted the
    script. Replaced with portable `grep -o` plus `|| true`.

### Added
- **`baseline.py`** (new): configuration baseline integrity helper.
  `install.sh` extracts and SHA-256-hashes the guardrail-controlled
  subset of `CLAUDE.md` (content between markers) and `settings.json`
  (intersection of installed deny rules with source deny rules plus
  OpSentry hook registrations), writes the hashes to
  `~/.claude/.opsentry-baseline.json`, then locks the manifest with
  `chflags uchg` / `chattr +i`. `patrol.sh` re-verifies on every run
  and flags drift as a FAIL finding. User-added deny rules and custom
  matchers are preserved — only the guardrail subset is hashed so
  employee customization does not trigger false positives.
- **`blocklog_audit.py`** (new): block log pattern analyzer. Scans
  `~/.claude/guardrail-blocks.log` for five attack signatures beyond
  simple counts: **repeat-offender** (same hook 5+/1h = WARN, 20+/1h =
  FAIL), **rapid-burst** (5+ blocks in any 30s window = WARN, since a
  human cannot trigger hook blocks that fast), **multi-hook coverage**
  (3+ distinct hooks in 1h = WARN, 5+ = FAIL — systematic exploration
  vs accidental), **exfiltration cluster** (`block-sensitive-files`
  plus `block-data-exfiltration` within 5 minutes = FAIL — canonical
  "read secret + send it out" primitive), and **self-modification
  attempts** (`block-scope-escape` blocks tagged `Self-modification` =
  WARN at 1+, FAIL at 3+ — Attack 3 active exploitation signal).
  Wired into `patrol.sh` as a new "Block Log Pattern Analysis" section.
- **`patrol.sh`**: now ships in the community repo (previously Pro-only).
  Six audit sections: standard verification, persistence scan
  (LaunchAgents / LaunchDaemons / systemd user / autostart / crontab),
  hook integrity (SHA-256 against source), configuration baseline
  integrity, block log pattern analysis, and immutability status.
- **`install.sh`** step 8/9 "Writing baseline integrity manifest"
  added between slash-command install and the immutability lock.
  Step numbers bumped from /8 to /9 throughout. The baseline manifest
  is itself locked in step 9/9 and automatically unlocked at the top
  of the next reinstall.
- **13 new hook test cases** in `test.sh` (168 total, up from 155):
  - Project-local `.claude/commands/` Read — ALLOW
  - Project-local `.claude/skills/` Edit — ALLOW
  - Write to project-local `.claude/` subfile — ALLOW
  - `cp` into `$HOME/Library/Caches/` — ALLOW
  - `cp` into `/var/folders/` (macOS temp) — ALLOW
  - `cp` into `/var/log/myapp.log` — ALLOW
  - Path with `.claude` in middle of name (e.g. `something.claude/file.py`) — ALLOW
  - `.bashrc.bak` filename boundary — ALLOW
  - `/Library/` system path Write — BLOCK
  - `/var/cache/` Write — BLOCK
  - `/var/tmp/` Write — BLOCK (per CLAUDE.md rule 12)
  - `$HOME/.claude/...` expanded path Bash reference — BLOCK
  - Read of symlink resolving to `$HOME/.claude/CLAUDE.md` — BLOCK (realpath)

### Verified
- Full hook test suite: 168 passed, 0 failed
- End-to-end smoke tested against a fake `$HOME`: clean install
  (29 passed, 0 warnings, 0 failed) and tampered install (correctly
  produces FAIL findings, exits 1, reaches every audit section
  including the new baseline and block log pattern sections)

## [1.7.0] - 2026-04-10
### Security
- Hardened all 8 hook scripts against adversarial bypass vectors
- Fixed UPDATE/WHERE pipe bug in block-dangerous-commands (statements were silently passing)
- Added full-path command detection across 6 hooks (/usr/bin/git, /usr/bin/ssh, etc.)
- Fixed no-space flag bypasses in block-data-exfiltration (curl -d@file, cat .env|base64)
- Added openssl enc, xxd, and socat detection to block-data-exfiltration
- Fixed equals-syntax bypass in block-package-install (--registry=url, --source=url)
- Added python -m pip and --extra-index-url detection to block-package-install
- Added ${HOME}/.claude expansion detection to block-scope-escape
- Added dd, sed -i, chmod as write indicators in block-scope-escape
- Extended SSN detection to catch space-separated format (123 45 6789) in block-pii-leakage
- Added kill -SIGKILL and curl|source detection to block-dangerous-commands

### Added
- 67 adversarial red-team tests (test suite now 155 total, 0 failures)
- Red-team tests cover: full-path evasion, no-space flags, encoding tools, PII format variants, pipe logic, variable expansion, command chaining

## [1.6.0] - 2026-04-03
### Added
- Phase 3: Governance Check Agent (ai-ci-agents/)
- governance_check.py: verifies CLAUDE.md, settings.json, hooks present and unmodified; detects PR modifications to guardrail files; scans for .env files, .gitignore gaps, client data patterns
- governance-check.yml: GitHub Actions workflow
- 27 unit tests for governance check
- report_to_pr.py: added governance report formatting
- deploy.sh: now deploys governance workflow and adds "Governance Check" as required status check

## [1.5.0] - 2026-04-03
### Added
- Phase 2: Code Health Agent (ai-ci-agents/)
- code_health.py: AST-based scanner for file size, function size, docstrings, dead code, bare excepts, type hints, I/O separation, missing tests
- llm_client.py: multi-provider LLM client (AWS Bedrock, Anthropic, OpenAI, local/Ollama) for docstring generation
- code-health.yml: GitHub Actions workflow with optional LLM integration
- .env.example: environment configuration template for all LLM providers
- Updated README with Phase 2 documentation

## [1.4.0] - 2026-04-03
### Added
- Phase 1: AI CI/CD Security Audit Agent (ai-ci-agents/)
- security_audit.py: regex-based scanner for secrets, SQL injection, dangerous patterns, XSS, credential files, connection strings, bare excepts, unsafe YAML, .gitignore gaps
- report_to_pr.py: posts/updates formatted PR comments via GitHub API
- auto_fix.py: auto-fixes eval, os.system, bare except, .gitignore
- GitHub Actions workflow (security-audit.yml): scan, auto-fix, re-scan, comment, gate merge
- 32 unit tests covering all pattern categories and false positive handling

## [1.3.0] - 2026-04-03
### Added
- Slash commands: /security-audit, /code-health, /governance-check
- Commands installed to ~/.claude/commands/ by installer
- Updated governance-check to reference all 18 CLAUDE.md sections and 8 hooks
- verify.sh now validates slash command files
- README.md updated with full hook list and slash command documentation

## [1.2.0] - 2026-03-25
### Added
- block-pii-leakage.sh hook: blocks Write, Edit, and Bash operations that contain PII patterns (US SSNs, credit card numbers, Korean RRNs)
- Registered on Write, Edit, and Bash matchers in the installer
- 12 new tests for PII leakage hook (blocked and allowed scenarios)

## [1.1.0] - 2026-03-03
### Added
- Incident logging: all hook scripts now write JSON-lines entries to ~/.claude/guardrail-blocks.log when blocking an action
- test.sh with 26 test cases covering all three hook scripts (blocked and allowed scenarios)

## [1.0.0] - 2026-03-03
### Added
- Initial release
- CLAUDE.md with 12 security sections
- settings.json with 45+ deny rules
- Hook scripts: block-sensitive-files, block-dangerous-commands, block-git-commands
- install.sh, update.sh, verify.sh
