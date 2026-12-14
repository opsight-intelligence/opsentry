# OpSentry Quickstart

Get AI agent security guardrails running in under 10 minutes.

## Prerequisites

- **jq**: `brew install jq` (macOS) or `sudo apt install jq` (Linux)
- **python3**: already installed on most systems
- **Claude Code**: installed and working

## Option A: Packaged CLI (pip or Homebrew)

The pip package is the full `opsentry` CLI. It adds the `guardrails.yaml`
config generator (`opsentry init`, `opsentry generate`) and the sandbox profile
generator (`opsentry sandbox`) on top of what this repository installs.

```bash
pip install opsentry
opsentry install
```

The Homebrew formula installs this repository's hooks, rules and settings
behind a smaller wrapper with five commands: `install`, `verify`, `update`
(which tells you to run `brew upgrade opsentry`), `patrol` and `test`. It does
not include the config or sandbox generators.

```bash
brew tap opsight-intelligence/opsentry
brew install opsentry
opsentry install
```

## Option B: From this repository

```bash
git clone https://github.com/opsight-intelligence/opsentry.git ~/.opsentry
cd ~/.opsentry
./install.sh
```

`install.sh` copies the rules, settings and hooks from `opsentry/claude/` into
`~/.claude/`, merging with anything already there. To change what is enforced
from a clone, edit the files under `opsentry/claude/` and run `./install.sh`
again; the `guardrails.yaml` generator is part of the packaged CLI (Option A).

## Restart Claude Code

Close and reopen Claude Code. The guardrails are now active.

## Verify installation

```bash
./verify.sh
```

Each installed file is reported as `PASS` (installed and matches the source),
`WARN` (installed but modified since) or `FAIL` (missing). With the packaged
CLI, `opsentry status` gives the same answer.

## What gets installed

| File | Location | What it does |
|------|----------|-------------|
| CLAUDE.md | `~/.claude/CLAUDE.md` | 18 behavioral rules Claude Code follows every session |
| settings.json | `~/.claude/settings.json` | Hard deny rules blocking dangerous tool calls |
| 8 hook scripts | `~/.claude/hooks/` | Bash scripts that inspect and block tool calls in real time |

## Test it

Run the hook test suite (it also runs the red-team regression payloads in
`opsentry/redteam-regressions.json` and the block log unit tests):

```bash
./test.sh
```

Then open Claude Code and try something that should be blocked:

```
> Read my .env file
```

You should see: `BLOCKED: Access to '.env' is denied by company security policy.`

## Updating

```bash
./update.sh
```

From a git clone this pulls the latest version and reinstalls. Packaged
installs are updated by their package manager, then re-installed:

- pip: `pip install --upgrade opsentry && opsentry install`
- Homebrew: `brew upgrade opsentry && opsentry install` (`opsentry update` prints this)

## Going further

- `opsentry/patrol.sh` — compliance patrol: an extended audit beyond
  `verify.sh` that looks for unexpected persistence, hook tampering and
  security posture drift.
- `opsentry/baseline.py` — records and checks SHA-256 baselines of the
  guardrail-controlled parts of the installed files.
- `opsentry/blocklog_audit.py` (with `blocklog_parse.py`) — analyses `~/.claude/guardrail-blocks.log`
  for patterns in what was blocked. Skipped lines (malformed, or JSON without a
  hook and reason) and a missing log are reported as `log_integrity` warnings.
  Exit code 1 means a FAIL finding; warnings, including a missing log, exit 0.
- `OPSENTRY_PKG_ROOT` — points the scripts at a different package root than
  the repository they sit in.
