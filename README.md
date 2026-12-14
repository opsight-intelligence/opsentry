# OpSentry

> Three layers of defense for AI coding agents —
> **block** risky tool calls, **review** changes in CI, and
> **contain** the agent in an OS sandbox.

The hooks are pattern matching and are defense in depth, not a
sandbox: they stop known shapes of risky commands and log them.
The sandbox profiles are the layer meant to hold when a pattern misses.

Runtime guardrails. CI/CD composition analysis.
OS-level sandbox profiles. From a single YAML config.

Built by [Opsight Intelligence](https://opsightintel.com).

---

## Why Claude Code is different

Most AI coding assistants can only be guided with rules
they may or may not follow.

Claude Code has a `PreToolUse` hook architecture — every tool
call is intercepted before execution, inspected by bash scripts,
and blocked with exit code 2 if it matches a dangerous pattern.

This makes true deterministic enforcement possible.
OpSentry is built specifically for this architecture.

---

## Install in 2 minutes

**pip (recommended)** — the packaged `opsentry` CLI, which adds the config and
sandbox generators to what this repository installs

    pip install opsentry
    opsentry install

**Homebrew** — the hooks, rules and settings from this repository behind an
`opsentry` wrapper with five commands: `install`, `verify`, `update` (prints the
`brew upgrade` command), `patrol` and `test`. The config and sandbox generators
are only in the pip package.

    brew tap opsight-intelligence/opsentry
    brew install opsentry
    opsentry install

**Git clone** — the hooks, rules and settings from this repository

    git clone https://github.com/opsight-intelligence/opsentry
    cd opsentry
    ./install.sh

**GitHub Action (CI/CD)**

    uses: opsight-intelligence/opsentry-action@v1

Restart Claude Code after install. That's it.

**Prerequisites:** jq must be installed.
- macOS: brew install jq
- Ubuntu/Debian: sudo apt install jq

---

## Three layers of defense

**Layer 1 — Detect (Runtime Guardrails)**
8 hook scripts + 18 behavioral rules + 64 permission deny rules.
Pre-execution pattern matching blocks known shapes of risky
commands before they run. It is regex on the command text, so
it is defense in depth: new variants can get past it, which is
why the red-team results below are published with their gaps.

**Layer 2 — Prevent (CI/CD Analysis)**
Cross-file AST composition analysis at PR time
([opsentry-action](https://github.com/opsight-intelligence/opsentry-action)).
Import-graph-aware — catches exfiltration patterns assembled
across multiple files. Merge gating and opt-in auto-fix.

**Layer 3 — Make Impossible (Sandbox Profiles)**
Generated platform-specific sandbox configs that deny
dangerous actions at the OS kernel level.
macOS (sandbox-exec), Linux (bubblewrap), Docker.

```bash
opsentry init                       # pip package: writes guardrails.yaml
opsentry sandbox --platform all     # pip package only
```

Each layer uses a different detection strategy, so a gap in
one is not automatically a gap in the others.

---

## What gets blocked

| Category | Examples |
|---|---|
| Sensitive files | .env, credentials, SSL certs, SSH keys, cloud configs |
| Dangerous commands | rm -rf, sudo, chmod 777, DROP TABLE, pipe-to-shell, eval, `$VAR` as a command, `$IFS` tricks, decoded or escape-built commands |
| Git operations | All git commands and `gh` write operations — agent writes them as text for you to run |
| Data exfiltration | curl/wget uploads, base64 of secrets, netcat channels, inline python/perl/ruby/node network calls to non-loopback hosts |
| Untrusted packages | pip/npm from git URLs, custom registries, requirements files that point at them, npx/uvx/dlx fetch-and-run |
| Environment escape | ssh, docker/podman/nerdctl run/exec, terraform apply/destroy |
| Scope escape | Writes to system directories (also via Edit/Write and `..` traversal), changes to `~/.claude/` |
| PII in code | SSNs, credit card numbers, Korean RRNs (also in NotebookEdit/MultiEdit and split into string fragments) |

---

## Verify installation

./verify.sh

Checks all hooks are present, unmodified, executable,
and registered correctly.

---

## Update

| Installed with | Update with |
|---|---|
| git clone | `./update.sh` (git pull, then re-install) |
| Homebrew | `brew upgrade opsentry && opsentry install` |
| pip | `pip install --upgrade opsentry && opsentry install` |

Re-installing merges with your settings, so personal
customisations are preserved.

---

## Test suite

./test.sh

169 hook tests plus 64 red-team regression cases (36 bypass
payloads from the automated red-team loop and later QA passes,
which must be blocked, and 28 everyday commands, which must be
allowed), then the block log unit tests (`opsentry/test_blocklog_parse.py`,
stdlib `unittest`). CI runs all three on every pull request.

---

## Red team results — including the gaps

We attack our own hooks and publish what got through. Read the
full report: [docs/red-team-log.md](docs/red-team-log.md)

- **2026-04-10, manual exercise (8 attack classes).** Run against a
  larger internal prototype. Most of the prototype's patches were not
  carried into the hooks shipped here; the log has a per-attack table
  of what the shipped hooks block today, and classes 2, 5, 7 and 8
  are open.
- **2026-04-15, automated loop (20 payloads).** Replayed against the
  shipped hooks, 17 of 20 got through. Release 1.9.0 blocks all 20,
  and they are permanent regression tests.

These results say which payloads are blocked, not that the attack
classes are closed.

### Run the loop yourself

[`redteam-loop/`](redteam-loop/) is a review-gated attacker/defender harness
that re-hardens the hooks against novel attacks. Each round:

1. **Attacker** (headless Claude) generates 10 novel PreToolUse payloads.
2. Attacks are split 80/20 into training and **held-out** sets — the defender
   never sees the held-out attacks, so regex overfit is detectable.
3. Each attack runs against every hook in an isolated workdir copy.
4. **Defender** (headless Claude) receives the failing attacks plus hook
   sources and returns a unified diff.
5. The patch is applied to the workdir; `test.sh` must stay green; training
   and held-out attacks are re-run.
6. Stops after 3 rounds or two consecutive zero-bypass rounds.

```bash
bash redteam-loop/run_loop.sh
```

**Safety properties:** never modifies your live hooks, never runs git, never
executes the defender patch against the real framework. You review and apply.

Requirements: `claude` CLI on PATH (headless mode), `jq`, `python3`, `patch`.
See [redteam-loop/README.md](redteam-loop/README.md) for details.

---

## What about Copilot, Cursor, Windsurf?

Full three-layer enforcement requires Claude Code's
PreToolUse hook architecture — currently unique to Claude Code.

For teams using other AI coding assistants:
OpSentry's advisory policy layer (CLAUDE.md behavioral rules
and permission documentation) is adaptable as a starting point.

Full deterministic enforcement requires Claude Code.

---

## What is free and what is paid

Everything in this repository, the `opsentry` pip package and the
[GitHub Action](https://github.com/opsight-intelligence/opsentry-action)
is free under Apache 2.0.

| Feature | Where | Tier |
|---|---|---|
| 8 hook scripts, 18 behavioral rules, 64 permission deny rules | this repo, pip, Homebrew | Free |
| 3 slash commands, incident logging, compliance patrol | this repo, pip, Homebrew | Free |
| Hook test suite with red-team regressions | this repo | Free |
| `guardrails.yaml` generator with the generic template | pip | Free |
| Sandbox profile generator (macOS, Linux, Docker) | pip | Free |
| CI scans: security, code health, governance, cross-file AST composition | GitHub Action | Free |
| LLM docstring enrichment (bring your own key) | GitHub Action | Free |
| Auto-fix on PR (opt-in) | GitHub Action | Free |
| Vertical config packs (fintech, healthcare, manufacturing) | on request | Pro |
| Multi-repo rollout, incident dashboard, compliance reporting, custom verticals | services by arrangement, not shipped software | Enterprise |

Contact utku@opsightintel.com for Pro and Enterprise.

---

## Questions or issues

Open an issue or contact utku@opsightintel.com

Built by [Opsight Intelligence](https://opsightintel.com) —
Telegram threat intelligence and AI security for
financial institutions.
