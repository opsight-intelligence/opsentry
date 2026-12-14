# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in OpSentry, please report it responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, email us at: **utku@opsightintel.com**

Include:
- Description of the vulnerability
- Steps to reproduce
- Affected hook scripts or components
- Potential impact

## Response Timeline

- **Acknowledgement**: Within 48 hours
- **Initial assessment**: Within 5 business days
- **Fix or mitigation**: Depends on severity, but we aim for patches within 14 days for critical issues

## Scope

This policy covers:
- Hook scripts (`opsentry/claude/hooks/`)
- Behavioral rules (`opsentry/claude/CLAUDE.md`)
- Permission deny rules (`opsentry/claude/settings.json`)
- Installation scripts (`install.sh`, `update.sh`, `verify.sh`)

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.8.x   | Yes       |
| < 1.8   | No        |

We only provide security fixes for the latest minor version.

## What the hooks are, and are not

The hooks are regular-expression checks on the text of each tool call. They are
defense in depth, not a sandbox: they block known shapes of risky commands and
log them, and a new spelling of the same action can get past them. A payload
that gets past a hook is a valid report; please include the exact PreToolUse
JSON. Confirmed bypasses are added to `opsentry/redteam-regressions.json` so
they stay blocked.

The block log (`~/.claude/guardrail-blocks.log`) records the hook, the reason
and the command, but never the value of a matched SSN, card or RRN; PII blocks
log only the category.
