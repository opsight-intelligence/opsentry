"""
Block log parser for OpSentry's blocklog_audit.py.
Reads ~/.claude/guardrail-blocks.log (JSON-lines) into LogEntry records and
counts the lines it could not parse instead of dropping them silently.
The malformed count becomes a log_integrity finding, so a corrupted or
tampered log shows up in the patrol output.
"""

from __future__ import annotations

import datetime
import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class LogEntry:
    """One parsed line from guardrail-blocks.log."""

    timestamp: datetime.datetime
    hook: str
    reason: str
    detail: str
    user: str
    raw: dict = field(default_factory=dict)


def _parse_timestamp(value: str) -> datetime.datetime | None:
    """Parse an ISO-8601 UTC timestamp like 2026-04-11T14:30:00Z."""
    if not value:
        return None
    try:
        # Python 3.10's fromisoformat doesn't accept the trailing Z; strip it.
        cleaned = value.rstrip("Z")
        dt = datetime.datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def parse_log_report(log_path: Path) -> tuple[list[LogEntry], int]:
    """
    Read a JSON-lines guardrail block log; return (entries, malformed_count).

    Empty lines are ignored. Lines that are not a JSON object or have no
    parseable timestamp are counted as malformed rather than dropped silently,
    so a corrupted or tampered log is visible in the patrol output.
    """
    entries: list[LogEntry] = []
    malformed = 0
    if not log_path.is_file():
        return entries, malformed
    try:
        raw = log_path.read_text(errors="ignore")
    except OSError:
        return entries, malformed

    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            obj = None
        ts = _parse_timestamp(obj.get("timestamp", "")) if isinstance(obj, dict) else None
        if ts is None:
            malformed += 1
            continue
        entries.append(
            LogEntry(
                timestamp=ts,
                hook=str(obj.get("hook", "")),
                reason=str(obj.get("reason", "")),
                detail=str(obj.get("detail", "")),
                user=str(obj.get("user", "")),
                raw=obj,
            )
        )
    entries.sort(key=lambda e: e.timestamp)
    return entries, malformed


def parse_log(log_path: Path) -> list[LogEntry]:
    """Return the parsed entries of a block log, without the malformed count."""
    return parse_log_report(log_path)[0]


def detect_malformed_lines(malformed: int) -> list[dict]:
    """WARN finding when the log has lines that could not be parsed."""
    if malformed == 0:
        return []
    return [{
        "check": "log_integrity",
        "status": "warn",
        "message": f"{malformed} malformed line(s) in the block log were skipped",
    }]
