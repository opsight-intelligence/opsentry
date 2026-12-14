"""
Block log parser for OpSentry's blocklog_audit.py.
Reads ~/.claude/guardrail-blocks.log (JSON-lines) into LogEntry records and
counts the lines it could not use (malformed or incomplete) instead of dropping
them silently, and records whether the log file exists at all.
The counts become log_integrity findings, so a missing, corrupted or tampered
log shows up in the patrol output.
"""

from __future__ import annotations

import datetime
import json
from dataclasses import dataclass, field
from pathlib import Path

# Text fields every block log object must carry (besides a timestamp); the
# hooks always write them, so an object without them was not written by a hook.
REQUIRED_TEXT_FIELDS: tuple[str, ...] = ("hook", "reason")

# LogReport.status values.
STATUS_OK = "ok"
STATUS_MISSING = "missing"
STATUS_UNREADABLE = "unreadable"


@dataclass
class LogEntry:
    """One parsed line from guardrail-blocks.log."""

    timestamp: datetime.datetime
    hook: str
    reason: str
    detail: str
    user: str
    raw: dict = field(default_factory=dict)


@dataclass
class LogReport:
    """Result of reading a block log: usable entries plus what was skipped."""

    path: Path
    status: str = STATUS_OK
    entries: list[LogEntry] = field(default_factory=list)
    malformed: int = 0
    incomplete: int = 0


def _parse_timestamp(value: object) -> datetime.datetime | None:
    """Parse an ISO-8601 UTC timestamp like 2026-04-11T14:30:00Z."""
    if not isinstance(value, str) or not value:
        return None
    try:
        # Python 3.10's fromisoformat doesn't accept the trailing Z; strip it.
        dt = datetime.datetime.fromisoformat(value.rstrip("Z"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt


def _is_complete(obj: dict) -> bool:
    """True when every required text field is a non-empty string."""
    return all(isinstance(obj.get(k), str) and obj[k] for k in REQUIRED_TEXT_FIELDS)


def _parse_lines(raw: str, report: LogReport) -> None:
    """Fill report.entries and the skip counters from the log text."""
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            obj = None
        ts = _parse_timestamp(obj.get("timestamp")) if isinstance(obj, dict) else None
        if ts is None:
            report.malformed += 1
            continue
        if not _is_complete(obj):
            report.incomplete += 1
            continue
        report.entries.append(
            LogEntry(
                timestamp=ts,
                hook=obj["hook"],
                reason=obj["reason"],
                detail=str(obj.get("detail", "")),
                user=str(obj.get("user", "")),
                raw=obj,
            )
        )
    report.entries.sort(key=lambda e: e.timestamp)


def read_log(log_path: Path) -> LogReport:
    """
    Read a JSON-lines guardrail block log into a LogReport.

    Empty lines are ignored. Lines that are not a JSON object or have no
    parseable timestamp count as malformed; JSON objects with a timestamp but
    without a non-empty hook or reason count as incomplete. A missing or
    unreadable file is reported through status, never as an empty log.
    """
    report = LogReport(path=log_path)
    if not log_path.is_file():
        report.status = STATUS_MISSING
        return report
    try:
        raw = log_path.read_text(errors="ignore")
    except OSError:
        report.status = STATUS_UNREADABLE
        return report
    _parse_lines(raw, report)
    return report


def parse_log_report(log_path: Path) -> tuple[list[LogEntry], int]:
    """Return (entries, skipped) where skipped counts malformed and incomplete lines."""
    report = read_log(log_path)
    return report.entries, report.malformed + report.incomplete


def parse_log(log_path: Path) -> list[LogEntry]:
    """Return the parsed entries of a block log, without the skip counts."""
    return read_log(log_path).entries


def detect_malformed_lines(malformed: int) -> list[dict]:
    """WARN finding when the log has lines that could not be parsed."""
    if malformed == 0:
        return []
    return [{
        "check": "log_integrity",
        "status": "warn",
        "message": f"{malformed} malformed line(s) in the block log were skipped",
    }]


def detect_incomplete_lines(incomplete: int) -> list[dict]:
    """WARN finding when the log has JSON objects without the required fields."""
    if incomplete == 0:
        return []
    fields = ", ".join(REQUIRED_TEXT_FIELDS)
    return [{
        "check": "log_integrity",
        "status": "warn",
        "message": (
            f"{incomplete} incomplete line(s) in the block log were skipped "
            f"(valid JSON but missing a non-empty {fields})"
        ),
    }]


def detect_log_problems(report: LogReport) -> list[dict]:
    """WARN findings for a missing or unreadable log and for skipped lines."""
    if report.status == STATUS_MISSING:
        return [{
            "check": "log_integrity",
            "status": "warn",
            "message": (
                f"block log not found at {report.path}: reporting 0 blocks "
                "because there is no log, not because nothing was blocked"
            ),
        }]
    if report.status == STATUS_UNREADABLE:
        return [{
            "check": "log_integrity",
            "status": "warn",
            "message": f"block log at {report.path} could not be read: no blocks analysed",
        }]
    return detect_malformed_lines(report.malformed) + detect_incomplete_lines(report.incomplete)
