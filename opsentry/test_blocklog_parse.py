"""
Tests for blocklog_parse.py, the block log reader behind blocklog_audit.py.
They check that unparseable and incomplete lines are counted rather than
silently dropped, that a missing log is reported as such, and that each count
becomes a log_integrity warning only when it is non-zero. Fixtures are small
JSON-lines files written to a temporary directory.
"""

import importlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

# The modules sit next to this file, not in an installed package.
sys.path.insert(0, os.path.dirname(__file__))
blocklog_audit = importlib.import_module("blocklog_audit")
blocklog_parse = importlib.import_module("blocklog_parse")

GOOD_LINE = json.dumps(
    {
        "timestamp": "2026-04-11T14:00:00Z",
        "hook": "block-git-commands",
        "reason": "Git command detected",
        "detail": "git push",
        "user": "dev",
    }
)


def _report(text: str) -> tuple[list[blocklog_parse.LogEntry], int]:
    """Write text to a temporary log file and parse it."""
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "guardrail-blocks.log"
        log.write_text(text)
        return blocklog_parse.parse_log_report(log)


class TestParseLogReport(unittest.TestCase):
    def test_counts_malformed_lines(self) -> None:
        entries, malformed = _report(
            "\n{not json\n" + GOOD_LINE + '\n["a list"]\n{"hook": "no timestamp"}\n'
        )
        self.assertEqual(len(entries), 1)
        self.assertEqual(malformed, 3)

    def test_clean_log_has_no_malformed_lines(self) -> None:
        entries, malformed = _report(GOOD_LINE + "\n" + GOOD_LINE + "\n")
        self.assertEqual(len(entries), 2)
        self.assertEqual(malformed, 0)

    def test_missing_file(self) -> None:
        self.assertEqual(
            blocklog_parse.parse_log_report(Path("/nonexistent/log.jsonl")), ([], 0)
        )

    def test_audit_module_reexports_parser(self) -> None:
        self.assertIs(blocklog_audit.parse_log, blocklog_parse.parse_log)


class TestReadLog(unittest.TestCase):
    def _read(self, text: str) -> blocklog_parse.LogReport:
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "guardrail-blocks.log"
            log.write_text(text)
            return blocklog_parse.read_log(log)

    def test_counts_incomplete_objects(self) -> None:
        report = self._read(
            GOOD_LINE + "\n"
            + json.dumps({"timestamp": "2026-04-11T14:00:01Z"}) + "\n"
            + json.dumps({"timestamp": "2026-04-11T14:00:02Z", "hook": "h", "reason": ""}) + "\n"
            + json.dumps({"timestamp": "2026-04-11T14:00:03Z", "hook": 7, "reason": "r"}) + "\n"
        )
        self.assertEqual(report.status, blocklog_parse.STATUS_OK)
        self.assertEqual(len(report.entries), 1)
        self.assertEqual(report.incomplete, 3)
        self.assertEqual(report.malformed, 0)

    def test_non_string_timestamp_is_malformed(self) -> None:
        report = self._read(json.dumps({"timestamp": 123, "hook": "h", "reason": "r"}) + "\n")
        self.assertEqual(report.malformed, 1)
        self.assertEqual(report.entries, [])

    def test_parse_log_report_counts_incomplete_as_skipped(self) -> None:
        entries, skipped = _report(GOOD_LINE + "\n" + json.dumps({"timestamp": "2026-04-11T14:00:01Z"}) + "\n")
        self.assertEqual((len(entries), skipped), (1, 1))

    def test_missing_file_status(self) -> None:
        report = blocklog_parse.read_log(Path("/nonexistent/log.jsonl"))
        self.assertEqual(report.status, blocklog_parse.STATUS_MISSING)
        findings = blocklog_parse.detect_log_problems(report)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["status"], "warn")
        self.assertIn("no log", findings[0]["message"])


class TestCLIMissingLog(unittest.TestCase):
    def test_missing_log_warns_and_exits_0(self) -> None:
        script = os.path.join(os.path.dirname(__file__), "blocklog_audit.py")
        result = subprocess.run(
            [sys.executable, script, "analyze", "--log-file", "/nonexistent/log.jsonl"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WARN  log_integrity", result.stdout)
        self.assertIn("0 blocks because there is no log", result.stdout)
        self.assertNotIn("total_blocks", result.stdout)


class TestDetectMalformedLines(unittest.TestCase):
    def test_no_finding_when_clean(self) -> None:
        self.assertEqual(blocklog_parse.detect_malformed_lines(0), [])

    def test_warns_when_lines_were_skipped(self) -> None:
        findings = blocklog_parse.detect_malformed_lines(2)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["check"], "log_integrity")
        self.assertEqual(findings[0]["status"], "warn")
        self.assertIn("2 malformed", findings[0]["message"])

    def test_warns_on_incomplete_lines(self) -> None:
        self.assertEqual(blocklog_parse.detect_incomplete_lines(0), [])
        findings = blocklog_parse.detect_incomplete_lines(3)
        self.assertEqual(findings[0]["status"], "warn")
        self.assertIn("3 incomplete", findings[0]["message"])


if __name__ == "__main__":
    unittest.main()
