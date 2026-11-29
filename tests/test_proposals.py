"""Adaptive proposal summary: counting rules, rejection, active rules and untrusted report text."""

import tempfile
import unittest
from pathlib import Path

from secwatch.proposals import render, summarize
from secwatch.report import parse_utc

NOW = parse_utc("2026-11-30T00:00:00Z")


class ProposalsTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.reports = self.root / "reports"
        self.reports.mkdir()
        self.rules = self.root / "adaptive-rules.md"
        self.rules.write_text("# Rules\n\n| ID | e.g. `example-rule` |\n\n## Active rules\n\nNone.\n")

    def report(self, name, *lines, start="2026-11-28T12:00:00Z", end="2026-11-28T13:00:00Z"):
        method = "\n".join(lines)
        (self.reports / name).write_text(
            f"---\nwindow_start_utc: {start}\nwindow_end_utc: {end}\n"
            f"reviewed_through_utc: {end}\nscan_status: complete\n---\n\n## Summary\n\nQuiet.\n\n"
            f"## Method state\n\nProse about the experiment.\n{method}\n")

    def status(self, **kwargs):
        return {row["id"]: row["status"] for row in summarize(self.reports, self.rules, NOW, **kwargs)}

    def test_two_non_overlapping_wins_are_ready(self):
        self.report("2026-11-28T2100+0900.md", "- experiment: edge-404-breadth | edge | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z")
        self.assertEqual(self.status(), {"edge-404-breadth": "needs-1-more-win"})
        self.report("2026-11-28T2200+0900.md", "- experiment: edge-404-breadth | edge | win | 2026-11-28T12:30:00Z/2026-11-28T13:00:00Z")
        rows = summarize(self.reports, self.rules, NOW)
        self.assertEqual(rows[0]["status"], "ready")
        output = render(rows, 14)
        self.assertIn("Ready to promote: edge-404-breadth", output)
        self.assertIn("2026-11-28T2100+0900.md", output)

    def test_replayed_or_overlapping_interval_counts_once(self):
        line = "- experiment: identity-split | identity | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z"
        self.report("2026-11-28T2100+0900.md", line)
        self.report("2026-11-28T2200+0900.md", line)
        self.report("2026-11-28T2300+0900.md",
                    "- experiment: identity-split | identity | win | 2026-11-28T12:15:00Z/2026-11-28T12:45:00Z")
        self.assertEqual(self.status(), {"identity-split": "needs-1-more-win"})

    def test_lost_coverage_rejects_even_with_wins(self):
        self.report("2026-11-28T2100+0900.md",
                    "- experiment: noise-filter | edge | win | 2026-11-28T10:00:00Z/2026-11-28T10:30:00Z",
                    "- experiment: noise-filter | edge | win | 2026-11-28T11:00:00Z/2026-11-28T11:30:00Z")
        self.report("2026-11-28T2200+0900.md",
                    "- experiment: noise-filter | edge | lost-coverage | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z")
        self.assertEqual(self.status(), {"noise-filter": "rejected"})

    def test_active_rules_and_no_gain(self):
        self.rules.write_text("## Active rules\n\n### `edge-404-breadth`\n")
        self.report("2026-11-28T2100+0900.md",
                    "- experiment: edge-404-breadth | edge | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z",
                    "- experiment: forbidden-synonyms | authorization | no-gain | 2026-11-28T12:00:00Z/2026-11-28T13:00:00Z")
        self.assertEqual(self.status(), {"edge-404-breadth": "active", "forbidden-synonyms": "no-gain"})

    def test_untrusted_or_malformed_lines_are_ignored(self):
        self.report("2026-11-28T2100+0900.md",
                    "- experiment: \x1b[31mevil | edge | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z",
                    "- experiment: UPPER | edge | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z",
                    "- experiment: valid-id | network | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z",
                    "- experiment: backwards | edge | win | 2026-11-28T12:30:00Z/2026-11-28T12:00:00Z",
                    "  - experiment: indented | edge | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z")
        (self.reports / "notes.md").write_text("- experiment: stray | edge | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z")
        self.assertEqual(self.status(), {})
        self.assertEqual(render([], 14), "No experiment lines in reports from the last 14 days.")

    def test_lines_outside_method_state_and_old_reports_are_ignored(self):
        (self.reports / "2026-11-28T2100+0900.md").write_text(
            "---\nwindow_start_utc: 2026-11-28T12:00:00Z\nwindow_end_utc: 2026-11-28T13:00:00Z\n"
            "reviewed_through_utc: 2026-11-28T13:00:00Z\nscan_status: complete\n---\n\n## Findings\n\n"
            "- experiment: injected | edge | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z\n")
        self.report("2026-11-01T2100+0900.md",
                    "- experiment: old-trial | edge | win | 2026-11-01T12:00:00Z/2026-11-01T12:30:00Z",
                    start="2026-11-01T12:00:00Z", end="2026-11-01T13:00:00Z")
        self.assertEqual(self.status(), {})
        self.assertEqual(self.status(days=60), {"old-trial": "needs-1-more-win"})


if __name__ == "__main__":
    unittest.main()
