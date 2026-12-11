"""Scans without Slack, and reading results in the terminal."""

import dataclasses
import io
import plistlib
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from secwatch import cli, dashboard, gate, schedule
from secwatch.report import parse_utc
from tests.support import ScanTestCase

PLAIN = "\n## Plain summary\n\n**Nothing needs attention.**\n- `storefront` — two timeouts.\n"


class NoSlackTest(ScanTestCase):
    def cli(self, *argv):
        with patch("secwatch.cli.settings.load", return_value=self.config), redirect_stdout(io.StringIO()) as output:
            cli.main(list(argv))
        return output.getvalue()

    def test_scan_without_slack_posts_nothing_and_show_prints_the_result(self):
        self.body += PLAIN
        self.config = dataclasses.replace(self.config, slack=False)
        with redirect_stdout(io.StringIO()) as output:
            self.investigate_at("12:30")
        self.assertEqual(self.slack.call_count, 0)
        self.assertEqual(len(self.published()), 1)
        self.assertIn("Slack not posted (--no-slack). Read the result with `secwatch show` or `secwatch dashboard --open`.",
                      output.getvalue())
        shown = self.cli("show")
        self.assertIn("*Production security scan complete*\n_2026-11-28 20:30:00 - 21:30:00 JST_", shown)
        self.assertIn("*Findings*\nOne recurring finding.", shown)
        self.assertIn("_Plain-English summary_\n\n*Nothing needs attention.*\n• `storefront` — two timeouts.", shown)
        self.assertEqual(self.cli("show", "2026-11-28T2130"), shown)
        self.assertEqual(self.slack.call_count, 0)
        with self.assertRaisesRegex(SystemExit, "No report matches `2025`"):
            self.cli("show", "2025")

    def test_failure_without_slack_is_raised_and_not_posted(self):
        self.config = dataclasses.replace(self.config, slack=False)
        self.agent_error = gate.GateError("The agent exceeded 60s and was stopped")
        with self.assertRaisesRegex(gate.GateError, "exceeded 60s"):
            self.investigate_at("12:30")
        self.assertEqual(self.slack.call_count, 0)

    def test_held_summary_waits_for_a_run_that_may_post(self):
        with patch("secwatch.notify.urlopen", side_effect=OSError), self.assertRaises(RuntimeError), \
                redirect_stderr(io.StringIO()):
            self.investigate_at("12:30")
        held = self.config.state_dir / "undelivered"
        from secwatch import scanner
        scanner.deliver_held(dataclasses.replace(self.config, slack=False))
        self.assertEqual(len(list(held.glob("*.json"))), 1)
        scanner.deliver_held(self.config)
        self.assertEqual(len(list(held.glob("*.json"))), 0)

    def test_flag_reaches_the_scan_and_the_schedule(self):
        with patch("secwatch.cli.scanner.run") as run:
            self.cli("scan", "--no-slack")
        self.assertFalse(run.call_args.args[0].slack)
        with patch("secwatch.cli.scanner.run") as run:
            self.cli("scan")
        self.assertTrue(run.call_args.args[0].slack)
        job = plistlib.loads(schedule.render("/bin/secwatch", 3600, self.root, "claude", slack=False))
        self.assertEqual(job["ProgramArguments"], ["/bin/secwatch", "scan", "--agent", "claude", "--no-slack"])
        self.assertNotIn("--no-slack", plistlib.loads(schedule.render("/bin/secwatch", 3600, self.root))["ProgramArguments"])
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            self.cli("incidents", "--no-slack")


class DashboardTest(ScanTestCase):
    cli = NoSlackTest.cli

    def setUp(self):
        super().setUp()
        clock = patch.object(dashboard, "now", return_value=parse_utc("2026-11-28T14:00:00Z"))
        clock.start()
        self.addCleanup(clock.stop)

    def test_page_is_rebuilt_after_each_scan_and_escapes_report_text(self):
        self.body = self.body.replace("None new.", "### accounts-spray — new, medium, verified\n\n"
                                      "Agent string `<script>alert(1)</script>` <img src=x onerror=1>.") + PLAIN
        self.investigate_at("12:30")
        page = dashboard.path(self.config)
        html = page.read_text()
        self.assertEqual(page.stat().st_mode & 0o777, 0o600)
        self.assertIn("default-src 'none'; style-src 'unsafe-inline'", html)
        self.assertNotIn("<script", html)
        self.assertNotIn("<img", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn('<code>accounts-spray</code></td><td><span class="chip medium">medium</span></td><td>verified', html)
        self.assertIn("<td>opened</td><td>medium</td>", html)
        self.assertIn("<strong>Nothing needs attention.</strong>", html)
        self.assertIn("2026-11-28 20:30:00 - 21:30:00 JST<span>complete</span>", html)
        self.assertEqual(html.count("<details open>"), 1)
        self.assertNotIn("low-priority", html)
        self.body = self.body.replace("new, medium, verified", "recurring, high, verified").replace(
            "\n## Watchlist", "\n### storefront-timeouts — new, low, unverified\n\nTwo timeouts.\n\n## Watchlist")
        self.investigate_at("13:30")
        self.assertIn('<span class="chip high">high</span>', page.read_text())
        self.assertIn("<td>escalated</td><td>medium to high</td>", page.read_text())
        self.assertIn("<details><summary>1 low-priority</summary>", page.read_text())
        self.assertIn("<h2>Earlier scans</h2><details><summary>2026-11-28 20:30:00", page.read_text())

    def test_command_builds_the_page_and_an_empty_one_renders(self):
        output = self.cli("dashboard")
        self.assertEqual(output.strip(), str(dashboard.path(self.config)))
        html = dashboard.render(self.config, parse_utc("2026-11-28T12:00:00Z"))
        for text in ("No open medium or high incident.", "No report in this period.", "none yet", "No gap."):
            self.assertIn(text, html)
        with patch("secwatch.cli.subprocess.run") as run:
            self.cli("dashboard", "--open")
        self.assertEqual(run.call_args.args[0], ["open", str(dashboard.path(self.config))])

    def test_page_failure_never_fails_the_scan(self):
        with patch.object(dashboard, "render", side_effect=OSError("disk full")), redirect_stderr(io.StringIO()) as errors:
            self.investigate_at("12:30")
        self.assertEqual(len(self.published()), 1)
        self.assertIn("Dashboard not updated: disk full", errors.getvalue())
