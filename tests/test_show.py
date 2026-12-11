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
                                      "Agent string `<script>alert(1)</script>` <img src=x onerror=1>.") + (
            "\n## Plain summary\n\n**Nothing got through. The scraper <b>stayed</b> away.**\n"
            "_2026-11-28 20:30 – 21:30 JST · full scan_\n\n"
            "**Other issues (not security)**\n- **Email** — 12 deferrals. _Check the queue._\n- `storefront` ran as usual.\n\n"
            "**Everything else looked normal**\nLogins: 337 passwords accepted, all local. Payments: nothing unusual.\n\n"
            "**Blind spots**\n- Traces are sampled.\n\n**Still watching**\nOne account.\n")
        self.investigate_at("12:30")
        page = dashboard.path(self.config)
        html = page.read_text()
        self.assertEqual(page.stat().st_mode & 0o777, 0o600)
        self.assertIn("default-src 'none'; style-src 'unsafe-inline'", html)
        for tag in ("<script", "<img", "<link", "<b>stayed", "http:", "https:", "url("):
            self.assertNotIn(tag, html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        for text in (
                '<span class="badge warn">1 verified finding with new evidence</span>',
                '<span class="eyebrow">Latest scan · 20:30 – 21:30 JST · full scan</span>',
                "<h1>Nothing got through.</h1>", '<p class="soft">The scraper &lt;b&gt;stayed&lt;/b&gt; away.</p>',
                '<div class="eyebrow">Logins</div><b>337</b><div class="sub">passwords accepted, all local.</div>',
                '<div class="eyebrow">Payments</div><div class="sub">nothing unusual.</div>',
                "<b><strong>Email</strong></b><span>12 deferrals. <em>Check the queue.</em></span>",
                '<span style="margin:0"><code>storefront</code> ran as usual.</span>',
                "<li>Traces are sampled.</li>", '<p class="prose">One account.</p>',
                '<code>accounts-spray</code></div></td><td><span class="chip medium">Medium</span>', "Verified</span>",
                '<i class="medium"></i><div><code>accounts-spray</code><span class="sub">Opened · medium</span>',
                '<label for="tab-main">Med / High · 1</label><label for="tab-low">Low · 0</label>',
                "1 scan · ", "<span>20:30 – 21:30 JST</span>", "No open low-priority incident.", "Collection is off"):
            self.assertIn(text, html)
        self.assertEqual(html.count('<details class="scan" open>'), 1)
        self.body = self.body.replace("new, medium, verified", "recurring, high, verified").replace(
            "\n## Watchlist", "\n### storefront-timeouts — new, low, unverified\n\nTwo timeouts.\n\n## Watchlist")
        self.investigate_at("13:30")
        html = page.read_text()
        for text in ('<span class="chip high">High</span>', "Escalated · medium to high", "Low · 1</label>",
                     '<code>storefront-timeouts</code></div></td><td><span class="chip low">Low</span>', "2 scans · ",
                     '<li><span>11/28</span><span>20:30 – 21:30</span><span class="pill">Complete</span></li>',
                     '<div class="hbar"><span>storefront</span>', "View all 2</a>"):
            self.assertIn(text, html)

    def test_command_builds_the_page_and_an_empty_one_renders(self):
        output = self.cli("dashboard")
        self.assertEqual(output.strip(), str(dashboard.path(self.config)))
        html = dashboard.render(self.config, parse_utc("2026-11-28T12:00:00Z"))
        for text in ("No scan yet.", "No open medium or high incident.", "No report in this period.", "No gap.",
                     "Last scan <strong>never</strong>", "0% of the day reviewed so far"):
            self.assertIn(text, html)
        with patch("secwatch.cli.subprocess.run") as run:
            self.cli("dashboard", "--open")
        self.assertEqual(run.call_args.args[0], ["open", str(dashboard.path(self.config))])

    def test_unreviewed_time_shows_on_the_timeline_and_a_partial_scan_is_flagged(self):
        self.config = dataclasses.replace(self.config, max_window=2 * 3600)
        self.investigate_at("06:00")
        self.through = "2026-11-28T13:30:00Z"
        self.investigate_at("14:00")  # 06:00 to 12:00 is skipped, and the last half hour is not reviewed.
        html = dashboard.path(self.config).read_text()
        for text in ('<span class="badge warn">Scan incomplete</span>', "<b class=\"\">1</b>", "360 min not yet scanned",
                     '<div class="gaplabel" style="left:62.5%">360m · 15:00 – 21:00</div>', '<span class="seg gap" style="width:25.00%">',
                     '<div class="gaprow first">15:00 – 21:00<b>360 min</b></div>', '<span class="pill warn">Partial</span>',
                     '<span class="live warn">'):
            self.assertIn(text, html)

    def test_page_failure_never_fails_the_scan(self):
        with patch.object(dashboard, "render", side_effect=OSError("disk full")), redirect_stderr(io.StringIO()) as errors:
            self.investigate_at("12:30")
        self.assertEqual(len(self.published()), 1)
        self.assertIn("Dashboard not updated: disk full", errors.getvalue())
