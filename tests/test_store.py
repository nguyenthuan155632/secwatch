"""Incident store: identity across reports, lifecycle, indicators, verdicts and Slack by change."""

import dataclasses
import io
import os
import sqlite3
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from secwatch import cli, gate, scanner, store
from secwatch.report import parse_utc, redact, split_indicators
from tests.support import ScanTestCase

FINDING = "## Findings\n\n### {} — {}\n\nEvidence.\n\n## Watchlist\n\nDetails.\n"
HEAD = "## Time\n\nWindow.\n\n## Summary\n\nOne finding.\n\n## Coverage\n\nAll areas.\n\n"


class StoreTestCase(ScanTestCase):
    def scan(self, clock, *findings, extra="", day=28):
        """One scan whose report lists `findings`, each as (reference, heading status)."""
        self.body = HEAD + "## Findings\n\n" + "".join(
            f"### {reference} — {status}\n\nEvidence.\n\n" for reference, status in findings) + extra
        scanner.investigate(self.config, parse_utc(f"2026-11-{day}T{clock}:00Z"))

    def incident(self, reference):
        return {row[0]: row for row in store.incidents(self.config, True)}[reference]

    def changes(self):
        with sqlite3.connect(store.path(self.config)) as database:
            return database.execute("SELECT reference, change, detail FROM changes ORDER BY id").fetchall()


class SightingsTest(StoreTestCase):
    def test_headings_become_sightings_and_untrusted_text_is_dropped(self):
        body = ("## Findings\n\n### storefront-coupon-guessing — new, medium, verified\n\n"
                "### Accounts Sign-in Spray — recurring, low\n\n### old-item — recurring, low, unverified (no new evidence)\n\n"
                "### done-item — recurring, low, verified (closed)\n\n### \x1b[31mbad — new, high, verified\n\n"
                "### no severity here — new\n\n### routine counts\n\n## Watchlist\n\n### not-a-finding — new, high\n")
        self.assertEqual(list(store.sightings(body)), [
            ("storefront-coupon-guessing", "new", "medium", 1, ""),
            ("accounts-sign-in-spray", "recurring", "low", None, ""),
            ("old-item", "recurring", "low", 0, "quiet"),
            ("done-item", "recurring", "low", 1, "closed"),
            ("31mbad", "new", "high", 1, ""),
        ])

    def test_one_incident_keeps_its_identity_and_history_across_reports(self):
        self.scan("12:30", ("storefront-coupon-guessing", "new, low, unverified"))
        self.scan("13:30", ("storefront coupon guessing", "recurring, medium, verified"))
        self.scan("14:30", ("storefront-coupon-guessing", "recurring, medium, verified (no new evidence)"))
        reference, severity, verified, state, first, evidence, count, verdict = self.incident("storefront-coupon-guessing")
        self.assertEqual((severity, verified, state, count, verdict), ("medium", 1, "open", 3, ""))
        self.assertEqual((first, evidence), ("2026-11-28T12:30:00Z", "2026-11-28T13:30:00Z"))
        self.assertEqual(self.changes(), [("storefront-coupon-guessing", "opened", "low"),
                                          ("storefront-coupon-guessing", "escalated", "low to medium"),
                                          ("storefront-coupon-guessing", "verified", "medium")])

    def test_closed_incident_reopens_on_new_evidence_and_silent_one_expires(self):
        self.scan("12:30", ("image-worker-probe", "new, low, verified"), ("accounts-spray", "new, low, unverified"))
        self.scan("13:30", ("image-worker-probe", "recurring, low, verified (closed)"))
        self.assertEqual(self.incident("image-worker-probe")[3], "closed")
        self.scan("14:30", ("image-worker-probe", "new, low, verified"))
        self.assertEqual(self.incident("image-worker-probe")[3], "open")
        self.scan("15:30", ("image-worker-probe", "recurring, low, verified"), day=30)
        self.assertEqual(self.incident("accounts-spray")[3], "open")
        scanner.investigate(self.config, parse_utc("2026-12-05T12:31:00Z"))
        self.assertEqual(self.incident("accounts-spray")[3], "expired")
        self.assertIn(("image-worker-probe", "reopened", "low"), self.changes())

    def test_store_is_rebuilt_from_the_reports_and_a_report_is_ingested_once(self):
        self.scan("12:30", ("storefront-coupon-guessing", "new, medium, verified"))
        self.scan("13:30", ("storefront-coupon-guessing", "recurring, medium, verified"))
        self.assertEqual(store.sync(self.config), {})
        store.path(self.config).unlink()
        self.assertEqual(sorted(store.sync(self.config)), self.published())
        self.assertEqual(self.incident("storefront-coupon-guessing")[6], 2)
        self.assertEqual(os.stat(store.path(self.config)).st_mode & 0o777, 0o600)

    def test_scoped_scan_keeps_its_own_incidents(self):
        self.scan("12:30", ("storefront-coupon-guessing", "new, low, verified"))
        scoped = dataclasses.replace(self.config, services=("storefront*",))
        self.assertEqual(store.incidents(scoped, True), [])

    def test_store_failure_never_fails_the_scan(self):
        with patch.object(store, "sync", side_effect=sqlite3.OperationalError("disk I/O error")), \
                redirect_stderr(io.StringIO()) as errors:
            self.scan("12:30", ("storefront-coupon-guessing", "new, medium, verified"))
        self.assertEqual(len(self.published()), 1)
        self.assertIn("Incident store not updated: disk I/O error", errors.getvalue())
        self.assertEqual(self.slack.call_count, 1)


class PrivateIdentifiersTest(StoreTestCase):
    """The section under its earlier name, which drafts and stored reports may still use."""

    SECTION = ("\n## Private identifiers\n\n- storefront-coupon-guessing | storefront-user-id | 48213\n"
               "- `storefront-coupon-guessing` | core-account-id | `a1b2-c3`\n- free text user_id: 99999 and x@example.com\n"
               "- storefront-coupon-guessing | Bad System | 1\n")

    def test_section_is_taken_out_before_publication_and_kept_for_the_operator(self):
        self.scan("12:30", ("storefront-coupon-guessing", "new, medium, verified"), extra=self.SECTION)
        report = (self.reports / self.published()[0]).read_text()
        for private in ("Private identifiers", "48213", "a1b2-c3", "99999", "example.com"):
            self.assertNotIn(private, report + self.slack_text())
        self.assertNotIn("*Privacy*", self.slack_text())
        found = store.resolve(self.config, "coupon")
        self.assertEqual([row[:2] for row in found["subjects"]],
                         [("core-account-id", "a1b2-c3"), ("storefront-user-id", "48213")])
        self.scan("13:30", ("storefront-coupon-guessing", "recurring, medium, verified"), extra=self.SECTION)
        subject = store.resolve(self.config, "storefront-coupon-guessing")["subjects"][0]
        self.assertEqual(subject[2:], (self.published()[0], self.published()[1]))
        self.assertNotIn("48213", (self.config.workspace / "previous-report.md").read_text())

    def test_split_and_redact(self):
        public, found, dropped = split_indicators("## Findings\n\nText.\n" + self.SECTION + "## Method state\n\nnone\n")
        self.assertEqual(public, "## Findings\n\nText.\n\n## Method state\n\nnone\n")
        self.assertEqual((len(found), dropped), (2, 2))
        self.assertEqual(redact("mail a@example.com, b@example.com"), ("mail [removed], [removed]", ["2 × email address"]))
        self.assertEqual(redact("clean text"), ("clean text", []))
        self.assertEqual(redact("token xoxb-test-token-000000", ("xoxb-test-token-000000",))[1], [])


class IndicatorsTest(StoreTestCase):
    AGENT = "ExampleClient/1.0 (X11; Linux) a|b <i>"
    SECTION = ("\n## Indicators\n\n- api-mapping | ip | 192.0.2.20\n- api-mapping | ip | `192.0.2.10`\n"
               "- api-mapping | ip | 2001:DB8:0::1\n- api-mapping | cidr | 198.51.100.7/24\n"
               f"- api-mapping | user-agent | {AGENT}\n- api-mapping | domain | X1.Callback.Example.\n"
               "- api-mapping | storefront-user-id | 48213\n")

    def show(self, *argv):
        with patch("secwatch.cli.settings.load", return_value=self.config), redirect_stdout(io.StringIO()) as output:
            cli.main(list(argv))
        return output.getvalue()

    def test_each_kind_is_checked_and_kept_in_one_form(self):
        _, found, dropped = split_indicators(self.SECTION + "- api-mapping | ip | 192.0.2.20\n")
        self.assertEqual([entry[1:] for entry in found], [
            ("ip", "192.0.2.20"), ("ip", "192.0.2.10"), ("ip", "2001:db8::1"), ("cidr", "198.51.100.0/24"),
            ("user-agent", self.AGENT), ("domain", "x1.callback.example"), ("storefront-user-id", "48213")])
        self.assertEqual(dropped, 0)
        bad = ("ip | 192.0.2.999", "ip | 192.0.2.0/24", "cidr | storefront", "domain | not a host", "domain | http://a.example/x",
               "user-agent | esc\x1b[31m", "user-agent | " + "x" * 1001, "core-account-id | a@example.com",
               "core-account-id | ghp_abcdefghijklmnop1234", "core-account-id | has space")
        self.assertEqual(split_indicators("## Indicators\n" + "".join(f"- api-mapping | {line}\n" for line in bad)), ("\n", [], len(bad)))
        found = split_indicators("## Indicators\n- api-mapping | user-agent | bot (ops@example.com) password=Sup3rSecretValue!\n")[1]
        self.assertEqual(found, [("api-mapping", "user-agent", "bot ([removed]) [removed]")])
        many = "## Indicators\n" + "".join(f"- api-mapping | ip | 192.0.2.{number}\n" for number in range(60))
        self.assertEqual([len(split_indicators(many)[1]), split_indicators(many)[2]], [50, 10])

    def test_default_level_keeps_them_in_the_store_only_and_shows_them_locally(self):
        self.scan("12:30", ("api-mapping", "new, low, verified"), extra=self.SECTION)
        report = (self.reports / self.published()[0]).read_text()
        for value in ("## Indicators", "192.0.2.20", "2001:db8::1", "198.51.100", "ExampleClient", "callback.example", "48213"):
            self.assertNotIn(value, report + self.slack_text())
        self.assertRegex(self.show("resolve", "api-mapping"), r"(?s)Indicators\n.*cidr +198\.51\.100\.0/24.* ip +192\.0\.2\.20 ")
        self.assertIn("    ip 192.0.2.20, 192.0.2.10, 2001:db8::1 · cidr 198.51.100.0/24 · ", self.show("incidents"))
        self.assertRegex(self.show("show"), r"(?s)Indicators \(from the local store\)\n  api-mapping\n.*    ip +192\.0\.2\.20\n")
        page = (self.config.scope_dir / "dashboard.html").read_text()
        self.assertIn("<div>ip <code>192.0.2.20</code></div>", page)
        self.assertIn("a|b &lt;i&gt;</code>", page)
        self.assertNotIn("<i>", page)

    def test_report_level_publishes_the_accepted_lines_and_a_new_store_reads_them_back(self):
        self.config = dataclasses.replace(self.config, indicators="report")
        self.scan("12:30", ("api-mapping", "new, low, verified"), extra=self.SECTION + "- free text x@example.com\n")
        report = (self.reports / self.published()[0]).read_text()
        self.assertTrue(report.endswith("- api-mapping | storefront-user-id | 48213\n"))
        self.assertIn("\n## Indicators\n\n- api-mapping | ip | 192.0.2.20\n", report)
        self.assertNotIn("free text", report)
        self.assertNotIn("192.0.2", self.slack_text())
        known = store.indicators(self.config)
        store.path(self.config).unlink()
        store.sync(self.config)
        self.assertEqual(store.indicators(self.config), known)
        self.assertEqual(len(known["api-mapping"]), 7)

    def test_slack_level_names_a_few_values_and_the_other_levels_none(self):
        finding = ("## Findings\n\n### api-mapping — new, low, verified\n\n- **Who:** anonymous client, 5 addresses\n"
                   "- **What:** 1,204 schema queries from 192.0.2.14 and 203.0.113.99, 12:01 to 12:20 UTC\n- **Next step:** block the client at the WAF\n")
        values = ("\n## Indicators\n\n" + "".join(f"- api-mapping | ip | 192.0.2.{last}\n" for last in range(10, 15))
                  + "- api-mapping | user-agent | Mozilla/5.0 Chrome/120.0.0.0 (ops@example.com)\n- api-mapping | storefront-user-id | 48213\n"
                  "- api-mapping | domain | x1.callback.example\n")
        plain = "\n## Plain summary\n\nA client at 192.0.2.10 and 203.0.113.99 mapped the API.\n"
        texts = {}
        for clock, level in (("12:30", "store"), ("13:30", "report"), ("14:30", "slack")):
            self.config = dataclasses.replace(self.config, indicators=level)
            self.body = HEAD + finding + plain + values
            self.slack.reset_mock()
            self.investigate_at(clock)
            texts[level] = [self.slack_text(call) for call in self.slack.call_args_list]
        for level in ("store", "report"):
            main, thread = texts[level]
            self.assertIn("*New or escalating*\n• `api-mapping` new, low\n    What: 1,204 schema queries from [IP in report] and "
                          "[IP in report], 12:01 to 12:20 UTC\n    Next step: block the client at the WAF\n"
                          "    Who: anonymous client, 5 addresses\n\n*Report*", main)
            self.assertIn("A client at [IP in report] and [IP in report] mapped", thread)
            for value in ("192.0.2", "48213", "Chrome", "callback.example"):
                self.assertNotIn(value, main + thread)
        main, thread = texts["slack"]
        self.assertIn("from 192.0.2.14 and [IP in report], 12:01", main)
        self.assertIn("    Who: anonymous client, 5 addresses · 192.0.2.10, 192.0.2.11, 192.0.2.12 +2 more · storefront-user-id 48213 · "
                      "agent `Mozilla/5.0 Chrome/120.0.0.0 ([removed])` · `x1.callback.example`\n", main)
        self.assertIn("A client at 192.0.2.10 and [IP in report] mapped", thread)
        self.assertNotIn("example.com", main + thread)
        self.assertIn("192.0.2.12 +2 more", self.show("show"))

    def test_database_of_an_earlier_release_keeps_its_rows(self):
        store.path(self.config).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(store.path(self.config)) as database:
            database.execute("CREATE TABLE subjects (scope TEXT NOT NULL, reference TEXT NOT NULL, system TEXT NOT NULL, value TEXT "
                             "NOT NULL, first_report TEXT NOT NULL, last_report TEXT NOT NULL, PRIMARY KEY (scope, reference, system, value))")
            database.execute("INSERT INTO subjects VALUES ('', 'api-mapping', 'storefront-user-id', '48213', 'a.md', 'a.md')")
        self.scan("12:30", ("api-mapping", "new, low, verified"), extra=self.SECTION)
        self.assertEqual(len(store.indicators(self.config)["api-mapping"]), 7)


class KnownIndicatorsTest(StoreTestCase):
    def lines(self, reference, *values):
        return "\n## Indicators\n\n" + "".join(f"- {reference} | {kind} | {value}\n" for kind, value in values)

    def staged(self):
        path = self.config.workspace / gate.KNOWN
        return path.read_text() if path.exists() else None

    def test_next_scan_gets_the_indicators_as_a_protected_input(self):
        self.scan("12:30", ("api-mapping", "new, low, verified"),
                  extra=self.lines("api-mapping", ("user-agent", "ExampleClient/1.0"), ("ip", "192.0.2.20"), ("ip", "192.0.2.10")))
        self.assertIsNone(self.staged())
        self.assertIn("\nknown_indicators: none\n", self.agent.call_args.args[0][-1])
        self.scan("13:30", ("api-mapping", "recurring, low, verified"))
        self.assertIn("\nknown_indicators: known-indicators.md\n", self.agent.call_args.args[0][-1])
        self.assertEqual(self.staged(), (
            "# Known indicators\n\n## Items\n\nreference | severity | state | operator verdict | last evidence (UTC) | recorded by\n\n"
            "- `api-mapping` | low | open | none | 2026-11-28T12:30:00Z | this scan\n\n"
            "## Indicators\n\nreference | kind | value\n\n- `api-mapping` | ip | 192.0.2.20\n- `api-mapping` | ip | 192.0.2.10\n"
            "- `api-mapping` | user-agent | ExampleClient/1.0\n"))
        self.assertIn(f"Write({gate.KNOWN})", gate.permissions(set(), set(), "/home")["deny"])
        self.config = dataclasses.replace(self.config, recheck_days=0)
        self.scan("14:30")
        self.assertIsNone(self.staged())

    def test_state_verdict_and_age_decide_what_is_rechecked(self):
        names = ("open-item", "benign-item", "closed-item", "attack-item")
        self.scan("12:30", *((name, "new, low, verified") for name in names),
                  extra="".join(self.lines(name, ("ip", f"192.0.2.{number}")) for number, name in enumerate(names, 1)))
        now = parse_utc("2026-11-28T13:00:00Z")
        store.triage(self.config, "benign-item", "benign", "", now)
        store.triage(self.config, "attack-item", "attack", "", now)
        self.scan("13:30", ("closed-item", "recurring, low, verified (closed)"), ("attack-item", "recurring, low, verified (closed)"))
        known = lambda clock: store.known_indicators(self.config, parse_utc(clock))[0]
        text = known("2026-11-28T14:30:00Z")
        self.assertEqual([name for name in names if name in text], ["open-item", "attack-item"])
        self.assertLess(text.index("attack-item"), text.index("open-item"))
        self.scan("12:30", day=30)
        scanner.investigate(self.config, parse_utc("2026-12-08T12:30:00Z"))
        self.assertEqual(self.incident("open-item")[3], "expired")
        self.assertIn("`open-item` | low | expired", known("2026-12-08T13:30:00Z"))
        self.assertEqual(known("2026-12-29T12:30:00Z"), "")

    def test_scoped_scan_also_gets_the_full_scan_items(self):
        self.scan("12:30", ("api-mapping", "new, low, verified"), ("known-tester", "new, low, verified"),
                  extra=self.lines("api-mapping", ("ip", "192.0.2.20")) + self.lines("known-tester", ("ip", "192.0.2.30")))
        full, self.config = self.config, dataclasses.replace(self.config, services=("storefront*",))
        text = store.known_indicators(self.config, parse_utc("2026-11-28T13:30:00Z"))[0]
        self.assertIn("- `api-mapping` | low | open | none | 2026-11-28T12:30:00Z | full scan\n", text)
        store.triage(full, "known-tester", "benign", "", parse_utc("2026-11-28T13:00:00Z"))
        self.assertNotIn("known-tester", store.known_indicators(self.config, parse_utc("2026-11-28T13:30:00Z"))[0])
        store.keep_subjects(self.config, "a.md", [("scoped-only", "ip", "192.0.2.40")])
        self.assertNotIn("scoped-only", store.known_indicators(full, parse_utc("2026-11-28T13:30:00Z"))[0])

    def test_values_are_capped_and_the_rest_is_counted(self):
        self.scan("12:30", *((f"pool-{number:02}", "new, low, verified") for number in range(20)),
                  extra="".join(self.lines(f"pool-{number:02}", *(("ip", f"198.51.100.{last}") for last in range(30))) for number in range(20)))
        text, left = store.known_indicators(self.config, parse_utc("2026-11-28T13:30:00Z"))
        self.assertEqual((text.count("| ip |"), left), (300, 300))

    def test_unreadable_store_leaves_the_scan_without_them(self):
        with patch.object(store, "known_indicators", side_effect=sqlite3.OperationalError("locked")), redirect_stderr(io.StringIO()):
            self.scan("12:30")
        self.assertEqual(len(self.published()), 1)


class SlackByChangeTest(StoreTestCase):
    def setUp(self):
        super().setUp()
        self.config = dataclasses.replace(self.config, slack_mode="changes")

    def test_quiet_scans_post_nothing_and_changes_do(self):
        self.scan("12:30", ("accounts-spray", "new, low, unverified"))
        self.assertEqual(self.slack.call_count, 1)  # The first scan is the heartbeat.
        with redirect_stdout(io.StringIO()) as output:
            self.scan("13:30", ("accounts-spray", "recurring, low, unverified"))
        self.assertEqual(self.slack.call_count, 1)
        self.assertIn("Slack not posted: no incident changed", output.getvalue())
        self.scan("14:30", ("accounts-spray", "escalating, medium, verified"))
        self.assertEqual(self.slack.call_count, 2)
        self.assertIn("*Incident changes*\n• `accounts-spray` escalated (low to medium)\n• `accounts-spray` verified (medium)",
                      self.slack_text())
        self.scan("15:30", ("accounts-spray", "recurring, medium, verified"))
        self.assertEqual(self.slack.call_count, 2)

    def test_low_alert_severity_posts_a_verified_low_change(self):
        self.scan("12:30")
        self.scan("13:30", ("accounts-spray", "new, low, verified"))
        self.assertEqual(self.slack.call_count, 1)
        self.config = dataclasses.replace(self.config, alert_severity="low")
        self.scan("14:30", ("storefront-probe", "new, low, unverified"))
        self.assertEqual(self.slack.call_count, 1)
        self.scan("15:30", ("image-worker-probe", "new, low, verified"))
        self.assertEqual(self.slack.call_count, 2)
        self.assertIn("• `image-worker-probe` opened (low)", self.slack_text())

    def test_benign_reference_is_not_listed_as_new(self):
        self.config = dataclasses.replace(self.config, slack_mode="every-scan")
        self.scan("12:30", ("accounts-spray", "new, medium, verified"))
        self.assertIn("*New or escalating*\n• `accounts-spray` new, medium", self.slack_text())
        store.triage(self.config, "accounts-spray", "benign", "", parse_utc("2026-11-28T13:00:00Z"))
        self.scan("13:30", ("accounts-spray", "new, medium, verified"))
        self.assertNotIn("*New or escalating*", self.slack_text())
        self.scan("14:30", ("accounts-spray", "escalating, high, verified"))
        self.assertIn("• `accounts-spray` escalating, high", self.slack_text())

    def test_partial_scan_gate_warning_and_heartbeat_still_post(self):
        self.scan("12:30")
        self.through = "2026-11-28T13:00:00Z"
        self.scan("13:30")
        self.assertEqual(self.slack.call_count, 2)
        self.through = None
        self.scan("14:30")
        self.assertEqual(self.slack.call_count, 2)
        marker = self.config.scope_dir / "last-slack"
        os.utime(marker, (marker.stat().st_mtime - 25 * 3600,) * 2)
        self.scan("15:30")
        self.assertEqual(self.slack.call_count, 3)

    def test_every_scan_mode_is_unchanged_and_lists_changes(self):
        self.config = dataclasses.replace(self.config, slack_mode="every-scan")
        self.scan("12:30", ("accounts-spray", "new, high, verified"))
        self.scan("13:30", ("accounts-spray", "recurring, high, verified"))
        self.assertEqual(self.slack.call_count, 2)
        self.assertNotIn("*Incident changes*", self.slack_text())
        self.assertIn("• `accounts-spray` opened (high)", self.slack_text(self.slack.call_args_list[0]))


class VerdictTest(StoreTestCase):
    def cli(self, *argv):
        with patch("secwatch.cli.settings.load", return_value=self.config), redirect_stdout(io.StringIO()) as output:
            cli.main(list(argv))
        return output.getvalue()

    def test_benign_verdict_closes_quiets_and_reaches_the_agent(self):
        self.config = dataclasses.replace(self.config, slack_mode="changes")
        self.scan("12:30", ("accounts-spray", "new, medium, verified"))
        self.assertIn("Recorded `benign` for accounts-spray.", self.cli("triage", "spray", "benign", "--note", "load  test\nby QA"))
        self.assertEqual(self.incident("accounts-spray")[3::4], ("closed", "benign"))
        self.scan("13:30", ("accounts-spray", "new, medium, verified"))
        self.assertEqual(self.slack.call_count, 1)  # Reopened, but the operator called it benign.
        self.assertIn("\noperator_verdicts: operator-verdicts.md\n", self.agent.call_args.args[0][-1])
        verdicts = (self.config.workspace / gate.VERDICTS).read_text()
        self.assertRegex(verdicts, r"- `accounts-spray` \| benign \| \d{4}-\d\d-\d\dT[\d:]+Z \| load test by QA\n")
        self.scan("14:30", ("accounts-spray", "escalating, high, verified"))
        self.assertEqual(self.slack.call_count, 2)
        self.assertIn(f"Write({gate.VERDICTS})", gate.permissions(set(), set(), "/home")["deny"])

    def test_first_scan_has_no_verdict_file(self):
        self.scan("12:30")
        self.assertIn("\noperator_verdicts: none\n", self.agent.call_args.args[0][-1])
        self.assertFalse((self.config.workspace / gate.VERDICTS).exists())

    def test_incidents_and_resolve_commands(self):
        self.assertIn("No open incidents", self.cli("incidents"))
        self.scan("12:30", ("accounts-spray", "new, medium, verified"), ("accounts-reset-burst", "new, low, unverified"),
                  extra="\n## Private identifiers\n\n- accounts-spray | accounts-user-id | 48213\n")
        listing = self.cli("incidents")
        self.assertRegex(listing, r"accounts-spray +medium +verified +open")
        self.assertLess(listing.index("accounts-spray"), listing.index("accounts-reset-burst"))
        self.cli("triage", "accounts-spray", "attack")
        shown = self.cli("resolve", "accounts-spray")
        self.assertIn("accounts-spray: medium (peak medium), verified, open", shown)
        self.assertRegex(shown, r"accounts-user-id +48213")
        self.assertIn("verdict attack", shown)
        for argv, reason in ((["resolve", "accounts"], "matches 2 incidents"), (["resolve", "nothing-here"], "No incident matches")):
            with self.assertRaisesRegex(SystemExit, reason):
                self.cli(*argv)
        for argv in (["triage", "accounts-spray"], ["resolve"], ["scan", "--all"], ["incidents", "--note", "x"]):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                self.cli(*argv)
