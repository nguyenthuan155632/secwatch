"""Incident store: identity across reports, lifecycle, private identifiers, verdicts and Slack by change."""

import dataclasses
import io
import os
import sqlite3
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from secwatch import cli, gate, scanner, store
from secwatch.report import parse_utc, redact, split_private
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
        public, found = split_private("## Findings\n\nText.\n" + self.SECTION + "## Method state\n\nnone\n")
        self.assertEqual(public, "## Findings\n\nText.\n\n## Method state\n\nnone\n")
        self.assertEqual(len(found), 2)
        self.assertEqual(redact("mail a@example.com, b@example.com"), ("mail [removed], [removed]", ["2 × email address"]))
        self.assertEqual(redact("clean text"), ("clean text", []))
        self.assertEqual(redact("token xoxb-test-token-000000", ("xoxb-test-token-000000",))[1], [])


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
