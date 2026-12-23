"""Report contract: header, required sections, privacy gate and Slack preview format."""

import unittest

from secwatch.report import (NETWORK_KINDS, brief_findings, finding_headings, parse_utc, privacy_issue, read_header, slack_summary, thread_summary,
                             validate)
from secwatch.scanner import PLAYBOOK

HEADER = ("---\nwindow_start_utc: 2026-11-28T05:41:44Z\nwindow_end_utc: 2026-11-28T06:15:47Z\n"
          "reviewed_through_utc: {through}\nscan_status: {status}\n---\n\n")
SECTIONS = "## Summary\n\nQuiet.\n\n## Coverage\n\nAll areas.\n\n## Findings\n\nNone.\n"
START, END = parse_utc("2026-11-28T05:41:44Z"), parse_utc("2026-11-28T06:15:47Z")
REPORT = "tmp/security-investigation/reports/test.md"


class HeaderTest(unittest.TestCase):
    def test_unavailable_status_cannot_advance_the_checkpoint(self):
        with self.assertRaisesRegex(ValueError, "Scan status conflicts"):
            read_header(HEADER.format(through="2026-11-28T06:15:47Z", status="unavailable"))

    def test_window_must_match_the_assignment(self):
        report = HEADER.format(through="2026-11-28T06:15:47Z", status="complete") + SECTIONS
        with self.assertRaisesRegex(ValueError, "differs from the assigned window"):
            validate(report, START, parse_utc("2026-11-28T06:20:00Z"))

    def test_required_sections(self):
        complete = HEADER.format(through="2026-11-28T06:15:47Z", status="complete")
        with self.assertRaisesRegex(ValueError, "missing required sections: Coverage, Findings"):
            validate(complete + "## Summary\n\nQuiet.\n", START, END)
        partial = HEADER.format(through="2026-11-28T06:00:00Z", status="partial") + SECTIONS
        with self.assertRaisesRegex(ValueError, "missing required sections: Coverage issue"):
            validate(partial, START, END)
        body, through, status = validate(complete + SECTIONS, START, END)
        self.assertEqual((through, status), (END, "complete"))


class PrivacyTest(unittest.TestCase):
    def test_rejects_credentials_and_identifiers(self):
        for text, issue in (
            ("contact ops@example.com", "an email address"),
            ("token ghp_abcdefghijklmnop1234", "a credential token"),
            ("Authorization: Bearer abcdefghijklmnopqrstuvwx", "a bearer credential"),
            ("password=Sup3rSecretValue!", "a credential value"),
            ("user_id: 482913", "a raw user or account ID"),
        ):
            with self.subTest(text=text):
                self.assertEqual(privacy_issue(text), issue)

    def test_allows_security_prose(self):
        for text in ("password reset events rose", "token: unavailable", "session_id field missing",
                     "user ID values were withheld", "1,579,457 events at 2026-11-28 14:41:44 JST"):
            with self.subTest(text=text):
                self.assertIsNone(privacy_issue(text))


class SlackPreviewTest(unittest.TestCase):
    def test_slack_groups_related_summary_sentences_in_one_section(self):
        end = parse_utc("2026-11-28T06:35:18Z")
        body = ("## Summary\n\nNo new findings. Security signals were 0. "
                "The scan covered 1,579,457 events.\n")
        self.assertEqual(slack_summary(body, START, end, end, "complete", REPORT).split("\n\n"), [
            "*Production security scan complete*\n_2026-11-28 14:41:44 - 15:35:18 JST_",
            "*Findings*\nNo new findings. Security signals were 0. The scan covered 1,579,457 events.",
            f"*Report*\n`{REPORT}`",
        ])

    def findings(self, *headings):
        return ("## Summary\n\n- **core**: a sign-in from a cloud host.\n\n## Findings\n\n"
                + "".join(f"### {heading}\n\nEvidence.\n\n" for heading in headings) + "## Watchlist\n\nx\n")

    def test_only_low_or_unverified_findings_reach_slack_as_one_count_line(self):
        body = self.findings("edge-path-scan — recurring, low, verified", "core-cloud-signin — new, medium, unverified",
                             "logged-secrets — recurring, medium, verified (no new evidence)")
        message = slack_summary(body, START, END, END, "complete", REPORT)
        self.assertIn("*Findings*\nNo new verified medium or high finding. 3 lower-priority or unverified items are "
                      "in the report.", message)
        self.assertNotIn("cloud host", message)

    def test_a_verified_new_medium_or_any_high_keeps_the_summary_in_slack(self):
        for heading in ("core-takeover — new, medium, verified", "core-takeover — escalating, medium, verified",
                        "core-takeover — recurring, high, verified"):
            with self.subTest(heading=heading):
                body = self.findings("edge-path-scan — recurring, low, verified", heading)
                self.assertIn("cloud host", slack_summary(body, START, END, END, "complete", REPORT))

    def test_a_heading_without_a_severity_is_never_silenced(self):
        self.assertEqual(finding_headings(self.findings("Odd access to the admin API")),
                         (["Odd access to the admin API"], []))
        self.assertIn("cloud host", slack_summary(self.findings("Odd access"), START, END, END, "complete", REPORT))

    def test_an_incomplete_scan_always_shows_its_summary(self):
        body = self.findings("edge-path-scan — recurring, low, verified")
        self.assertIn("cloud host", slack_summary(body, START, END, START, "partial", REPORT))

    def test_slack_puts_highlighted_finding_bullets_before_coverage(self):
        end = parse_utc("2026-11-28T06:35:18Z")
        body = ("## Summary\n\n- **Checkout API** recorded authorization codes. Code usability is unknown.\n"
                "- **Identity** had a new verified access anomaly.\n\n"
                "Further investigation details.\n\n## Coverage issue\n\nThe identity audit query timed out.")
        message = slack_summary(body, START, end, end, "partial", REPORT)
        self.assertEqual(message.split("\n\n")[1:3], [
            "*Findings*\n• *Checkout API* recorded authorization codes. Code usability is unknown.\n"
            "• *Identity* had a new verified access anomaly.",
            "*Coverage*\nThe identity audit query timed out.",
        ])
        self.assertNotIn("Further investigation details", message)

    def test_unavailable_scan_reports_the_reason_and_suppresses_a_false_all_clear(self):
        body = "## Summary\n\nNo new or escalating findings.\n\n## Coverage issue\n\nDatadog log reads timed out."
        self.assertEqual(slack_summary(body, START, END, START, "unavailable", REPORT).split("\n\n"), [
            "*Production security scan unavailable*\n_2026-11-28 14:41:44 - 15:15:47 JST_",
            "*Coverage*\nDatadog log reads timed out.",
            "*Next scan*\nRetries this entire window.",
            f"*Report*\n`{REPORT}`",
        ])

    def test_partial_scan_keeps_verified_findings_and_distinguishes_the_retry_boundary(self):
        start, end = parse_utc("2026-11-28T14:30:00Z"), parse_utc("2026-11-28T15:04:00Z")
        through = parse_utc("2026-11-28T15:00:00Z")
        body = "## Summary\n\nOne verified access anomaly.\n\n## Coverage issue\n\nThe final log query timed out."
        message = slack_summary(body, start, end, through, "partial", REPORT)
        self.assertIn("2026-11-28 23:30:00 - 2026-11-29 00:04:00 JST", message)
        self.assertIn("One verified access anomaly.", message)
        self.assertIn("*Next scan*\nResumes at 2026-11-29 00:00:00 JST.", message)


class BriefFindingsTest(unittest.TestCase):
    LINES = "- **What:** {}\n- Next step: block it\n"

    def body(self, *headings, what="ten requests"):
        return "## Findings\n\n" + "".join(f"### {heading}\n\n{self.LINES.format(what)}\nEvidence.\n\n" for heading in headings)

    def test_only_new_or_escalating_verified_findings_are_listed_most_severe_first(self):
        text = brief_findings(self.body("a-low — new, low, verified", "b-high — escalating, high, verified", "c-item — recurring, high, verified",
                                        "d-item — new, high, unverified", "e-item — new, low, verified (closed)", "f-item — new"))
        self.assertEqual(text, "• `b-high` escalating, high\n    What: ten requests\n    Next step: block it\n"
                               "• `a-low` new, low\n    What: ten requests\n    Next step: block it")
        self.assertEqual(brief_findings("## Findings\n\nNone.\n"), "")

    def test_long_lines_and_long_lists_are_cut(self):
        text = brief_findings(self.body("a-low — new, low, verified", what="x" * 900))
        self.assertIn("x" * 240 + "…\n", text)
        body = "## Summary\n\n" + "word " * 400 + "\n\n" + self.body(*(f"item-{n:02} — new, medium, verified" for n in range(60)), what="y" * 200)
        message = slack_summary(body, START, END, END, "complete", REPORT)
        self.assertLess(len(message), 4000)
        self.assertIn("…(see the report for the rest)\n\n*Report*", message)

    def test_lines_as_the_playbook_writes_them_are_read(self):
        playbook = (PLAYBOOK / "playbook.md").read_text(encoding="utf-8")
        lines = playbook.split("directly under its heading, with these five lines")[1].split("```")[1].strip()
        text = brief_findings("## Findings\n\n### api-mapping — new, low, verified\n\n" + lines + "\n")
        self.assertEqual([line.split(":")[0].strip() for line in text.splitlines()[1:]], ["What", "Next step", "Who"])
        for kind in NETWORK_KINDS:
            self.assertIn(f"`{kind}`", playbook)

    def test_unavailable_scan_lists_nothing(self):
        body = self.body("a-low — new, low, verified") + "## Coverage issue\n\nTimed out.\n"
        self.assertNotIn("*New or escalating*", slack_summary(body, START, END, START, "unavailable", REPORT))


class AddressTest(unittest.TestCase):
    def test_only_addresses_of_the_indicators_are_kept(self):
        from secwatch.report import addresses, without_ips
        keep = addresses({"a": [("ip", "192.0.2.1"), ("ip", "2001:db8::1"), ("cidr", "198.51.100.0/24"), ("user-agent", "203.0.113.1")]})
        self.assertEqual(without_ips("192.0.2.1 2001:DB8:0::1 198.51.100.0/24 203.0.113.1 192.0.2.11", keep),
                         "192.0.2.1 2001:DB8:0::1 198.51.100.0/24 [IP in report] [IP in report]")

    def test_ipv6_addresses_are_replaced_and_clock_times_are_kept(self):
        from secwatch.report import without_ips
        text = "At 21:30:00 a client at 2001:db8::8a2e:370:7334 and one at 203.0.113.9 probed ::1 until 21:45:10."
        self.assertEqual(without_ips(text), "At 21:30:00 a client at [IP in report] and one at [IP in report] "
                                            "probed [IP in report] until 21:45:10.")

    def test_long_preview_section_is_cut(self):
        from secwatch.report import PREVIEW_LIMIT, section_preview
        body = "## Summary\n\n" + "\n".join(f"- finding {n} " + "x" * 80 for n in range(60)) + "\n"
        preview = section_preview(body, "Summary")
        self.assertLess(len(preview), PREVIEW_LIMIT + 40)
        self.assertTrue(preview.endswith("(see the report for the rest)"))

    def test_jwt_and_private_key_are_rejected(self):
        from secwatch.report import privacy_issue
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhYmMifQ.c2lnbmF0dXJlc2ln"
        self.assertEqual(privacy_issue(f"The header carried {jwt}"), "a credential token")
        self.assertEqual(privacy_issue("-----BEGIN RSA PRIVATE KEY-----"), "a private key")


class ThreadSummaryTest(unittest.TestCase):
    def test_missing_or_empty_section_gives_no_reply(self):
        self.assertEqual(thread_summary("## Summary\n\nQuiet.\n"), "")
        self.assertEqual(thread_summary("## Plain summary\n\n## Coverage\n\nx"), "")

    def test_only_the_plain_summary_section_is_used(self):
        body = "## Summary\n\nTechnical.\n\n## Plain summary\n\nAll quiet this hour.\n\n## Coverage\n\nDetails."
        self.assertEqual(thread_summary(body), "_Plain-English summary_\n\nAll quiet this hour.")

    def test_long_summary_is_cut_at_a_line_boundary(self):
        body = "## Plain summary\n\n" + "\n".join(f"- point {i} " + "x" * 80 for i in range(80))
        reply = thread_summary(body)
        self.assertLessEqual(len(reply), 4000)
        self.assertTrue(reply.endswith("…(see the report for the rest)"))


if __name__ == "__main__":
    unittest.main()
