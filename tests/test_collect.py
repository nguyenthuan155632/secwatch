"""Collection through the gate, baselines, new values, correlation rules, backfill and evals."""

import dataclasses
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from unittest.mock import patch

from secwatch import cli, collect, detect, evals, gate, scanner, store
from secwatch.report import parse_utc
from tests.support import ScanTestCase, claude_stream, tsv

QUERY = {"id": "logs-by-service-status", "filter": "env:production", "keys": ["service", "status"],
         "extra_columns": [], "kind": "level", "min": 20}
T0 = int(parse_utc("2026-11-02T00:00:00Z").timestamp())  # A Monday.


def flat(level, buckets, key=("storefront", "error")):
    return list(buckets), {json.dumps(list(key)): {bucket: level for bucket in buckets}}


class PlanAndHarvestTest(ScanTestCase):
    def test_plan_covers_whole_buckets_in_chunks_and_resumes_where_data_ends(self):
        start, end = parse_utc("2026-11-28T12:03:00Z"), parse_utc("2026-11-28T13:02:00Z")
        calls = collect.plan([QUERY], {}, start, end)
        self.assertEqual([(call[3]["from"][11:16], call[3]["to"][11:16]) for call in calls],
                         [("12:05", "12:15"), ("12:15", "12:30"), ("12:30", "12:45"), ("12:45", "13:00")])
        self.assertIn('GROUP BY FLOOR(EXTRACT(EPOCH FROM timestamp) / 300) * 300, service, status', calls[0][3]["sql_query"])
        resumed = collect.plan([QUERY], {QUERY["id"]: calls[1][2]}, start, end)
        self.assertEqual(len(resumed), 2)
        old = collect.plan([QUERY], {QUERY["id"]: calls[0][1] - 86400}, start, end)
        self.assertEqual(len(old), collect.MAX_BACKLOG // collect.CHUNK)

    def test_only_whole_results_of_planned_calls_are_kept(self):
        calls = collect.plan([QUERY], {}, parse_utc("2026-11-28T12:00:00Z"), parse_utc("2026-11-28T13:00:00Z"))
        begin = calls[0][1]
        good = tsv([(begin, "storefront", "error", 7), (begin + 300, "\x1b[31mweb|x", "", 3)], calls[0][3]["sql_query"])
        changed = {**calls[1][3], "filter": "env:production service:storefront"}
        stream = claude_stream(
            ("mcp__datadog__analyze_datadog_logs", {**calls[0][3], "telemetry": {"intent": "x"}}, False),
            ("mcp__datadog__analyze_datadog_logs", changed, False),
            ("mcp__datadog__analyze_datadog_logs", calls[2][3], False),
            ("mcp__datadog__analyze_datadog_logs", calls[3][3], True),
            contents=[good, good, tsv([(calls[2][1], "a", "b", 1)] * 3, calls[2][3]["sql_query"], shown=2), good])
        rows, chunks, missing = collect.harvest(stream, gate.Claude, calls, [QUERY])
        self.assertEqual(chunks, [(QUERY["id"], begin, begin + 900)])
        self.assertEqual(missing, 3)
        self.assertEqual(rows, [(QUERY["id"], begin, '["storefront", "error"]', 7),
                                (QUERY["id"], begin + 300, '["?[31mweb?x", "(none)"]', 3)])
        outside = tsv([(begin + 3600, "storefront", "error", 7)], calls[0][3]["sql_query"])
        stream = claude_stream(("mcp__datadog__analyze_datadog_logs", calls[0][3], False), contents=[outside])
        self.assertEqual(collect.harvest(stream, gate.Claude, calls, [QUERY])[1], [])

    def test_pack_is_validated(self):
        path = self.root / "pack.json"
        self.assertEqual(len(collect.load(scanner.PLAYBOOK / "query-pack.json")), 3)
        for entry, reason in (({"id": "x"}, "unique id"), ({"id": "abc", "filter": "*", "keys": ["a; drop"]}, "column names"),
                              ({"id": "abc", "filter": "*", "keys": ["a"], "sql": "x"}, "accepts only"),
                              ({"id": "abc", "filter": "*", "keys": ["a"], "kind": "other"}, "level or novel")):
            path.write_text(json.dumps([entry]))
            with self.assertRaisesRegex(ValueError, reason):
                collect.load(path)


class DetectTest(ScanTestCase):
    def test_spike_needs_history_and_both_tests(self):
        buckets = range(T0, T0 + 8 * 3600, 300)
        series = flat(100, buckets)
        key, now = next(iter(series[1])), T0 + 8 * 3600 - 600
        series[1][key][now] = series[1][key][now + 300] = 900
        leads = detect.level_leads(QUERY, *series, now - 3000, now + 600, {})
        self.assertEqual(leads, [("spike", QUERY["id"], key, now, now + 300, 900, 100, 80.0)])
        self.assertEqual(detect.level_leads(QUERY, *series, T0, T0 + 7200, {}), [])  # No history yet: no lead.
        series[1][key][now] = series[1][key][now + 300] = 115
        self.assertEqual(detect.level_leads(QUERY, *series, now - 3000, now + 600, {}), [])
        quiet = flat(1, buckets)
        quiet[1][key][now] = 15
        self.assertEqual(detect.level_leads(QUERY, *quiet, now - 3000, now + 600, {}), [])  # Below the query minimum.

    def test_flagged_buckets_stay_out_of_the_baseline(self):
        buckets = list(range(T0, T0 + 12 * 3600, 300))
        series = flat(100, buckets)
        key = next(iter(series[1]))
        attack = buckets[12:96]
        for bucket in attack:
            series[1][key][bucket] = 900
        now = buckets[-1]
        series[1][key][now] = 900
        self.assertEqual(detect.level_leads(QUERY, *series, now, now + 300, {}), [])  # The attack became the baseline.
        leads = detect.level_leads(QUERY, *series, now, now + 300, {key: set(attack)})
        self.assertEqual([lead[0] for lead in leads], ["spike"])

    def test_sustained_shift_without_a_spike(self):
        buckets = list(range(T0, T0 + 10 * 3600, 300))
        varied = {bucket: 80 + (index * 37) % 60 for index, bucket in enumerate(buckets)}
        window = buckets[-12:]
        varied.update({bucket: 230 for bucket in window})
        key = json.dumps(["storefront", "error"])
        leads = detect.level_leads(QUERY, buckets, {key: varied}, window[0], window[-1] + 300, {})
        self.assertEqual([(lead[0], lead[5]) for lead in leads], [("sustained", 230)])

    def test_new_value_after_a_week_of_history(self):
        query = {**QUERY, "kind": "novel"}
        buckets = list(range(T0, T0 + 8 * 86400, 300))
        old, new = json.dumps(["storefront", "nginx"]), json.dumps(["storefront", "unknown-agent"])
        begin = buckets[-12]
        values = {old: {bucket: 5 for bucket in buckets}, new: {bucket: 10 for bucket in buckets[-6:]}}
        self.assertEqual(detect.novel_leads(query, buckets, values, begin, buckets[-1] + 300),
                         [("novel", query["id"], new, buckets[-6], buckets[-1], 60, 0, 60.0)])
        self.assertEqual(detect.novel_leads(query, buckets[-600:], values, begin, buckets[-1] + 300), [])

    def test_rules_count_distinct_and_sequence(self):
        path = self.root / "rules.json"
        queries = [{**QUERY, "id": "auth", "keys": ["account", "outcome", "service"]}]
        path.write_text(json.dumps([
            {"id": "many-failures", "type": "event_count", "metric": "auth", "where": {"outcome": ["denied"]},
             "group_by": ["account"], "timespan_minutes": 30, "gte": 50, "generate": False},
            {"id": "success", "type": "event_count", "metric": "auth", "where": {"outcome": ["accepted"]},
             "group_by": ["account"], "timespan_minutes": 5, "gte": 1, "generate": False},
            {"id": "failures-then-success", "type": "temporal_ordered", "rules": ["many-failures", "success"],
             "timespan_minutes": 60},
            {"id": "many-services", "type": "value_count", "metric": "auth", "distinct": "service",
             "group_by": ["account"], "timespan_minutes": 30, "gte": 3}]))
        rules = detect.load_rules(path, queries)
        buckets = list(range(T0, T0 + 7200, 300))
        begin = buckets[12]
        values = {json.dumps(["a1", "denied", "accounts"]): {bucket: 20 for bucket in buckets[13:16]},
                  json.dumps(["a1", "accepted", "accounts"]): {buckets[18]: 1},
                  json.dumps(["a2", "accepted", "accounts"]): {buckets[14]: 1},
                  json.dumps(["a3", "denied", "accounts"]): {buckets[13]: 2},
                  json.dumps(["a3", "denied", "storefront"]): {buckets[14]: 2},
                  json.dumps(["a3", "denied", "image-worker"]): {buckets[15]: 2}}
        leads = detect.rule_leads(rules, queries, lambda name, low, high: (buckets, values), begin, buckets[-1] + 300)
        self.assertEqual([(lead[1], lead[2], lead[3], lead[4]) for lead in leads],
                         [("failures-then-success", '["a1"]', buckets[15], buckets[18]),
                          ("many-services", '["a3"]', buckets[15], buckets[18])])
        for rule, reason in (({"id": "abc", "type": "event_count", "metric": "nope", "timespan_minutes": 5, "gte": 1}, "query pack"),
                             ({"id": "abc", "type": "value_count", "metric": "auth", "timespan_minutes": 5, "gte": 1}, "distinct"),
                             ({"id": "abc", "type": "event_count", "metric": "auth", "timespan_minutes": 7, "gte": 1}, "multiple of 5"),
                             ({"id": "abc", "type": "temporal_ordered", "rules": ["x", "y"], "timespan_minutes": 5}, "defined before")):
            path.write_text(json.dumps([rule]))
            with self.assertRaisesRegex(ValueError, reason):
                detect.load_rules(path, queries)


class CollectingScanTest(ScanTestCase):
    def setUp(self):
        super().setUp()
        self.config = dataclasses.replace(self.config, collect=True)
        site = self.config.playbook_overrides
        site.mkdir()
        (site / "query-pack.json").write_text(json.dumps([QUERY]))
        self.counts = lambda arguments, bucket: {("storefront", "error"): 100, ("accounts", "info"): 5000}

    def hours(self, first, last, day=28):
        for hour in range(first, last + 1):
            scanner.investigate(self.config, parse_utc(f"2026-11-{day}T{hour:02d}:30:00Z"))

    def test_history_builds_silently_then_a_spike_reaches_the_agent_as_a_lead(self):
        with redirect_stdout(io.StringIO()) as output:
            self.hours(6, 11)
        self.assertIsNone(self.leads_seen)
        self.assertIn("\nleads: none\n", self.agent.call_args.args[0][-1])
        self.assertIn("Collected 4 of 4 planned queries, 24 counts", output.getvalue())
        spike = int(parse_utc("2026-11-28T12:10:00Z").timestamp())
        self.counts = lambda arguments, bucket: {("storefront", "error"): 900 if bucket == spike else 100,
                                                 ("accounts", "info"): 5000}
        self.hours(12, 12)
        self.assertIn("\nleads: leads.md\n", self.agent.call_args.args[0][-1])
        self.assertRegex(self.leads_seen, r"- L1 \| spike \| `logs-by-service-status` \| storefront / error \| "
                         r"2026-11-28T12:10:00Z to 2026-11-28T12:15:00Z \| observed 900 \| usual 100 \| score 80\n")
        self.assertNotIn("accounts", self.leads_seen)
        self.assertIn(f"Write({gate.LEADS})", gate.permissions(set(), set(), "/home")["deny"])
        with patch("secwatch.cli.settings.load", return_value=self.config), redirect_stdout(io.StringIO()) as listing:
            cli.main(["leads", "--days", "36500"])  # The fixture has a fixed date.
        self.assertRegex(listing.getvalue(), r"L1 +spike +logs-by-service-status .* 900 +100 +80  storefront / error")
        self.counts = lambda arguments, bucket: {("storefront", "error"): 100, ("accounts", "info"): 5000}
        self.hours(13, 13)
        self.assertIsNone(self.leads_seen)

    def test_collection_failure_or_gate_violation_never_stops_the_scan(self):
        for broken in (lambda calls: "not a stream", None):
            with self.subTest(broken=broken):
                answer = broken or (lambda calls: json.dumps({"type": "tool_call", "subtype": "completed", "tool_call": {
                    "shellToolCall": {"args": {"command": "id"}, "result": {"success": {}}}}}))
                with patch.object(self, "collection", side_effect=answer), redirect_stderr(io.StringIO()) as errors, \
                        redirect_stdout(io.StringIO()) as output:
                    self.hours(6 if broken else 7, 6 if broken else 7)
                self.assertIn("did not come back whole" if broken else "Collection skipped: Agent used tools outside",
                              output.getvalue() + errors.getvalue())
        self.assertEqual(len(self.published()), 2)
        self.assertEqual(store.collected_through(self.config, {QUERY["id"]}), {})

    def test_collection_is_off_by_default(self):
        self.config = dataclasses.replace(self.config, collect=False)
        self.hours(6, 6)
        self.assertEqual(self.agent.call_count, 3)  # Two preflight calls and the scan.


class BackfillTest(ScanTestCase):
    def setUp(self):
        super().setUp()
        self.config = dataclasses.replace(self.config, max_window=2 * 3600)

    def run_cli(self, *argv):
        now = parse_utc("2026-11-28T20:05:00Z")
        with patch("secwatch.cli.settings.load", return_value=self.config), patch("secwatch.cli.datetime") as clock, \
                patch("secwatch.scanner.datetime") as scan_clock, redirect_stdout(io.StringIO()) as output:
            clock.now.return_value = scan_clock.now.return_value = now
            clock.strptime = datetime.strptime
            cli.main(list(argv))
        return output.getvalue()

    def test_skipped_time_is_listed_and_reviewed_without_moving_the_checkpoint(self):
        self.investigate_at("12:30")
        self.investigate_at("20:00")  # Six hours unattended: 12:30 to 18:00 is skipped.
        self.assertIn("`secwatch scan --backfill` reviews it.", self.slack_text())
        self.assertIn("2026-11-28 21:30:00 - 2026-11-29 03:00:00 JST  (330 min)", self.run_cli("gaps"))
        latest = scanner.latest_report(self.reports).name
        output = self.run_cli("scan", "--backfill")
        self.assertEqual(self.windows[-1], ("2026-11-28T12:30:00Z", "2026-11-28T14:30:00Z", "previous-report.md"))
        self.assertIn("unreviewed_gap: none\n", self.agent.call_args.args[0][-1])
        self.assertEqual((self.config.workspace / "previous-report.md").read_text(),
                         (self.reports / self.published()[0]).read_text())
        self.assertIn("1 gap(s) left in the last 7 days, 210 min: run the same command again", output)
        self.assertIn("_Backfill of time an earlier scan skipped._", self.slack_text())
        self.assertEqual(scanner.latest_report(self.reports).name, latest)
        self.run_cli("scan", "--backfill")
        self.run_cli("scan", "--backfill")
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T16:30:00Z", "2026-11-28T18:00:00Z"))
        self.assertIn("No unreviewed gap", self.run_cli("gaps"))
        self.assertIn("No unreviewed gap", self.run_cli("scan", "--backfill"))
        self.investigate_at("20:30")
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T20:00:00Z", "2026-11-28T20:30:00Z"))

    def test_gaps_names_the_time_since_the_latest_report_once_the_scanner_has_gone_quiet(self):
        self.investigate_at("12:30")
        self.investigate_at("17:00")
        output = self.run_cli("gaps")  # The clock stands at 20:05, three hours after the latest report.
        self.assertIn("Nothing has been reviewed since 2026-11-29 02:00 JST (3h ago).", output)
        self.investigate_at("20:00")
        self.assertNotIn("Nothing has been reviewed since", self.run_cli("gaps"))

    def test_since_limits_the_backfill_and_old_gaps_can_be_dismissed_and_restored(self):
        self.investigate_at("06:00")
        self.investigate_at("12:30")  # 06:00 to 10:30 is skipped.
        self.investigate_at("20:00")  # 12:30 to 18:00 is skipped.
        self.assertIn("2 gap(s).", self.run_cli("gaps"))
        self.assertIn("No unreviewed gap since 2026-11-29 03:00 JST", self.run_cli("scan", "--backfill", "--since", "2026-11-29T03:00"))
        output = self.run_cli("scan", "--backfill", "--since", "2026-11-29T01:00")  # 16:00 UTC, inside the newer gap.
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T16:00:00Z", "2026-11-28T18:00:00Z"))
        # The report before this window stops at 12:30, so the agent is told the time between is knowingly skipped.
        self.assertIn("unreviewed_gap: 2026-11-28T12:30:00Z/2026-11-28T16:00:00Z\n", self.agent.call_args.args[0][-1])
        self.assertIn("0 gap(s) left since 2026-11-29 01:00 JST", output)
        output = self.run_cli("gaps", "--dismiss", "--before", "2026-11-28T23:00")  # 14:00 UTC.
        self.assertIn("dismissed  2026-11-28 15:00:00 - 19:30:00 JST  (270 min)", output)
        self.assertIn("dismissed  2026-11-28 21:30:00 - 23:00:00 JST  (90 min)", output)
        self.assertIn("2 interval(s) dismissed.", output)
        self.assertIn("2026-11-28 23:00:00 - 2026-11-29 01:00:00 JST  (120 min)\n\n1 gap(s). 2 dismissed interval(s) are not listed.", output)
        self.run_cli("scan", "--backfill")
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T14:00:00Z", "2026-11-28T16:00:00Z"))
        self.assertIn("No unreviewed gap between reports in the last 14 days. 2 dismissed interval(s) are not listed.", self.run_cli("gaps"))
        self.assertIn("No unreviewed gap", self.run_cli("scan", "--backfill"))
        output = self.run_cli("gaps", "--restore")
        self.assertIn("2 dismissed interval(s) restored.", output)
        self.assertIn("2 gap(s).", output)
        for argv in (("gaps", "--dismiss"), ("gaps", "--before", "2026-11-28"), ("scan", "--since", "2026-11-28"),
                     ("incidents", "--restore"), ("gaps", "--dismiss", "--before", "yesterday")):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                self.run_cli(*argv)

    def test_newest_gap_goes_first_and_a_partial_or_empty_backfill_can_be_retried(self):
        self.investigate_at("06:00")
        self.investigate_at("12:30")  # 06:00 to 10:30 is skipped.
        self.investigate_at("20:00")  # 12:30 to 18:00 is skipped.
        self.through = "2026-11-28T12:30:00Z"  # The agent reviews nothing.
        with self.assertRaisesRegex(SystemExit, r"reviewed nothing \(partial\), so no report was published. "
                                                "The agent's reason: A query failed."):
            self.run_cli("scan", "--backfill")
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T12:30:00Z", "2026-11-28T14:30:00Z"))
        self.assertEqual(len(self.published()), 3)
        self.through = "2026-11-28T13:00:00Z"  # Then only half an hour of the window.
        self.run_cli("scan", "--backfill")
        self.assertIn("2026-11-28T233000+0900.md", self.published())
        self.through = None
        self.run_cli("scan", "--backfill")
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T13:00:00Z", "2026-11-28T15:00:00Z"))
        self.run_cli("scan", "--backfill")
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T15:00:00Z", "2026-11-28T17:00:00Z"))
        self.through = "2026-11-28T17:30:00Z"
        self.run_cli("scan", "--backfill")  # 17:00 to 18:00, reviewed to 17:30 and named by its end, 03:00 JST.
        self.through = None
        self.run_cli("scan", "--backfill")  # 17:30 to 18:00 has the same end, so the name steps back a second.
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T17:30:00Z", "2026-11-28T18:00:00Z"))
        self.assertIn("2026-11-29T025959+0900.md", self.published())
        self.run_cli("scan", "--backfill")
        self.assertEqual(self.windows[-1][:2], ("2026-11-28T06:00:00Z", "2026-11-28T08:00:00Z"))

    def test_backfilled_report_adds_history_but_not_state(self):
        self.body = self.body.replace("None new.", "### accounts-spray — new, medium, verified\n\nEvidence.")
        self.investigate_at("12:30")
        self.body = self.body.replace("new, medium, verified", "recurring, high, verified")
        self.investigate_at("20:00")
        self.body = self.body.replace("recurring, high, verified", "recurring, low, verified (closed)")
        self.run_cli("scan", "--backfill")
        reference, severity, verified, state, first, evidence, count, verdict = store.incidents(self.config, True)[0]
        self.assertEqual((severity, state, evidence, count), ("high", "open", "2026-11-28T20:00:00Z", 3))


class EvalTest(ScanTestCase):
    BODY = ("## Summary\n\nOne.\n\n## Coverage\n\nAll.\n\n## Findings\n\n"
            "### storefront-coupon-guessing — new, medium, verified\n\nOne signature tried 4,812 coupon codes; 3 were accepted.\n\n"
            "### accounts-health-checks — recurring, low, unverified\n\nMonitoring probes.\n\n## Watchlist\n\nNone.\n")

    def setUp(self):
        super().setUp()
        self.cases = self.config.config_dir / "evals"
        self.cases.mkdir()
        self.write("coupon-guessing", expect=[{"finding": "coupon", "min_severity": "medium", "verified": True,
                                              "mentions": ["accepted", r"4,?812"]}],
                   reject=[{"finding": "health-check", "max_severity": "low"}])
        self.body = self.BODY

    def write(self, name, **checks):
        (self.cases / f"{name}.json").write_text(json.dumps({
            "window_start_utc": "2026-11-20T02:00:00Z", "window_end_utc": "2026-11-20T03:00:00Z",
            "services": ["storefront*"], **checks}))

    def run_cli(self, *argv):
        with patch("secwatch.cli.settings.load", return_value=self.config), redirect_stdout(io.StringIO()) as output:
            try:
                cli.main(["eval", *argv])
            except SystemExit as stop:
                return output.getvalue(), stop.code
        return output.getvalue(), 0

    def test_case_runs_through_the_gate_and_publishes_nothing(self):
        self.body = "## Scope\n\nPatterns: `storefront*`. Nothing else was reviewed.\n\n" + self.BODY
        output, code = self.run_cli()
        self.assertEqual(code, 0)
        self.assertRegex(output, r"PASS  coupon-guessing  \(2/2\)  .*/state/evals/coupon-guessing/\d{4}-.*Z\.md")
        self.assertEqual(self.windows, [("2026-11-20T02:00:00Z", "2026-11-20T03:00:00Z", "none")])
        self.assertIn("\nservice_scope: storefront*\n", self.agent.call_args.args[0][-1])
        self.assertEqual(self.published(), [])
        self.assertEqual(self.slack.call_count, 0)
        self.assertFalse(store.path(self.config).exists())

    def test_failures_say_why_and_exit_nonzero(self):
        report = self.root / "old.md"
        report.write_text("---\nheader\n---\n\n" + self.BODY.replace("new, medium, verified", "new, low, unverified")
                          .replace("3 were accepted", "none worked").replace("recurring, low", "recurring, high"))
        output, code = self.run_cli("coupon-guessing", "--report", str(report))
        self.assertEqual(code, 1)
        self.assertIn("FAIL  coupon-guessing  (0/2)", output)
        self.assertIn("FAIL  expect /coupon/ at least medium: severity low; unverified; does not mention /accepted/", output)
        self.assertIn("FAIL  reject /health-check/ above low: reported as high", output)
        self.assertEqual(self.agent.call_count, 0)
        self.agent_error = gate.GateError("The agent exceeded 60s and was stopped")
        output, code = self.run_cli()
        self.assertIn("FAIL  no valid draft: The agent exceeded 60s", output)

    def test_cases_are_validated(self):
        for checks, reason in (({}, "at least one"), ({"expect": [{"finding": "("}]}, "unterminated|missing"),
                               ({"reject": [{"finding": "x", "mentions": ["y"]}]}, "needs `finding`"),
                               ({"expect": [{"finding": "x", "severity": "low"}]}, "accepts only")):
            self.write("bad-case", **checks)
            with self.assertRaisesRegex((ValueError, Exception), reason):
                evals.load(self.cases / "bad-case.json")
        with self.assertRaisesRegex(ValueError, "No eval case `missing`"):
            evals.cases(self.cases, "missing")
