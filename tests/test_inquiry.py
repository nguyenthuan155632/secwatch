"""Investigating one incident: the Datadog run, the edge-log lookups and the stored note."""

import dataclasses
import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from secwatch import cli, cloud, dashboard, gate, inquiry, scanner, store
from secwatch.config import load
from secwatch.report import parse_utc
from tests.support import ScanTestCase, datadog_call, tool_call

NOW = parse_utc("2026-11-28T14:00:00Z")
CLOUD = {"aws_profile": "audit", "athena_workgroup": "audit", "athena_databases": ["edge"], "log_groups": ["/app/"]}
FINDINGS = ("### accounts-odd-signin — new, medium, verified\n\nOne accepted sign-in from a hosting network. "
            "Whether pages returned data is unknown.\n\n### storefront-timeouts — new, low, unverified\n\nTwo timeouts.")
NOTE = ("# Investigation: accounts-odd-signin\n\n## Conclusion\nOne client signed in to account 4411 from 203.0.113.7 and "
        "read one page. Nothing was changed.\n\n## Severity\nlow: a single read, no change.\n\n## Evidence\n"
        "- Token xoxb-test-token-000000 and password=hunter2hunter2 were in a log line.\n\n## Open questions\n- None.\n\n"
        "## Next steps\n- Reset the password of account 4411.\n")
QUERIES = """
## Cloud queries

```athena edge
SELECT ip, count(*) AS requests FROM main WHERE date = '2026/11/28' AND uri LIKE '%/update%' GROUP BY 1
```

```athena edge
SELECT 1; DROP TABLE main
```

```athena elsewhere
SELECT 1
```

```insights /app/storefront/nginx 2026-11-28T12:00:00Z 2026-11-28T13:00:00Z
fields @timestamp, @message | filter @message like /203.0.113.7/ | limit 20
```

```insights /other/group 2026-11-28T12:00:00Z 2026-11-28T13:00:00Z
fields @message
```

```insights /app/storefront/nginx 2026-10-01T00:00:00Z 2026-11-28T13:00:00Z
fields @message
```
"""


class InquiryCase(ScanTestCase):
    def setUp(self):
        super().setUp()
        clock = patch.object(dashboard, "now", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        self.body = self.body.replace("None new.", FINDINGS)
        self.config = dataclasses.replace(self.config, max_window=2 * 3600)
        self.notes, self.prompts, self.staged = [NOTE], [], []
        real = self.fake_agent

        def agent(command, cwd, timeout):
            if "INVESTIGATION" not in command[-1]:
                return real(command, cwd, timeout)
            self.prompts.append(command[-1].split("INVESTIGATION\n", 1)[1])
            self.staged.append({path.name: path.read_text() for path in Path(cwd).glob("*.md")})
            self.timeout = timeout
            note = self.notes.pop(0) if self.notes else None
            if note is None:
                return datadog_call()
            (Path(cwd) / gate.DRAFT).write_text(note)
            return "\n".join([datadog_call(), tool_call("editToolCall", {"path": str(Path(cwd) / gate.DRAFT)})])
        self.agent.side_effect = agent
        self.aws = []

    def fake_aws(self, settings, *arguments, timeout=60, region=None):
        self.aws.append((*arguments, *(["--region", region] if region else [])))
        service, action = arguments[:2]
        if (service, action) == ("sts", "get-caller-identity"):
            if not self.session:
                raise cloud.CloudError("session expired")
            return {}
        if service == "glue":
            return {"TableList": [{"Name": "main", "PartitionKeys": [{"Name": "date", "Type": "string"}],
                                   "Parameters": {"projection.date.format": "yyyy/MM/dd"},
                                   "StorageDescriptor": {"Columns": [{"Name": "ip", "Type": "string"}, {"Name": "uri", "Type": "string"}]}}]}
        if action == "describe-log-groups":
            return {"logGroups": [{"logGroupName": "/app/storefront/nginx"}]}
        if action == "start-query-execution":
            return {"QueryExecutionId": "q-1"}
        if action == "get-query-execution":
            return {"QueryExecution": {"Status": {"State": self.state}, "Statistics": {"DataScannedInBytes": self.scanned}}}
        if action == "start-query":
            return {"queryId": "i-1"}
        if (service, action) == ("logs", "get-query-results"):
            return {"status": "Complete", "statistics": {"bytesScanned": 1_000_000},
                    "results": [[{"field": "@timestamp", "value": "2026-11-28 12:29:02"}, {"field": "@message", "value": "GET /a | 200"},
                                 {"field": "@ptr", "value": "x"}]]}
        if action == "lookup-events":
            detail = {"eventTime": "2026-11-28T12:40:00Z", "sourceIPAddress": "203.0.113.7", "userAgent": "console", "awsRegion": "us-east-1"}
            return {"Events": [{"EventName": "CreateAccessKey", "EventSource": "iam.example.com", "Username": "deploy",
                                "Resources": [{"ResourceName": "deploy"}], "CloudTrailEvent": json.dumps(detail)}]}
        if action == "list-detectors":
            return {"DetectorIds": ["d-1"] if region != "us-east-1" else []}
        if action == "list-findings":
            return {"FindingIds": ["f-1", "f-2"]}
        if action == "get-findings":
            return {"Findings": [{"UpdatedAt": "2026-11-28T12:50:00Z", "Severity": 2, "Type": "Recon:Probe", "Title": "A probe"},
                                 {"UpdatedAt": "2026-11-28T12:45:00Z", "Severity": 8, "Type": "UnauthorizedAccess:Key", "Title": "Key used elsewhere",
                                  "Resource": {"ResourceType": "AccessKey"}, "Service": {"Count": 3}}]}
        if action in ("stop-query-execution", "stop-query"):
            return {}
        rows = [["ip", "requests"], ["203.0.113.7", "23"]]
        return {"ResultSet": {"Rows": [{"Data": [{"VarCharValue": cell} for cell in row]} for row in rows]}}

    def with_cloud(self, session=True):
        self.session, self.state, self.scanned = session, "SUCCEEDED", 2_500_000_000
        self.config = dataclasses.replace(self.config, cloud_logs=cloud.settings(CLOUD))
        aws = patch.object(cloud, "_aws", side_effect=self.fake_aws)
        aws.start()
        self.addCleanup(aws.stop)
        sleep = patch.object(cloud.time, "sleep")
        sleep.start()
        self.addCleanup(sleep.stop)


class InvestigateTest(InquiryCase):
    def test_datadog_note_is_stored_without_credentials_and_slack_gets_no_address(self):
        self.investigate_at("12:30")
        with redirect_stdout(io.StringIO()) as output:
            inquiry.investigate(self.config, "odd-signin", NOW)
        case = self.staged[0][gate.CASE]
        self.assertIn("# Incident `accounts-odd-signin`\n\nseverity medium (peak medium), verified, open", case)
        self.assertIn("Whether pages returned data is unknown.", case)
        self.assertNotIn("storefront-timeouts", case)
        self.assertIn("cloud_sources: none\ncloud_results: none\ncloud_queries: unavailable\n"
                      "look_from: 2026-11-28T12:00:00Z\nlook_to: 2026-11-28T14:00:00Z\n"
                      "history_from: 2026-11-21T14:00:00Z\ncloud_history_from: none\n", self.prompts[0])
        self.assertEqual(self.timeout, 20 * 60)
        self.assertIn("Investigated accounts-odd-signin: suggested severity low, from Datadog (2 tool calls, 1 Datadog reads)",
                      output.getvalue())
        (reference, at, severity, sources, conclusion, note), = store.investigations(self.config)
        self.assertEqual((reference, severity, sources), ("accounts-odd-signin", "low", "Datadog"))
        self.assertIn("account 4411 from 203.0.113.7", note)  # The operator's copy keeps what they need to act.
        self.assertNotIn("xoxb-test-token", note)
        self.assertNotIn("hunter2", note)
        slack = self.slack_text()
        self.assertIn("*Investigation* `accounts-odd-signin`\n_Reported as medium. The investigation suggests low. "
                      "Sources: Datadog._", slack)
        self.assertNotIn("203.0.113.7", slack)
        html = dashboard.path(self.config).read_text()
        self.assertIn('<a href="#inv-accounts-odd-signin">Investigated 0m ago</a> · suggests low · One client signed in', html)
        self.assertIn('<details class="scan" id="inv-accounts-odd-signin">', html)
        self.assertIn(gate.CASE, gate.PROTECTED)
        self.assertIn(gate.SOURCES, gate.PROTECTED)
        self.assertIn(gate.RESULTS, gate.PROTECTED)
        with patch("secwatch.cli.settings.load", return_value=self.config), redirect_stdout(io.StringIO()) as shown:
            cli.main(["resolve", "accounts-odd-signin"])
        self.assertIn("Investigation of 2026-11-28T14:00:00Z (suggests low; sources: Datadog)\n\n# Investigation:", shown.getvalue())

    def test_queries_the_note_asks_for_are_checked_and_run_and_the_next_run_reads_the_results(self):
        self.with_cloud()
        self.investigate_at("12:30")
        self.notes = [NOTE + QUERIES, NOTE.replace("low: a single read", "medium: the same client returned")]
        with redirect_stdout(io.StringIO()) as output:
            inquiry.investigate(self.config, "accounts-odd-signin", NOW)
        self.assertIn("cloud_sources: cloud-sources.md\ncloud_results: none\ncloud_queries: allowed, at most 4", self.prompts[0])
        catalogue = self.staged[0][gate.SOURCES]
        self.assertIn("## Athena database `edge`\n\n- `main` (partitioned by date string, written as yyyy/MM/dd): ip string, uri string", catalogue)
        self.assertIn("## Log groups under `/app/`\n\n- `/app/storefront/nginx`", catalogue)
        ran = [call[call.index("--query-string") + 1] for call in self.aws if "--query-string" in call]
        self.assertEqual(len(ran), 2)  # One Athena query and one Insights query. The other four were refused.
        self.assertIn("uri LIKE '%/update%'", ran[0])
        self.assertIn("Cloud logs: 2 of 2 cloud queries ran, 2.5 GB scanned, 4 refused", output.getvalue())
        results = self.staged[1][gate.RESULTS]
        self.assertIn("## Query 1: athena `edge`", results)
        self.assertIn("1 row(s), 2.50 GB scanned.\n\n| ip | requests |\n| --- | --- |\n| 203.0.113.7 | 23 |", results)
        self.assertIn("## Query 2: insights `/app/storefront/nginx 2026-11-28T12:00:00Z 2026-11-28T13:00:00Z`", results)
        self.assertIn("| 2026-11-28 12:29:02 | GET /a / 200 |", results)
        for reason in ("athena query refused: more than one statement", "athena query refused: database `elsewhere` is not listed",
                       "insights query refused: log group `/other/group` is not under a listed prefix",
                       "insights query refused: the time range must lie inside 2026-10-29T14:00:00Z to 2026-11-28T14:00:00Z"):
            self.assertIn(reason, results)
        self.assertIn("## Your note so far", self.staged[1][gate.CASE])
        (_, _, severity, sources, _, note), = store.investigations(self.config)
        self.assertEqual((severity, sources), ("medium", "Datadog, cloud logs"))
        self.assertNotIn("Cloud queries", note)

    def test_agent_may_ask_once_more_and_then_must_finish(self):
        self.with_cloud()
        self.investigate_at("12:30")
        again = "\n## Cloud queries\n\n```athena edge\nSELECT count(*) FROM main WHERE date = '2026/11/28'\n```\n"
        self.notes = [NOTE + again, NOTE + again, NOTE + again]
        with redirect_stdout(io.StringIO()):
            inquiry.investigate(self.config, "accounts-odd-signin", NOW)
        self.assertEqual([prompt.split("cloud_queries: ")[1].split("\n")[0] for prompt in self.prompts],
                         ["allowed, at most 4", "allowed, at most 4", "done, write the final note"])
        self.assertEqual(self.staged[2][gate.RESULTS].count("## Query 1: athena"), 2)

    def test_limits_come_from_the_settings(self):
        self.with_cloud()
        self.config = dataclasses.replace(self.config, investigate_minutes=7, investigate_hours=6,
                                          cloud_logs=cloud.settings({**CLOUD, "rounds": 1, "rows": 10, "max_tables": 3, "max_log_groups": 5}))
        self.investigate_at("12:30")
        again = "\n## Cloud queries\n\n```athena edge\nSELECT count(*) FROM main WHERE date = '2026/11/28'\n```\n"
        self.notes = [NOTE + again, NOTE + again]
        with redirect_stdout(io.StringIO()):
            inquiry.investigate(self.config, "accounts-odd-signin", NOW)
        self.assertEqual(self.timeout, 7 * 60)
        self.assertIn("look_from: 2026-11-28T08:00:00Z\n", self.prompts[0])
        self.assertEqual([prompt.split("cloud_queries: ")[1].split("\n")[0] for prompt in self.prompts],
                         ["allowed, at most 4", "done, write the final note"])
        self.assertIn("At most 10 rows per query", self.staged[1][gate.RESULTS])
        limits = {call[1]: call[call.index("--max-items") + 1] for call in self.aws if "--max-items" in call}
        self.assertEqual(limits, {"get-tables": "3", "describe-log-groups": "5", "get-query-results": "11"})
        (self.config.config_dir / "config.json").write_text(json.dumps(
            {"slack_channel": "#c", "investigate_minutes": 9, "investigate_hours": 12, "investigate_severity": "high", "history_days": 15}))
        loaded = load(self.config.config_dir, home=self.root)
        self.assertEqual((loaded.investigate_minutes, loaded.investigate_hours, loaded.investigate_severity, loaded.history_days),
                         (9, 12, "high", 15))
        for bad in ({"investigate_minutes": 90}, {"investigate_hours": -1}, {"investigate_severity": "low"}, {"history_days": 0},
                    {"history_days": 91}, {"cloud_logs": {**CLOUD, "history_days": 401}}):
            (self.config.config_dir / "config.json").write_text(json.dumps({"slack_channel": "#c", **bad}))
            with self.assertRaises(ValueError):
                load(self.config.config_dir, home=self.root)
        for bad in ({"rounds": 0}, {"rows": 9999}, {"query_minutes": 60}):
            with self.assertRaises(ValueError):
                cloud.settings({**CLOUD, **bad})

    def test_subject_history_reaches_past_the_look_back_and_no_further_than_the_operator_allows(self):
        self.with_cloud()
        self.config = dataclasses.replace(self.config, history_days=3, cloud_logs=cloud.settings({**CLOUD, "history_days": 10}))
        self.investigate_at("12:30")
        ask = "\n## Cloud queries\n\n```insights /app/storefront/nginx {}T20:00:00Z {}T21:00:00Z\nfields @message\n```\n"
        # Nine days back is inside the cloud history. Twelve days back is not, unless the operator widens this one run.
        for day, hours, ran in (("2026-11-19", None, 1), ("2026-11-16", None, 0), ("2026-11-16", 24 * 14, 1)):
            self.notes, self.prompts, self.aws = [NOTE + ask.format(day, day), NOTE], [], []
            with redirect_stdout(io.StringIO()):
                inquiry.investigate(self.config, "accounts-odd-signin", NOW, hours=hours)
            self.assertEqual(sum(call[:2] == ("logs", "start-query") for call in self.aws), ran)
        self.assertIn("look_from: 2026-11-14T14:00:00Z\nlook_to: 2026-11-28T14:00:00Z\n"
                      "history_from: 2026-11-14T14:00:00Z\ncloud_history_from: 2026-11-14T14:00:00Z\n", self.prompts[0])
        self.notes, self.prompts = [NOTE], []
        with redirect_stdout(io.StringIO()):
            inquiry.investigate(self.config, "accounts-odd-signin", NOW)
        self.assertIn("look_from: 2026-11-28T12:00:00Z\nlook_to: 2026-11-28T14:00:00Z\n"
                      "history_from: 2026-11-25T14:00:00Z\ncloud_history_from: 2026-11-18T14:00:00Z\n", self.prompts[0])
        for argv in (["scan", "--hours", "3"], ["investigate", "x", "--hours", "0"], ["investigate", "x", "--hours", "200"]):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                cli.main(argv)

    def test_without_a_cloud_session_the_note_rests_on_datadog(self):
        self.with_cloud(session=False)
        self.investigate_at("12:30")
        self.notes = [NOTE + QUERIES]
        with redirect_stdout(io.StringIO()):
            inquiry.investigate(self.config, "accounts-odd-signin", NOW)
        self.assertIn("cloud_sources: none\ncloud_results: none\ncloud_queries: unavailable", self.prompts[0])
        self.assertEqual([call[:2] for call in self.aws], [("sts", "get-caller-identity")])
        self.assertEqual(store.investigations(self.config)[0][3], "Datadog")
        self.assertEqual(len(self.prompts), 1)

    def test_run_without_a_usable_note_stores_nothing(self):
        self.investigate_at("12:30")
        for note, message in ((None, "ended without writing report.md"), ("# Investigation\n\nNo sections.", "no Conclusion section")):
            self.notes = [note]
            with self.assertRaisesRegex(gate.GateError, message):
                inquiry.investigate(self.config, "accounts-odd-signin", NOW)
        self.assertEqual(store.investigations(self.config), [])
        with self.assertRaises(ValueError):
            inquiry.investigate(self.config, "no-such-incident", NOW)


class AfterScanTest(InquiryCase):
    def scan(self, clock):
        with patch("secwatch.scanner.datetime") as moment, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors:
            moment.now.return_value = parse_utc(f"2026-11-28T{clock}:00Z")
            scanner.run(self.config)
        return errors.getvalue()

    def test_medium_incident_is_left_alone_when_only_high_is_wanted(self):
        self.config = dataclasses.replace(self.config, investigate=1, investigate_severity="high")
        self.scan("12:30")
        self.assertEqual((len(self.prompts), store.investigations(self.config)), (0, []))

    def test_scan_investigates_a_new_medium_incident_once(self):
        self.config = dataclasses.replace(self.config, investigate=1)
        self.scan("12:30")
        self.assertEqual(len(self.prompts), 1)
        self.assertEqual([row[0] for row in store.investigations(self.config)], ["accounts-odd-signin"])
        self.notes = [NOTE]
        self.scan("13:30")  # The incident recurs without a change, so it is not investigated again.
        self.assertEqual(len(self.prompts), 1)

    def posts(self):
        return [self.slack_text(call) for call in self.slack.call_args_list]

    def recently_posted(self):
        self.config.scope_dir.mkdir(parents=True, exist_ok=True)
        (self.config.scope_dir / "last-slack").touch()

    def test_slack_hears_of_a_new_incident_once_and_with_what_the_investigation_found(self):
        self.config = dataclasses.replace(self.config, investigate=1)
        self.scan("12:30")
        post, = self.posts()
        self.assertIn("*Incident changes*\n• `accounts-odd-signin` opened", post)
        self.assertIn("*Investigation* `accounts-odd-signin`\n_Reported as medium. The investigation suggests low. Sources: Datadog._", post)
        self.assertEqual(list((self.config.state_dir / "pending").glob("*.json")), [])

    def test_changes_mode_posts_nothing_when_the_investigation_finds_the_incident_ordinary(self):
        self.config = dataclasses.replace(self.config, investigate=1, slack_mode="changes")
        self.recently_posted()
        self.scan("12:30")
        self.assertEqual(self.posts(), [])
        self.assertEqual([row[:3:2] for row in store.investigations(self.config)], [("accounts-odd-signin", "low")])
        self.body = self.body.replace("accounts-odd-signin", "accounts-second-signin")
        self.notes = [NOTE.replace("low: a single read", "medium: the same client returned")]
        self.scan("13:30")
        post, = self.posts()
        self.assertIn("`accounts-second-signin` opened", post)
        self.assertIn("The investigation suggests medium.", post)

    def test_incident_whose_investigation_failed_is_announced_as_the_scan_reported_it(self):
        self.config = dataclasses.replace(self.config, investigate=1, slack_mode="changes")
        self.recently_posted()
        self.notes = [None]
        self.scan("12:30")
        post, = self.posts()
        self.assertIn("`accounts-odd-signin` opened", post)
        self.assertNotIn("*Investigation*", post)

    def test_summary_left_waiting_by_a_stopped_run_is_posted_by_the_next(self):
        self.config = dataclasses.replace(self.config, investigate=1)
        with patch.object(inquiry, "after_scan", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.scan("12:30")
        self.assertEqual(self.posts(), [])
        self.config = dataclasses.replace(self.config, investigate=0)
        self.body = self.body.replace(FINDINGS, "None new.")
        self.scan("13:30")
        self.assertIn("_Delayed: this summary was not posted when its scan finished._", self.posts()[0])
        self.assertIn("`accounts-odd-signin` opened", self.posts()[0])

    def test_failed_investigation_does_not_fail_the_scan_and_off_is_the_default(self):
        self.scan("12:30")
        self.assertEqual(self.prompts, [])
        self.config = dataclasses.replace(self.config, investigate=1)
        self.notes = [None]
        self.body = self.body.replace("new, medium, verified", "escalating, high, verified")
        errors = self.scan("13:30")
        self.assertIn("Investigation of accounts-odd-signin failed: The investigation ended without writing report.md", errors)
        self.assertEqual(len(self.published()), 2)


class FreeSourcesTest(InquiryCase):
    ASKS = """
## Cloud queries

```cloudtrail ReadOnly=false 2026-11-28T12:00:00Z 2026-11-28T14:00:00Z us-east-1
```

```guardduty 2026-11-28T12:00:00Z 2026-11-28T14:00:00Z
```

```guardduty 2026-11-28T12:00:00Z 2026-11-28T14:00:00Z us-east-1
```

```cloudtrail ReadOnly=false 2026-10-20T12:00:00Z 2026-11-28T14:00:00Z
```

```cloudtrail Anything=x 2026-11-28T12:00:00Z 2026-11-28T14:00:00Z
```

```cloudtrail ReadOnly=false 2026-11-28T12:00:00Z 2026-11-28T14:00:00Z eu-west-1
```
"""

    def test_account_events_and_threat_findings_are_looked_up_without_a_billed_query(self):
        self.with_cloud()
        self.config = dataclasses.replace(self.config, cloud_logs=cloud.settings(
            {"aws_profile": "audit", "cloudtrail": True, "guardduty": True, "regions": ["us-east-1"], "queries": 6}))
        self.investigate_at("12:30")
        self.notes = [NOTE + self.ASKS, NOTE]
        with redirect_stdout(io.StringIO()) as output:
            inquiry.investigate(self.config, "accounts-odd-signin", NOW)
        catalogue = self.staged[0][gate.SOURCES]
        self.assertIn("## CloudTrail event history", catalogue)
        self.assertIn("- the profile region: the account's own threat findings", catalogue)
        self.assertIn("- us-east-1: not turned on.", catalogue)
        self.assertNotIn("glue", [call[0] for call in self.aws])
        lookup, = [call for call in self.aws if call[1] == "lookup-events"]
        self.assertEqual(json.loads(lookup[lookup.index("--lookup-attributes") + 1]), [{"AttributeKey": "ReadOnly", "AttributeValue": "false"}])
        self.assertEqual(lookup[-2:], ("--region", "us-east-1"))
        results = self.staged[1][gate.RESULTS]
        self.assertIn("## Query 1: cloudtrail `ReadOnly false 2026-11-28T12:00:00Z 2026-11-28T14:00:00Z us-east-1`", results)
        self.assertIn("| 2026-11-28T12:40:00Z | CreateAccessKey | iam.example.com | deploy | 203.0.113.7 | console |  | us-east-1 | deploy |", results)
        self.assertLess(results.index("Key used elsewhere"), results.index("A probe"))  # Most severe first.
        self.assertIn("Not run: GuardDuty is not turned on in this region", results)
        for reason in ("cloudtrail query refused: the time range must lie inside",
                       "cloudtrail query refused: the heading must be: cloudtrail <attribute>=<value> <from UTC> <to UTC> [region]",
                       "cloudtrail query refused: region `eu-west-1` is not listed"):
            self.assertIn(reason, results)
        self.assertIn("2 of 3 cloud queries ran, 0.0 GB scanned, 3 refused", output.getvalue())

    def test_a_source_that_is_not_turned_on_is_refused(self):
        self.with_cloud()
        accepted, refused = cloud.requests(self.ASKS, self.config.cloud_logs, NOW.replace(hour=12), NOW)
        self.assertEqual(accepted, [])
        self.assertIn("cloudtrail query refused: `cloudtrail` is not turned on in cloud_logs", refused)
        self.assertIn("guardduty query refused: `guardduty` is not turned on in cloud_logs", refused)
        for bad in ({"aws_profile": "audit", "cloudtrail": "yes"}, {"aws_profile": "audit", "cloudtrail": True, "regions": ["x; y"]},
                    {"aws_profile": "audit"}):
            with self.assertRaises(ValueError):
                cloud.settings(bad)


class CloudTest(InquiryCase):
    def test_only_statements_that_read_are_accepted(self):
        for statement in ("SELECT 1", "with a as (select 1) select * from a", "SELECT * FROM t WHERE uri LIKE '%/delete%' -- drop",
                          "SELECT 'it''s; fine' /* insert */ FROM t"):
            self.assertIsNone(cloud.readonly(statement), statement)
        for statement, reason in (("SELECT 1; DROP TABLE t", "more than one statement"), ("UNLOAD (SELECT 1) TO 'x'", "does not start"),
                                  ("CREATE TABLE x AS SELECT 1", "does not start"), ("select 1 from t where a = 'x", "not closed"),
                                  ("SELECT * FROM (INSERT INTO z VALUES (1))", "keyword INSERT"), ("  ", "does not start")):
            self.assertIn(reason, cloud.readonly(statement), statement)

    def test_settings_and_commands_are_checked(self):
        self.assertIsNone(cloud.settings(None))
        self.assertEqual((cloud.settings(CLOUD)["max_scan_gb"], cloud.settings(CLOUD)["queries"]), (150, 4))
        only_groups = cloud.settings({"aws_profile": "audit", "log_groups": ["/app/"]})
        self.assertEqual((only_groups["athena_databases"], only_groups["log_groups"]), ([], ["/app/"]))
        for bad in ({**CLOUD, "athena_workgroup": 'x" --'}, {"aws_profile": "audit", "athena_databases": ["edge"]}, {**CLOUD, "queries": 30}, {**CLOUD, "extra": 1}, "main",
                    {**CLOUD, "athena_databases": [], "log_groups": []}, {**CLOUD, "log_groups": ["a b"]},
                    {key: value for key, value in CLOUD.items() if key != "aws_profile"}):
            with self.assertRaises(ValueError):
                cloud.settings(bad)
        (self.config.config_dir / "config.json").write_text(json.dumps({"slack_channel": "#c", "investigate": 2, "cloud_logs": CLOUD}))
        loaded = load(self.config.config_dir, home=self.root)
        self.assertEqual((loaded.investigate, loaded.cloud_logs["athena_databases"]), (2, ["edge"]))
        for argv in (["investigate"], ["scan", "--no-cloud"], ["incidents", "x"]):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                cli.main(argv)

    def test_failed_or_costly_query_is_reported_to_the_agent_and_the_run_goes_on(self):
        self.with_cloud()
        self.investigate_at("12:30")
        one = "\n## Cloud queries\n\n```athena edge\nSELECT count(*) FROM main\n```\n"
        for state, scanned, message in (("FAILED", 0, "Not run: the query failed"), ("RUNNING", 900_000_000_000, "Not run: stopped after scanning 900 GB, over the limit of 150 GB")):
            self.state, self.scanned, self.notes, self.staged, self.aws = state, scanned, [NOTE + one, NOTE], [], []
            with redirect_stdout(io.StringIO()) as output:
                inquiry.investigate(self.config, "accounts-odd-signin", NOW)
            self.assertIn(message, self.staged[1][gate.RESULTS])
            self.assertIn("0 of 1 cloud queries ran", output.getvalue())
            self.assertEqual("stop-query-execution" in [call[1] for call in self.aws], state == "RUNNING")
