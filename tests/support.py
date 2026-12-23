"""Shared fixtures: a fake Cursor Agent with a scripted Datadog MCP inventory. No network calls."""

import io
import json
import os
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from secwatch import gate
from secwatch.config import Config
from secwatch.report import parse_utc

MCP_LIST = "context7: disabled\nsentry: ready\nfilesystem: Error: Connection failed\ndatadog: ready\n"
DATADOG_TOOLS = ("Tools for datadog (4):\n- analyze_datadog_logs (filter, from, sql_query, to)\n"
                 "- search_datadog_logs (query, from, to)\n- execute_code_write (code, timeout)\n"
                 "- _dd_wfd (body, headers, method, url)\n")


def tool_call(kind, args, result="success"):
    return json.dumps({"type": "tool_call", "subtype": "completed",
                       "tool_call": {kind: {"args": args, "result": {result: {}}}}})


def datadog_call(tool="analyze_datadog_logs", server="datadog", result="success"):
    return tool_call("mcpToolCall", {"serverIdentifier": server, "toolName": tool}, result)


def claude_stream(*calls, servers=(("datadog", "connected"),), tools=("Read", "Grep", "Glob", "Write"),
                  datadog=("analyze_datadog_logs", "search_datadog_logs", "execute_code"), finished=True, contents=()):
    """A Claude CLI stream-json session. Each call is (tool name, input, error flag)."""
    lines = [{"type": "system", "subtype": "init", "tools": [*tools, *(f"mcp__datadog__{tool}" for tool in datadog)],
              "mcp_servers": [{"name": name, "status": status} for name, status in servers]}]
    for number, (name, args, error) in enumerate(calls):
        lines.append({"type": "assistant", "message": {"content": [
            {"type": "tool_use", "id": f"toolu_{number}", "name": name, "input": args}]}})
        lines.append({"type": "user", "message": {"content": [
            {"type": "tool_result", "tool_use_id": f"toolu_{number}",
             "content": [{"type": "text", "text": contents[number]}] if number < len(contents) else "…",
             **({"is_error": True} if error else {})}]}})
    if finished:
        lines.append({"type": "result", "subtype": "success", "is_error": False, "permission_denials": []})
    return "\n".join(json.dumps(line) for line in lines)


def tsv(rows, query, shown=None):
    """A Datadog `analyze_datadog_logs` result for rows of (bucket, key..., count)."""
    columns = [name.strip('"') for name in query.split(" AS bucket, ", 1)[1].split(", count(*)", 1)[0].split(", ")]
    lines = ["\t".join(["bucket", *columns, "n"])] + ["\t".join([f"{float(row[0]):.7e}", *map(str, row[1:])]) for row in rows]
    return (f"<METADATA>\n  <displayed_columns>{len(columns) + 2}</displayed_columns>\n  <displayed_rows>"
            f"{len(rows) if shown is None else shown}</displayed_rows>\n  <total_rows>{len(rows)}</total_rows>\n</METADATA>\n"
            "<TSV_DATA>\n" + "\n".join(lines) + "\n</TSV_DATA>")


class ScanTestCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        config_dir = self.root / "config"
        config_dir.mkdir()
        token = config_dir / "slack.token"
        token.write_text("xoxb-test-token-000000\n")
        os.chmod(token, 0o600)
        self.config = Config(
            state_dir=self.root / "state",
            workspace=self.root / "agent-workspace", agent=Path("/fake/agent"), agent_timeout=60,
            slack_channel="#security-alerts", config_dir=config_dir,
        )
        self.reports = self.config.reports
        self.reports.mkdir(parents=True)
        self.windows = []
        self.through = None
        self.mcp_list = MCP_LIST
        self.agent_error = None
        self.extra_calls = []
        self.counts = lambda arguments, bucket: {}  # Collection run: {key tuple: count} for one bucket of one call.
        self.leads_seen = None
        self.body = ("## Time\n\nWindow.\n\n## Summary\n\nOne recurring finding.\n\n## Coverage\n\nAll areas.\n\n"
                     "## Findings\n\nNone new.\n\n## Watchlist\n\nDetails.\n")

        # The schedule of the machine that runs the tests must not matter.
        plist = patch("secwatch.schedule.plist_path", return_value=self.root / "com.secwatch.scan.plist")
        plist.start()
        self.addCleanup(plist.stop)
        agent = patch.object(gate, "run", side_effect=self.fake_agent)
        self.agent = agent.start()
        self.addCleanup(agent.stop)
        slack = patch("secwatch.notify.urlopen", side_effect=lambda *a, **kw: io.BytesIO(b'{"ok":true,"ts":"1700000000.000100"}'))
        self.slack = slack.start()
        self.addCleanup(slack.stop)
        sleep = patch("secwatch.notify.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def fake_agent(self, command, cwd, timeout):
        if command[1:] == ["mcp", "list"]:
            return self.mcp_list
        if command[1:] == ["mcp", "list-tools", "datadog"]:
            return DATADOG_TOOLS
        claude = command[0] == str(self.config.claude)
        if claude and command[-1] == gate.PROBE:
            return claude_stream()
        if "COLLECTION_CALLS" in command[-1]:
            return self.collection(json.loads(command[-1].split("COLLECTION_CALLS\n", 1)[1]))
        if self.agent_error:
            raise self.agent_error
        leads = Path(cwd) / gate.LEADS
        self.leads_seen = leads.read_text() if leads.exists() else None
        inputs = dict(re.findall(r"^(\w+): (.+)$", command[-1], re.M))
        start, end = inputs["window_start_utc"], inputs["window_end_utc"]
        self.windows.append((start, end, inputs["previous_report"]))
        status = "partial" if self.through and self.through != end else "complete"
        body = self.body
        if status != "complete" and "## Coverage issue" not in body:
            body += "\n## Coverage issue\n\nA query failed.\n"
        (Path(cwd) / inputs["draft_path"]).write_text(
            f"---\nwindow_start_utc: {start}\nwindow_end_utc: {end}\n"
            f"reviewed_through_utc: {self.through or end}\nscan_status: {status}\n---\n\n{body}"
        )
        draft = str(Path(cwd) / inputs["draft_path"])
        if claude:
            return claude_stream(("mcp__datadog__analyze_datadog_logs", {"sql_query": "…"}, False),
                                 ("Write", {"file_path": draft, "content": "…"}, False), *self.extra_calls)
        return "\n".join([datadog_call(), tool_call("editToolCall", {"path": draft}), *self.extra_calls])

    def collection(self, calls):
        """A Cursor stream that answers every planned collection call from `self.counts`."""
        events = []
        for arguments in calls:
            first, last = (int(parse_utc(arguments[name]).timestamp()) for name in ("from", "to"))
            rows = [(bucket, *key, count) for bucket in range(first, last, 300)
                    for key, count in self.counts(arguments, bucket).items()]
            events.append(json.dumps({"type": "tool_call", "subtype": "completed", "tool_call": {"mcpToolCall": {
                "args": {"serverIdentifier": "datadog", "toolName": "analyze_datadog_logs", "args": arguments},
                "result": {"success": {"content": [{"text": {"text": tsv(rows, arguments["sql_query"])}}]}}}}}))
        return "\n".join(events)

    def investigate_at(self, clock):
        from secwatch import scanner
        scanner.investigate(self.config, parse_utc(f"2026-11-28T{clock}:00Z"))

    def slack_text(self, call=None):
        from urllib.parse import parse_qs
        call = call or self.slack.call_args
        return parse_qs(call.args[0].data.decode())["text"][0]

    def published(self):
        return sorted(path.name for path in self.reports.glob("20*.md"))
