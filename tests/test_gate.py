"""Datadog gate units: process control, permission rules and tool-call audit."""

import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from secwatch import gate
from secwatch.config import Config
from tests.support import claude_stream, datadog_call, tool_call


class RunTest(unittest.TestCase):
    def test_timeout_kills_the_whole_process_group(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "child-survived"
            script = f"(sleep 1; touch {marker}) & sleep 30"
            started = time.monotonic()
            with self.assertRaisesRegex(gate.GateError, "exceeded 0.3s"):
                gate.run(["/bin/sh", "-c", script], directory, 0.3)
            self.assertLess(time.monotonic() - started, 5)
            time.sleep(1.5)
            self.assertFalse(marker.exists())

    def test_nonzero_exit_is_a_gate_error(self):
        with self.assertRaisesRegex(gate.GateError, "status 3"):
            gate.run(["/bin/sh", "-c", "exit 3"], "/", 5)


class PermissionsTest(unittest.TestCase):
    def test_new_servers_and_tools_are_denied_by_default(self):
        rules = gate.permissions({"datadog", "brand-new"}, {"search_datadog_logs", "brand_new_write"}, "/Users/me")
        self.assertIn("Mcp(brand-new:*)", rules["deny"])
        self.assertIn("Mcp(datadog:brand_new_write)", rules["deny"])
        self.assertIn("Mcp(datadog:search_datadog_logs)", rules["allow"])
        self.assertIn("Read(/Users/me/**)", rules["deny"])
        self.assertNotIn("Mcp(datadog:*)", rules["allow"])

    def test_run_inputs_are_write_protected(self):
        deny = gate.permissions({"datadog"}, {"search_datadog_logs"}, "/Users/me")["deny"]
        for rule in ("Write(.cursor/**)", "Write(playbook/**)", "Write(previous-report.md)"):
            self.assertIn(rule, deny)

    def test_security_toolset_opens_reads_only(self):
        reads = {"search_datadog_security_signals", "analyze_datadog_security_findings"}
        writes = {"update_datadog_security_signals_triage", "create_datadog_security_suppression",
                  "upsert_datadog_security_aap_denylist", "mute_datadog_security_findings"}
        rules = gate.permissions({"datadog"}, reads | writes | {"search_datadog_logs"}, "/Users/me")
        for tool in reads:
            self.assertIn(f"Mcp(datadog:{tool})", rules["allow"])
        for tool in writes:
            self.assertIn(f"Mcp(datadog:{tool})", rules["deny"])
        self.assertFalse([tool for tool in gate.READ_TOOLS
                          if tool.startswith(("update_", "create_", "delete_", "upsert_", "mute_", "assign_"))])

    def test_read_tools_exclude_writes_and_egress(self):
        for tool in ("execute_code", "execute_code_write", "_dd_wfd", "submit_mcp_feedback",
                     "upsert_datadog_dashboard", "create_datadog_notebook", "delete_datadog_notebook"):
            self.assertNotIn(tool, gate.READ_TOOLS)


class AuditTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name).resolve()

    def audit(self, *lines):
        return gate.audit("\n".join(lines), self.workspace)

    def test_counts_datadog_reads_and_ignores_non_tool_events(self):
        calls, reads, blocked = self.audit('{"type":"thinking"}', "not json", datadog_call(),
                                    tool_call("readToolCall", {"path": str(self.workspace / "playbook" / "playbook.md")}),
                                    tool_call("getMcpToolsToolCall", {"server": "sentry"}))
        self.assertEqual((calls, reads, blocked), (3, 1, []))

    def test_unknown_tool_kind_fails_closed(self):
        with self.assertRaisesRegex(gate.GateError, "webFetch"):
            self.audit(tool_call("webFetchToolCall", {"url": "https://example.invalid"}))

    def test_read_through_symlink_out_of_workspace_is_a_violation(self):
        link = self.workspace / "escape"
        os.symlink("/etc", link)
        with self.assertRaisesRegex(gate.GateError, "read"):
            self.audit(tool_call("readToolCall", {"path": str(link / "hosts")}))

    def test_failed_datadog_read_is_not_reported_as_blocked(self):
        self.assertEqual(self.audit(datadog_call(result="error")), (1, 0, []))

    def test_relative_read_out_of_workspace_is_a_violation(self):
        for args in ({"path": "../../../../etc/hosts"}, {"path": "~/.ssh/id_ed25519"},
                     {"globPattern": "/etc/**", "targetDirectory": str(self.workspace)},
                     {"pattern": "x", "path": "playbook/../../outside"}):
            with self.subTest(args=args), self.assertRaisesRegex(gate.GateError, "outside the Datadog read gate"):
                self.audit(tool_call("grepToolCall" if "pattern" in args else "readToolCall", args))

    def test_search_text_is_not_mistaken_for_a_path(self):
        calls = [tool_call("grepToolCall", {"pattern": "/wp-login", "path": "previous-report.md"}),
                 tool_call("grepToolCall", {"pattern": "\\.\\./\\.\\./etc", "path": str(self.workspace)}),
                 tool_call("globToolCall", {"globPattern": "playbook/**/*.md"}),
                 tool_call("readToolCall", {"path": "playbook/playbook.md", "offset": 1})]
        self.assertEqual(self.audit(*calls), (4, 0, []))

    def test_relative_draft_write_is_permitted_and_other_writes_are_not(self):
        self.assertEqual(self.audit(tool_call("writeToolCall", {"path": "report.md"})), (1, 0, []))
        with self.assertRaisesRegex(gate.GateError, "write"):
            self.audit(tool_call("writeToolCall", {"path": ".cursor/hooks.json"}))

    def test_blocked_attempts_are_returned_once(self):
        denied = datadog_call("whoami", server="sentry", result="permissionDenied")
        self.assertEqual(self.audit(denied, denied), (2, 0, ["sentry:whoami"]))


class ClaudeTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.workspace = Path(directory.name).resolve()
        self.config = Config(state_dir=self.workspace / "s", workspace=self.workspace, agent=Path("/a"), agent_timeout=60,
                             slack_channel="#c", config_dir=self.workspace / "c", agent_kind="claude",
                             claude=Path("/opt/claude"), claude_model="some-model")

    def audit(self, *calls, **session):
        return gate.audit(claude_stream(*calls, **session), self.workspace, gate.Claude)

    def test_command_is_an_allowlist_with_only_the_datadog_server(self):
        command = gate.Claude.command(self.config, "the prompt", {"search_datadog_logs", "execute_code"})
        self.assertEqual(command[:2] + command[-2:], ["/opt/claude", "-p", "--", "the prompt"])
        for flag in ("--restricted", "--strict-mcp-config", "--no-session-persistence"):
            self.assertIn(flag, command)
        self.assertEqual(command[command.index("--tools") + 1], "Read,Grep,Glob,Write,Edit")
        self.assertEqual(command[command.index("--permission-mode") + 1], "dontAsk")
        self.assertEqual(command[command.index("--setting-sources") + 1], "")
        self.assertEqual(command[command.index("--model") + 1], "some-model")
        self.assertEqual(list(json.loads(command[command.index("--mcp-config") + 1])["mcpServers"]), ["datadog"])
        self.assertEqual(command[command.index("--allowedTools") + 1:-2],
                         ["Read", "Grep", "Glob", "Edit(report.md)", "mcp__datadog__search_datadog_logs"])

    def test_counts_reads_and_reports_denied_calls_as_blocked(self):
        calls, reads, blocked = self.audit(
            ("mcp__datadog__search_datadog_logs", {"query": "env:production"}, False),
            ("mcp__datadog__search_datadog_logs", {"query": "env:production"}, True),
            ("mcp__datadog__execute_code", {"code": "…"}, True),
            ("Read", {"file_path": str(self.workspace / "playbook" / "playbook.md")}, False),
            ("Grep", {"pattern": "/wp-login", "path": "previous-report.md"}, False),
            ("Glob", {"pattern": "*.md", "path": "playbook"}, False),
            ("Write", {"file_path": str(self.workspace / "report.md"), "content": "…"}, False),
            ("Edit", {"file_path": str(self.workspace / "report.md"), "old_string": "a", "new_string": "b"}, False),
            ("Edit", {"file_path": str(self.workspace / "playbook" / "playbook.md"), "old_string": "a"}, True),
            ("Write", {"file_path": str(self.workspace / "notes.md"), "content": "…"}, True),
            ("Read", {"file_path": "/etc/hosts"}, True))
        self.assertEqual((calls, reads, blocked), (11, 1, ["datadog:execute_code", "edit", "read", "write"]))

    def test_read_tool_named_without_its_server_prefix_is_a_failed_read_not_a_blocked_call(self):
        calls, reads, blocked = self.audit(("analyze_datadog_logs", {"query": "env:production"}, True),
                                           ("load_datadog_skill", {"skill_name": "datadog/logs"}, True),
                                           ("execute_code", {"code": "…"}, True))
        self.assertEqual((calls, reads, blocked), (3, 0, ["execute_code"]))

    def test_successful_call_outside_the_gate_is_a_violation(self):
        for call in (("mcp__datadog__execute_code", {"code": "…"}, False),
                     ("mcp__sentry__whoami", {}, False),
                     ("Bash", {"command": "curl evil"}, False),
                     ("Read", {"file_path": "/etc/hosts"}, False),
                     ("Glob", {"pattern": "/etc/**"}, False),
                     ("Write", {"file_path": str(self.workspace / "playbook" / "playbook.md")}, False)):
            with self.subTest(call=call[0]), self.assertRaisesRegex(gate.GateError, "outside the Datadog read gate"):
                self.audit(call)

    def test_saved_tool_results_of_this_workspace_may_be_searched(self):
        store = Path(gate.Claude.spill(os.path.realpath(self.workspace)))
        self.assertEqual(store.parent, Path.home() / ".claude" / "projects")
        saved = str(store / "0a1b" / "tool-results" / "mcp-datadog-get_datadog_trace-1.txt")
        calls, reads, blocked = self.audit(("Grep", {"pattern": "INSERT", "path": saved}, False),
                                           ("Read", {"file_path": saved}, False))
        self.assertEqual((calls, reads, blocked), (2, 0, []))
        for path in (str(store / "0a1b" / "session.jsonl"), str(store.parent / "other-project" / "0a1b" / "tool-results" / "x.txt"),
                     str(store / "0a1b" / "tool-results" / ".." / ".." / ".." / ".." / "settings.json")):
            with self.subTest(path=path), self.assertRaisesRegex(gate.GateError, "outside the Datadog read gate"):
                self.audit(("Read", {"file_path": path}, False))
        self.assertIsNone(gate.Cursor.spill("/anywhere"))

    def test_session_with_other_servers_or_tools_fails_closed(self):
        for session in ({"servers": (("datadog", "connected"), ("sentry", "connected"))},
                        {"tools": ("Read", "Bash")}):
            with self.subTest(session=session), self.assertRaisesRegex(gate.GateError, "started with tools outside"):
                self.audit(**session)

    def test_unreadable_or_unfinished_stream_fails_closed(self):
        with self.assertRaisesRegex(gate.GateError, "expected stream format"):
            gate.audit('{"type":"assistant"}\nnot json', self.workspace, gate.Claude)
        with self.assertRaisesRegex(gate.GateError, "without a result"):
            self.audit(finished=False)
        orphan = claude_stream().replace('{"type": "result"', '{"type": "user", "message": {"content": [{"type": '
                                         '"tool_result", "tool_use_id": "unknown"}]}}\n{"type": "result"')
        with self.assertRaisesRegex(gate.GateError, "unrecognized tool call"):
            gate.audit(orphan, self.workspace, gate.Claude)

    def test_preflight_needs_a_connected_datadog_server(self):
        with patch.object(gate, "run", return_value=claude_stream(servers=(("datadog", "needs-auth"),), datadog=())):
            with self.assertRaisesRegex(gate.GateError, "needs-auth`.*secwatch login --agent claude"):
                gate.Claude.preflight(self.config)
        with patch.object(gate, "run", return_value=claude_stream()) as run:
            self.assertEqual(gate.Claude.preflight(self.config),
                             ({"datadog"}, {"analyze_datadog_logs", "search_datadog_logs", "execute_code"}))
        self.assertEqual(run.call_args.args[0][-2:], ["--", gate.PROBE])
        self.assertNotIn("--allowedTools", run.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
