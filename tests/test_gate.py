"""Datadog gate units: process control, permission rules and tool-call audit."""

import os
import tempfile
import time
import unittest
from pathlib import Path

from secwatch import gate
from tests.support import datadog_call, tool_call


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


if __name__ == "__main__":
    unittest.main()
