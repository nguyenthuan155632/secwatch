"""Service inventory: parsing, cache, matching and the gated agent run."""

import fcntl
import json
import re
from datetime import timedelta
from pathlib import Path

from secwatch import gate, services
from secwatch.report import parse_utc
from tests.support import ScanTestCase, datadog_call, tool_call

NOW = parse_utc("2026-12-08T03:00:00Z")
TABLE = ("| service | sources | logs | spans |\n| --- | --- | --- | --- |\n"
         "| accounts | ruby, nginx | 1200345 | 88000 |\n| `storefront` | ruby | 5400 | 310 |\n"
         "| storefront-web | - | 0 | 42 |\n")


class ServicesTest(ScanTestCase):
    def fake_agent(self, command, cwd, timeout):
        if command[1:3] == ["mcp", "list"] or command[1:] == ["mcp", "list-tools", "datadog"]:
            return super().fake_agent(command, cwd, timeout)
        self.prompts.append((command[-1], timeout))
        (Path(cwd) / gate.DRAFT).write_text(self.table)
        return "\n".join([datadog_call(), tool_call("editToolCall", {"path": str(Path(cwd) / gate.DRAFT)})])

    def setUp(self):
        super().setUp()
        self.prompts, self.table = [], TABLE

    def test_discovery_runs_one_gated_inventory_and_saves_it(self):
        rows, fetched = services.discover(self.config, NOW)
        self.assertEqual([row["service"] for row in rows], ["accounts", "storefront", "storefront-web"])
        self.assertEqual(rows[0], {"service": "accounts", "sources": "ruby, nginx", "logs": 1200345, "spans": 88000})
        prompt, timeout = self.prompts[0]
        self.assertIn("env:production", prompt)
        self.assertIn("ending 2026-12-08T03:00:00Z", prompt)
        self.assertEqual(timeout, 60)  # Never longer than the configured agent timeout.
        self.assertEqual(sorted(path.name for path in self.config.workspace.iterdir() if path.name != ".cursor"),
                         ["playbook", "report.md"])
        self.assertEqual(list((self.config.workspace / "playbook").iterdir()), [])
        self.assertEqual(services.cached(self.config), (rows, NOW))
        self.assertEqual(services.cache_path(self.config).stat().st_mode & 0o777, 0o600)

    def test_saved_list_is_reused_until_refresh(self):
        services.cache_path(self.config).parent.mkdir(parents=True, exist_ok=True)
        services.cache_path(self.config).write_text(json.dumps({"fetched_utc": "2026-12-01T00:00:00Z", "services": [
            {"service": "old-service", "sources": "-", "logs": 1, "spans": 0}]}))
        services.show(self.config, None, refresh=False)
        self.assertEqual(self.prompts, [])
        services.show(self.config, None, refresh=True)
        self.assertEqual(len(self.prompts), 1)
        self.assertEqual(services.cached(self.config)[0][0]["service"], "accounts")

    def test_inventory_without_rows_or_reads_is_an_error_and_keeps_the_saved_list(self):
        self.table = "No services."
        with self.assertRaisesRegex(ValueError, "no service inventory"):
            services.discover(self.config, NOW)
        self.assertIsNone(services.cached(self.config))

    def test_running_scan_blocks_discovery(self):
        self.config.state_dir.mkdir(parents=True, exist_ok=True)
        with (self.config.state_dir / "run.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(RuntimeError, "A scan is running"):
                services.discover(self.config, NOW)
        self.assertEqual(self.prompts, [])

    def test_text_matches_anywhere_and_a_wildcard_matches_the_whole_name(self):
        rows = services.parse(TABLE)
        names = lambda pattern: re.findall(r"^(storefront[\w-]*) ", services.render(rows, NOW, pattern, NOW), re.M)
        self.assertEqual(names("front"), ["storefront", "storefront-web"])
        self.assertEqual(names("storefront*"), ["storefront", "storefront-web"])
        self.assertEqual(names("front*"), [])
        self.assertEqual(names("Storefront*"), ["storefront", "storefront-web"])
        self.assertEqual(names("*-web"), ["storefront-web"])
        self.assertIn("No service matches `billing`. 3 services are known", services.render(rows, NOW, "billing", NOW))
        self.assertIn("older than 7 days", services.render(rows, NOW - timedelta(days=8), None, NOW))
