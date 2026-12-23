"""Operator configuration, secret handling and Slack retry."""

import io
from urllib.parse import parse_qs
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from secwatch import config, notify


class ConfigTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.home = self.root / "home"
        self.home.mkdir()

    def write(self, **data):
        (self.root / "config.json").write_text(json.dumps(data))

    def test_defaults_and_workspace_outside_home(self):
        self.write(slack_channel="#security", workspace=str(self.root / "ws"))
        loaded = config.load(self.root, home=self.home)
        self.assertEqual(loaded.agent_timeout, 40 * 60)
        self.assertEqual(loaded.reports, config.DEFAULT_STATE_DIR / "reports")
        self.assertEqual(loaded.playbook_overrides, self.root / "playbook")
        self.assertEqual((loaded.model, loaded.settle, loaded.experiment_hours), ("", 5 * 60, 24))
        self.assertEqual((loaded.agent_kind, loaded.claude, loaded.claude_model),
                         ("cursor", config.DEFAULT_CLAUDE, ""))
        self.assertEqual(loaded.datadog_mcp_url, config.DEFAULT_DATADOG_MCP_URL)
        self.assertEqual(loaded.max_window, 2 * 3600)
        self.assertEqual((loaded.indicators, loaded.recheck_days, loaded.alert_severity), ("store", 30, "medium"))

    def test_model_and_settle_time_are_validated(self):
        self.write(slack_channel="#security", workspace=str(self.root / "ws"), model="some-model", settle_minutes=0)
        loaded = config.load(self.root, home=self.home)
        self.assertEqual((loaded.model, loaded.settle), ("some-model", 0))
        for bad in ({"model": "--yolo"}, {"model": 5}, {"claude_model": "--x"}, {"max_window_hours": 169}, {"max_window_hours": True}, {"datadog_mcp_url": "http://x"}, {"settle_minutes": 31}, {"settle_minutes": "5"},
                    {"experiment_interval_hours": -1}, {"experiment_interval_hours": 169},
                    {"indicators": "everywhere"}, {"indicators": True},
                    {"recheck_days": -1}, {"recheck_days": 366}, {"recheck_days": True},
                    {"alert_severity": "high"}, {"alert_severity": 1}):
            self.write(slack_channel="#security", workspace=str(self.root / "ws"), **bad)
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                config.load(self.root, home=self.home)

    def test_state_dir_is_configurable_but_never_inside_the_workspace(self):
        self.write(slack_channel="#security", workspace=str(self.root / "ws"), state_dir=str(self.root / "state"))
        self.assertEqual(config.load(self.root, home=self.home).reports, self.root / "state" / "reports")
        self.write(slack_channel="#security", workspace=str(self.root / "ws"), state_dir=str(self.root / "ws" / "s"))
        with self.assertRaisesRegex(ValueError, "outside the agent workspace"):
            config.load(self.root, home=self.home)

    def test_workspace_inside_home_is_rejected(self):
        self.write(slack_channel="#security", workspace=str(self.home / "ws"))
        with self.assertRaisesRegex(ValueError, "outside the home directory"):
            config.load(self.root, home=self.home)

    def test_unknown_keys_missing_channel_and_long_timeout_are_rejected(self):
        for data, message in (({"slack_channel": "#s", "gateway": "x"}, "accepts only"),
                              ({}, "Set slack_channel"),
                              ({"slack_channel": "#s", "agent_timeout_minutes": 75}, "between 5 and 59")):
            with self.subTest(data=data):
                (self.root / "config.json").write_text(json.dumps(data))
                with self.assertRaisesRegex(ValueError, message):
                    config.load(self.root, home=self.home)

    def test_secret_must_be_private_regular_file(self):
        secret = self.root / "slack.token"
        secret.write_text("xoxb-1\n")
        os.chmod(secret, 0o644)
        with self.assertRaisesRegex(PermissionError, "mode 0600"):
            config.read_secret(secret)
        os.chmod(secret, 0o600)
        self.assertEqual(config.read_secret(secret), "xoxb-1")
        link = self.root / "link.token"
        link.symlink_to(secret)
        with self.assertRaises(OSError):
            config.read_secret(link)


class CommentTest(unittest.TestCase):
    TEXT = """{
  // Where reports go.
  "slack_channel": "#alerts",   // a trailing note
  "datadog_mcp_url": "https://mcp.example.com/v1/mcp",  /* the // in the URL stays */
  /* A block
     over two lines. */
  "investigate": 2,  // comma before a comment, then the end
}
"""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp())

    def test_comments_and_a_trailing_comma_are_accepted_in_either_file_name(self):
        for name in ("config.json", "config.jsonc"):
            (self.root / name).write_text(self.TEXT)
            loaded = config.load(self.root, home=self.root)
            self.assertEqual((loaded.slack_channel, loaded.datadog_mcp_url, loaded.investigate),
                             ("#alerts", "https://mcp.example.com/v1/mcp", 2))
            (self.root / name).unlink()
        self.assertEqual(json.loads(config.plain('{"a": "x // y, /* z */", "b": [1, 2,], }')), {"a": "x // y, /* z */", "b": [1, 2]})

    def test_both_files_or_broken_text_are_refused_with_the_place(self):
        (self.root / "config.jsonc").write_text(self.TEXT.replace('"investigate": 2,', '"investigate": 2 "x"'))
        with self.assertRaisesRegex(ValueError, r"config\.jsonc is not valid JSON, line 7"):
            config.load(self.root, home=self.root)
        (self.root / "config.json").write_text(self.TEXT)
        with self.assertRaisesRegex(ValueError, "Keep one of"):
            config.load(self.root, home=self.root)


class ExampleTest(unittest.TestCase):
    def test_annotated_example_in_the_readme_loads_and_names_every_setting(self):
        text = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
        example = text.split("### Annotated example")[1].split("```jsonc\n")[1].split("\n```")[0]
        data = json.loads(config.plain(example))
        self.assertEqual(config.KEYS - set(data), {"agent", "claude_path", "workspace", "state_dir"})
        self.assertEqual(set(data["cloud_logs"]), config.cloud.KEYS)
        root = Path(tempfile.mkdtemp())
        (root / "config.jsonc").write_text(example)
        self.assertEqual(config.load(root, home=root).cloud_logs["athena_databases"], ["edge_logs"])


class NotifyTest(unittest.TestCase):
    def test_transient_failure_is_retried_once(self):
        responses = [OSError("reset"), io.BytesIO(b'{"ok":true}')]
        with patch("secwatch.notify.urlopen", side_effect=responses) as slack, patch("secwatch.notify.time.sleep"):
            notify.post("token", "#c", "hello")
        self.assertEqual(slack.call_count, 2)

    def test_no_slack_message_names_the_agent_or_a_model(self):
        sent = []
        reply = lambda request, **kw: sent.append(parse_qs(request.data.decode())["text"][0]) or io.BytesIO(b'{"ok":true,"ts":"1.0"}')
        with patch("secwatch.notify.urlopen", side_effect=reply):
            notify.post("token", "#c", "Datadog MCP status is `pending` for Claude CLI. Run `secwatch login --agent claude`. "
                        "Cursor Agent and cursor-agent failed; Anthropic said so; model grok-4-fast, opus. "
                        "Crawlers ClaudeBot, Claude-User and anthropic-ai read pages with a database cursor; magnum opus-like.",
                        hide=("grok-4-fast", "opus", ""))
        self.assertEqual(sent, ["Datadog MCP status is `pending` for the scanner. Run the scanner's own command. "
                                "the scanner and the scanner failed; the scanner said so; model the model, the model. "
                                "Crawlers ClaudeBot, Claude-User and anthropic-ai read pages with a database cursor; magnum opus-like."])

    def test_permanent_failure_is_not_retried(self):
        with patch("secwatch.notify.urlopen", return_value=io.BytesIO(b'{"ok":false,"error":"invalid_auth"}')) as slack:
            with self.assertRaisesRegex(RuntimeError, "invalid_auth"):
                notify.post("token", "#c", "hello")
        self.assertEqual(slack.call_count, 1)

    def test_token_check_uses_auth_test_and_posts_nothing(self):
        reply = io.BytesIO(b'{"ok":true,"team":"Example","user":"secwatch-bot"}')
        with patch("secwatch.notify.urlopen", return_value=reply) as slack:
            self.assertEqual(notify.check("token"), ("Example", "secwatch-bot"))
        self.assertTrue(slack.call_args.args[0].full_url.endswith("/auth.test"))

    def test_invalid_token_fails_the_check(self):
        with patch("secwatch.notify.urlopen", return_value=io.BytesIO(b'{"ok":false,"error":"invalid_auth"}')):
            with self.assertRaisesRegex(RuntimeError, "token check failed \\(invalid_auth\\)"):
                notify.check("token")


class ServicePatternTest(unittest.TestCase):
    def test_patterns_are_sorted_and_deduplicated(self):
        self.assertEqual(config.service_patterns(["storefront*", "a.b_c-1", "storefront*"]),
                         ("a.b_c-1", "storefront*"))
        self.assertEqual(config.service_patterns([]), ())

    def test_values_that_are_not_service_names_are_rejected(self):
        for value in ("*", "**", "", "a b", "service:x", "x OR y", "-rf", "a/b", "é", "x" * 101):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "--service"):
                config.service_patterns([value])
        with self.assertRaisesRegex(ValueError, "at most 20"):
            config.service_patterns([f"s{number}" for number in range(21)])


if __name__ == "__main__":
    unittest.main()
