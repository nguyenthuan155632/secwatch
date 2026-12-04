"""launchd schedule: plist content, interval limits, reinstall, stop/start, status and removal. launchctl is mocked."""

import plistlib
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from secwatch import schedule
from secwatch.config import Config


class ScheduleTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()
        self.config = Config(state_dir=self.home / "state", workspace=Path("/Users/Shared/x"), agent=Path("/a"),
                             agent_timeout=40 * 60, slack_channel="#security-alerts", config_dir=self.home / "cfg")
        which = patch("secwatch.schedule.shutil.which", return_value="/opt/bin/secwatch")
        which.start()
        self.addCleanup(which.stop)
        run = patch("secwatch.schedule.subprocess.run")
        self.launchctl = run.start()
        self.addCleanup(run.stop)

    def verbs(self):
        return [call.args[0][1] for call in self.launchctl.call_args_list]

    def test_install_writes_the_job_and_loads_it(self):
        path, command = schedule.install(self.config, 3600, home=self.home)
        job = plistlib.loads(path.read_bytes())
        self.assertEqual(path, self.home / "Library" / "LaunchAgents" / "com.secwatch.scan.plist")
        self.assertEqual(job["ProgramArguments"], ["/opt/bin/secwatch", "scan"])
        self.assertEqual(job["StartInterval"], 3600)
        self.assertFalse(job["RunAtLoad"])
        self.assertEqual(job["StandardOutPath"], str(self.home / "Library" / "Logs" / "secwatch.log"))
        self.assertEqual(self.verbs(), ["enable", "bootstrap"])

    def test_install_for_claude_records_the_agent(self):
        import dataclasses
        path, _ = schedule.install(dataclasses.replace(self.config, agent_kind="claude"), 3600, home=self.home)
        self.assertEqual(plistlib.loads(path.read_bytes())["ProgramArguments"],
                         ["/opt/bin/secwatch", "scan", "--agent", "claude"])
        self.launchctl.side_effect = lambda argv, **_: subprocess.CompletedProcess(argv, 113, "", "")
        self.assertEqual(schedule.status(home=self.home)["agent"], "claude")
        schedule.install(self.config, 3600, home=self.home)
        self.assertEqual(schedule.status(home=self.home)["agent"], "cursor")

    def test_reinstall_unloads_the_old_job_first(self):
        schedule.install(self.config, 3600, home=self.home)
        schedule.install(self.config, 7200, home=self.home)
        self.assertEqual(self.verbs(), ["enable", "bootstrap", "bootout", "enable", "bootstrap"])
        self.assertEqual(plistlib.loads(schedule.plist_path(self.home).read_bytes())["StartInterval"], 7200)

    def test_interval_must_exceed_the_agent_timeout_and_the_minimum(self):
        for interval, message in ((300, "at least 600"), (2400, "longer than agent_timeout_minutes")):
            with self.subTest(interval=interval), self.assertRaisesRegex(ValueError, message):
                schedule.install(self.config, interval, home=self.home)
        self.assertFalse(schedule.plist_path(self.home).exists())

    def test_interval_must_be_shorter_than_the_window_limit(self):
        import dataclasses
        config = dataclasses.replace(self.config, max_window=2 * 3600)
        with self.assertRaisesRegex(ValueError, "shorter than max_window_hours"):
            schedule.install(config, 7200, home=self.home)
        schedule.install(config, 3600, home=self.home)

    def test_missing_command_is_reported(self):
        with patch("secwatch.schedule.shutil.which", return_value=None):
            with self.assertRaisesRegex(ValueError, "Install the package first"):
                schedule.install(self.config, 3600, home=self.home)

    def test_bootstrap_failure_is_reported(self):
        def run(argv, **_):
            if argv[1] == "bootstrap":
                raise subprocess.CalledProcessError(5, "launchctl", stderr="Input/output error")
            return subprocess.CompletedProcess(argv, 0, "", "")
        self.launchctl.side_effect = run
        with self.assertRaisesRegex(RuntimeError, "Input/output error"):
            schedule.install(self.config, 3600, home=self.home)

    def test_remove_unloads_and_deletes(self):
        self.assertIsNone(schedule.remove(home=self.home))
        schedule.install(self.config, 3600, home=self.home)
        self.assertEqual(schedule.remove(home=self.home), schedule.plist_path(self.home))
        self.assertFalse(schedule.plist_path(self.home).exists())
        self.assertEqual(self.verbs()[-2:], ["bootout", "enable"])

    def test_stop_disables_then_unloads(self):
        schedule.install(self.config, 3600, home=self.home)
        self.launchctl.reset_mock()
        self.assertEqual(schedule.stop(home=self.home), schedule.plist_path(self.home))
        self.assertEqual(self.verbs(), ["disable", "bootout"])
        self.assertTrue(schedule.plist_path(self.home).exists())

    def test_start_enables_and_loads_only_when_not_loaded(self):
        schedule.install(self.config, 3600, home=self.home)
        self.launchctl.reset_mock()
        self.launchctl.side_effect = lambda argv, **_: subprocess.CompletedProcess(
            argv, 113 if argv[1] == "print" else 0, "", "")
        self.assertTrue(schedule.start(home=self.home))
        self.assertEqual(self.verbs(), ["enable", "print", "bootstrap"])
        self.launchctl.reset_mock()
        self.launchctl.side_effect = lambda argv, **_: subprocess.CompletedProcess(argv, 0, "", "")
        self.assertFalse(schedule.start(home=self.home))
        self.assertEqual(self.verbs(), ["enable", "print"])

    def test_stop_and_start_need_an_installed_job(self):
        for action in (schedule.stop, schedule.start):
            with self.subTest(action=action.__name__), self.assertRaisesRegex(ValueError, "schedule install"):
                action(home=self.home)
        self.launchctl.assert_not_called()

    def test_status_reads_launchd_state(self):
        schedule.install(self.config, 3600, home=self.home)
        outputs = {
            "print-disabled": (0, 'disabled services = {\n\t\t"com.secwatch.scan" => disabled\n}\n'),
            "print": (0, "gui/501/com.secwatch.scan = {\n\tstate = running\n\tpid = 42\n"
                         "\tlast exit code = 0\n\tendpoints = {\n\t\tstate = active\n\t}\n}\n"),
        }
        self.launchctl.side_effect = lambda argv, **_: subprocess.CompletedProcess(argv, *outputs[argv[1]], "")
        info = schedule.status(home=self.home)
        self.assertEqual((info["installed"], info["interval"], info["loaded"], info["enabled"]), (True, 3600, True, False))
        self.assertEqual((info["state"], info["pid"], info["last_exit"]), ("running", "42", "0"))

    def test_status_when_not_installed_or_loaded(self):
        self.launchctl.side_effect = lambda argv, **_: subprocess.CompletedProcess(argv, 113, "", "")
        info = schedule.status(home=self.home)
        self.assertEqual((info["installed"], info["loaded"], info["enabled"], info["state"]), (False, False, True, None))


if __name__ == "__main__":
    unittest.main()
