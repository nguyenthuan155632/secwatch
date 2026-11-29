"""launchd schedule: plist content, interval limits, reinstall and removal. launchctl is mocked."""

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
        self.assertEqual(self.verbs(), ["bootstrap"])

    def test_reinstall_unloads_the_old_job_first(self):
        schedule.install(self.config, 3600, home=self.home)
        schedule.install(self.config, 7200, home=self.home)
        self.assertEqual(self.verbs(), ["bootstrap", "bootout", "bootstrap"])
        self.assertEqual(plistlib.loads(schedule.plist_path(self.home).read_bytes())["StartInterval"], 7200)

    def test_interval_must_exceed_the_agent_timeout_and_the_minimum(self):
        for interval, message in ((300, "at least 600"), (2400, "longer than agent_timeout_minutes")):
            with self.subTest(interval=interval), self.assertRaisesRegex(ValueError, message):
                schedule.install(self.config, interval, home=self.home)
        self.assertFalse(schedule.plist_path(self.home).exists())

    def test_missing_command_is_reported(self):
        with patch("secwatch.schedule.shutil.which", return_value=None):
            with self.assertRaisesRegex(ValueError, "Install the package first"):
                schedule.install(self.config, 3600, home=self.home)

    def test_bootstrap_failure_is_reported(self):
        self.launchctl.side_effect = subprocess.CalledProcessError(5, "launchctl", stderr="Input/output error")
        with self.assertRaisesRegex(RuntimeError, "Input/output error"):
            schedule.install(self.config, 3600, home=self.home)

    def test_remove_unloads_and_deletes(self):
        self.assertIsNone(schedule.remove(home=self.home))
        schedule.install(self.config, 3600, home=self.home)
        self.assertEqual(schedule.remove(home=self.home), schedule.plist_path(self.home))
        self.assertFalse(schedule.plist_path(self.home).exists())
        self.assertEqual(self.verbs()[-1], "bootout")


if __name__ == "__main__":
    unittest.main()
