"""launchd schedule: plist content, interval limits, reinstall, stop/start, status and removal. launchctl is mocked."""

import dataclasses
import io
import os
import plistlib
import subprocess
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import patch

from secwatch import cli, gate, schedule
from secwatch.config import Config
from secwatch.report import JST, UTC, parse_utc
from tests.support import ScanTestCase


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


NOW = parse_utc("2026-11-28T12:00:00Z")


def launchd(loaded, disabled=False):
    """A fake `launchctl` for a job that is loaded or not."""
    def run(argv, **_):
        if argv[1] == "print-disabled":
            return subprocess.CompletedProcess(argv, 0, '\t"com.secwatch.scan" => disabled\n' if disabled else "", "")
        return subprocess.CompletedProcess(argv, 0 if loaded else 113, "\tstate = waiting\n" if loaded else "", "")
    return run


def add_report(reports, end, form="%Y-%m-%dT%H%M%S+0900.md"):
    reports.mkdir(parents=True, exist_ok=True)
    (reports / end.astimezone(JST).strftime(form)).write_text("report")


class HealthTest(unittest.TestCase):
    setUp = ScheduleTest.setUp

    def install(self, interval=3600, age=timedelta(days=30)):
        path, _ = schedule.install(self.config, interval, home=self.home)
        os.utime(path, ((NOW - age).timestamp(),) * 2)

    def describe(self):
        return schedule.describe(self.config, NOW, home=self.home)

    def warning(self):
        return schedule.stale_warning(self.config, NOW, home=self.home)

    def test_loaded_job_with_a_fresh_report_has_no_problem(self):
        self.install()
        add_report(self.config.reports, NOW - timedelta(minutes=50))
        self.launchctl.side_effect = launchd(loaded=True)
        self.assertEqual(self.describe(), [f"schedule: {schedule.plist_path(self.home)}, every 3600 s", "launchd: job loaded",
                                           "latest full report: ends 2026-11-28 20:10 JST (50m ago)"])
        self.assertEqual(self.warning(), "")

    def test_plist_without_a_loaded_job_and_an_old_report_are_flagged(self):
        self.install()
        add_report(self.config.reports, NOW - timedelta(days=8))
        self.launchctl.side_effect = launchd(loaded=False)
        lines = self.describe()
        self.assertEqual(lines[1], "launchd: PROBLEM: the plist exists but the job is NOT LOADED, so no scheduled scan runs. "
                                   "Run `secwatch schedule start`")
        self.assertEqual(lines[2], "latest full report: ends 2026-11-20 21:00 JST (8d ago). PROBLEM: STALE, "
                                   "the schedule should produce one within 180 min")
        self.launchctl.side_effect = launchd(loaded=False, disabled=True)
        self.assertIn("NOT LOADED (stopped with `secwatch schedule stop`)", self.describe()[1])

    def test_unloaded_job_is_flagged_while_the_report_is_still_fresh(self):
        self.install()
        add_report(self.config.reports, NOW - timedelta(minutes=50))
        self.launchctl.side_effect = launchd(loaded=False)
        self.assertIn("NOT LOADED", self.describe()[1])
        self.assertNotIn("STALE", self.describe()[2])

    def test_without_a_plist_nothing_is_a_problem(self):
        add_report(self.config.reports, NOW - timedelta(days=8))
        self.launchctl.side_effect = launchd(loaded=False)
        self.assertEqual(self.describe(), ["schedule: not installed (optional: `secwatch schedule install`)",
                                           "latest full report: ends 2026-11-20 21:00 JST (8d ago)"])
        self.assertEqual(self.warning(), "")

    def test_job_loaded_without_its_plist_is_flagged(self):
        self.launchctl.side_effect = launchd(loaded=True)
        self.assertIn("is missing", self.describe()[0])

    def test_stale_after_three_intervals_plus_the_settle_time(self):
        self.config = dataclasses.replace(self.config, settle=300)
        self.install(7200)
        add_report(self.config.reports, NOW - timedelta(hours=6, minutes=5))
        self.assertEqual(self.warning(), "")
        self.config = dataclasses.replace(self.config, settle=299)
        self.assertIn("2026-11-28 14:55 JST (6h ago)", self.warning())

    def test_scoped_reports_do_not_count_and_the_scope_does_not_matter(self):
        self.install()
        full = self.config
        self.config = dataclasses.replace(full, services=("storefront*",))
        add_report(self.config.reports, NOW)
        add_report(full.reports, NOW - timedelta(days=8))
        self.assertIn("(8d ago)", self.warning())
        add_report(full.reports, NOW - timedelta(hours=1), "%Y-%m-%dT%H%M+0900.md")
        self.assertEqual(self.warning(), "")

    def test_before_the_first_report_the_installation_time_counts(self):
        self.install(age=timedelta(minutes=30))
        self.assertEqual(self.warning(), "")
        self.install(age=timedelta(days=1))
        self.assertIn("never published a report", self.warning())

    def test_unreadable_state_is_reported_and_never_raised(self):
        self.install()
        self.launchctl.side_effect = FileNotFoundError("launchctl")
        self.assertIn("could not be read", self.describe()[0])
        path = schedule.plist_path(self.home)
        path.write_text("<plist><broken")
        os.utime(path, ((NOW - timedelta(days=30)).timestamp(),) * 2)
        self.assertIn("not a valid plist", self.describe()[0])
        self.assertIn("never published a report", self.warning())


class StaleWarningCommandTest(ScanTestCase):
    def setUp(self):
        super().setUp()
        self.plist = schedule.plist_path()
        self.plist.write_bytes(schedule.render("/bin/secwatch", 3600, self.root))
        add_report(self.reports, datetime.now(UTC) - timedelta(days=8))
        run = patch("secwatch.schedule.subprocess.run", side_effect=launchd(loaded=False))
        self.launchctl = run.start()
        self.addCleanup(run.stop)

    def cli(self, *argv):
        """Run a command. Return its (stdout, stderr)."""
        with patch("secwatch.cli.settings.load", return_value=self.config), patch("secwatch.cli.scanner.run"), \
                patch("secwatch.cli.store.sync"), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            cli.main(list(argv))
        return out.getvalue(), err.getvalue()

    def test_scoped_scan_and_incidents_warn_in_one_line(self):
        for argv in (("scan", "--service", "storefront*"), ("incidents",)):
            with self.subTest(argv=argv):
                out, err = self.cli(*argv)
                self.assertRegex(err, r"\AWarning: the scheduled full scan is stale\. .*\(8d ago\).*\n\Z")
                self.assertNotIn("Warning", out)
        self.launchctl.assert_not_called()

    def test_full_scan_fresh_report_or_no_plist_does_not_warn(self):
        self.assertEqual(self.cli("scan")[1], "")
        self.plist.unlink()
        self.assertEqual(self.cli("incidents")[1], "")
        self.plist.write_bytes(schedule.render("/bin/secwatch", 3600, self.root))
        add_report(self.reports, datetime.now(UTC) - timedelta(minutes=10))
        self.assertEqual(self.cli("scan", "--service", "storefront*")[1], "")

    def test_doctor_shows_the_schedule_even_when_the_datadog_check_fails(self):
        with patch("secwatch.cli.settings.load", return_value=self.config), redirect_stdout(io.StringIO()) as out, \
                patch("secwatch.cli.gate.backend", side_effect=gate.GateError("requires_authentication")), \
                self.assertRaisesRegex(SystemExit, "requires_authentication"):
            cli.main(["doctor"])
        self.assertIn("NOT LOADED", out.getvalue())
        self.assertIn("STALE", out.getvalue())


if __name__ == "__main__":
    unittest.main()
