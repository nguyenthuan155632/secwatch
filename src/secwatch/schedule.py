"""Install, stop, start, inspect or remove the launchd job that runs `secwatch scan` on a fixed interval.

`stop` disables the job as well as unloading it, so it stays stopped across logins and reboots
until `start` (or a reinstall) enables it again.

An installed job can also be missing from launchd without anyone stopping it. `describe` shows that in
`doctor`, and `stale_warning` and `scope_note` tell whoever reads a scoped scan that the full scan has gone quiet.
"""

import os
import plistlib
import shutil
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from xml.parsers.expat import ExpatError

from secwatch import store
from secwatch.report import JST, REPORT_NAME, UTC, UTC_FORMAT

LABEL = "com.secwatch.scan"
DEFAULT_INTERVAL = 3600
MIN_INTERVAL = 600
STALE_INTERVALS = 3  # One missed or slow scan is normal. Three intervals without a report are not.


def plist_path(home=None):
    return Path(home or Path.home()) / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def log_path(home=None):
    return Path(home or Path.home()) / "Library" / "Logs" / "secwatch.log"


def program():
    """Absolute path of the installed command. Not resolved, so `pipx upgrade` keeps it valid."""
    found = shutil.which("secwatch")
    if not found:
        raise ValueError("No `secwatch` command on PATH. Install the package first, for example with pipx.")
    return str(Path(found).absolute())


def render(command, interval, home=None, agent="cursor", slack=True):
    log = str(log_path(home))
    return plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": [command, "scan", *(["--agent", agent] if agent != "cursor" else []),
                             *([] if slack else ["--no-slack"])],
        "StartInterval": interval,
        "RunAtLoad": False,
        "StandardOutPath": log,
        "StandardErrorPath": log,
    })


def domain():
    return f"gui/{os.getuid()}"


def service():
    return f"{domain()}/{LABEL}"


def _launchctl(verb, target, *args, check=True):
    return subprocess.run(["launchctl", verb, target, *args], capture_output=True, text=True, check=check)


def _bootstrap(path):
    try:
        _launchctl("bootstrap", domain(), str(path))
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"launchctl bootstrap failed: {(error.stderr or '').strip() or error.returncode}") from None


def _installed(home):
    path = plist_path(home)
    if not path.exists():
        raise ValueError("No schedule installed. Run `secwatch schedule install` first.")
    return path


def _loaded():
    return _launchctl("print", service(), check=False).returncode == 0


def install(config, interval=DEFAULT_INTERVAL, home=None):
    """Write and load the job. It runs the scan with the agent selected in `config.agent_kind`."""
    if interval < MIN_INTERVAL:
        raise ValueError(f"--interval must be at least {MIN_INTERVAL} seconds")
    if interval <= config.agent_timeout:
        raise ValueError(f"--interval must be longer than agent_timeout_minutes ({config.agent_timeout // 60} min), "
                         "so a stuck agent is stopped before the next tick")
    if config.max_window and interval >= config.max_window:
        raise ValueError(f"--interval must be shorter than max_window_hours ({config.max_window // 3600} h), "
                         "or every scan would skip part of its window")
    path = plist_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    log_path(home).parent.mkdir(parents=True, exist_ok=True)
    command = program()
    if path.exists():
        _launchctl("bootout", domain(), str(path), check=False)
    path.write_bytes(render(command, interval, home, config.agent_kind, config.slack))
    _launchctl("enable", service(), check=False)
    _bootstrap(path)
    return path, command


def stop(home=None):
    """Disable and unload the job. A scan in progress is terminated; its window is retried after `start`."""
    path = _installed(home)
    _launchctl("disable", service(), check=False)
    _launchctl("bootout", domain(), str(path), check=False)
    return path


def start(home=None):
    """Enable and load the job. Returns False when it was already loaded. The first scan runs after one interval."""
    path = _installed(home)
    _launchctl("enable", service(), check=False)
    if _loaded():
        return False
    _bootstrap(path)
    return True


def _job(path):
    try:
        return plistlib.loads(path.read_bytes())
    except ExpatError as error:
        raise ValueError(f"{path} is not a valid plist: {error}") from None


def status(home=None):
    """Plist and launchd state of the job, read without changing anything."""
    path = plist_path(home)
    info = {"plist": path, "installed": path.exists(), "interval": None, "agent": None, "loaded": False, "enabled": True,
            "state": None, "pid": None, "last_exit": None}
    if path.exists():
        job = _job(path)
        arguments = job.get("ProgramArguments", [])
        info["interval"] = job.get("StartInterval")
        info["agent"] = arguments[arguments.index("--agent") + 1] if "--agent" in arguments[:-1] else "cursor"
        info["slack"] = "--no-slack" not in arguments
    disabled = _launchctl("print-disabled", domain(), check=False).stdout or ""
    for line in disabled.splitlines():
        if line.strip().startswith(f'"{LABEL}"'):
            info["enabled"] = line.split("=>")[-1].strip() in ("enabled", "false")
    shown = _launchctl("print", service(), check=False)
    if shown.returncode == 0:
        info["loaded"] = True
        keys = {"state": "state", "pid": "pid", "last exit code": "last_exit"}
        for line in shown.stdout.splitlines():
            if line.startswith("\t") and not line.startswith("\t\t") and " = " in line:
                key, value = line.strip().split(" = ", 1)
                if key in keys:
                    info[keys[key]] = value
    return info


def last_full_scan(config):
    """Window end of the latest full-scan report, or None. A scoped scan's own reports never count."""
    names = [path.name for path in (config.state_dir / "reports").glob("*.md") if REPORT_NAME.fullmatch(path.name)]
    if not names:
        return None
    stamp = max(names).removesuffix("+0900.md")
    return datetime.strptime(stamp, "%Y-%m-%dT%H%M%S" if len(stamp) == 17 else "%Y-%m-%dT%H%M").replace(tzinfo=JST)


def stale_after(config, home=None):
    """Age at which the latest full report is stale. A window ends `settle_minutes` before its scan starts."""
    try:
        interval = _job(plist_path(home)).get("StartInterval") or DEFAULT_INTERVAL
    except (OSError, ValueError):
        interval = DEFAULT_INTERVAL
    return timedelta(seconds=STALE_INTERVALS * interval + config.settle)


def is_stale(config, now, home=None):
    """True when a schedule is installed but no full scan has reported for too long.

    Before the first report, the time counts from the installation. Without a plist nothing is
    expected, so nothing is stale. Reads files only; launchd is not asked.
    """
    path = plist_path(home)
    if not path.exists():
        return False
    since = last_full_scan(config) or datetime.fromtimestamp(path.stat().st_mtime, UTC)
    return now - since > stale_after(config, home)


def _when(moment, now):
    return f"{moment.astimezone(JST):%Y-%m-%d %H:%M} JST ({store.age(moment.astimezone(UTC).strftime(UTC_FORMAT), now)} ago)"


def stale_warning(config, now, home=None):
    """One line for the terminal when the full scan is stale, otherwise ""."""
    if not is_stale(config, now, home):
        return ""
    last = last_full_scan(config)
    return ("Warning: the scheduled full scan is stale. " + (
        f"Its latest report ends {_when(last, now)}, and production as a whole has not been reviewed since."
        if last else "It is installed but has never published a report.") + " Run `secwatch doctor`.")


def scope_note(config, now, home=None):
    """The line a scoped scan adds to its Slack message when the full scan is stale, otherwise ""."""
    if not config.services or not is_stale(config, now, home):
        return ""
    last = last_full_scan(config)
    return "\n\n" + (
        f"_The last full scan ran to {_when(last, now)}. The rest of production has not been reviewed since._" if last else
        "_The scheduled full scan has never published a report. The rest of production has not been reviewed._")


def describe(config, now, home=None):
    """Lines for `doctor`: the plist, what launchd says about the job, and the latest full report."""
    try:
        info = status(home)
    except (OSError, ValueError) as error:
        lines = [f"schedule: PROBLEM: state could not be read ({error})"]
    else:
        if info["installed"]:
            lines = [f"schedule: {info['plist']}, every {info['interval']} s"]
            if info["loaded"]:
                lines.append("launchd: job loaded")
            else:
                reason = "" if info["enabled"] else " (stopped with `secwatch schedule stop`)"
                lines.append(f"launchd: PROBLEM: the plist exists but the job is NOT LOADED{reason}, so no scheduled scan "
                             "runs. Run `secwatch schedule start`")
        elif info["loaded"]:
            lines = [f"schedule: PROBLEM: launchd has the job loaded but {info['plist']} is missing. "
                     "Run `secwatch schedule install`"]
        else:
            lines = ["schedule: not installed (optional: `secwatch schedule install`)"]
    last = last_full_scan(config)
    line = f"latest full report: {'ends ' + _when(last, now) if last else 'none yet'}"
    if is_stale(config, now, home):
        minutes = int(stale_after(config, home).total_seconds() // 60)
        line += f". PROBLEM: STALE, the schedule should produce one within {minutes} min"
    return [*lines, line]


def remove(home=None):
    path = plist_path(home)
    if not path.exists():
        return None
    _launchctl("bootout", domain(), str(path), check=False)
    _launchctl("enable", service(), check=False)
    path.unlink()
    return path
