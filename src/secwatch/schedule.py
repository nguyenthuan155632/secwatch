"""Install, stop, start, inspect or remove the launchd job that runs `secwatch scan` on a fixed interval.

`stop` disables the job as well as unloading it, so it stays stopped across logins and reboots
until `start` (or a reinstall) enables it again.
"""

import os
import plistlib
import shutil
import subprocess
from pathlib import Path

LABEL = "com.secwatch.scan"
DEFAULT_INTERVAL = 3600
MIN_INTERVAL = 600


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


def status(home=None):
    """Plist and launchd state of the job, read without changing anything."""
    path = plist_path(home)
    info = {"plist": path, "installed": path.exists(), "interval": None, "agent": None, "loaded": False, "enabled": True,
            "state": None, "pid": None, "last_exit": None}
    if path.exists():
        job = plistlib.loads(path.read_bytes())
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


def remove(home=None):
    path = plist_path(home)
    if not path.exists():
        return None
    _launchctl("bootout", domain(), str(path), check=False)
    _launchctl("enable", service(), check=False)
    path.unlink()
    return path
