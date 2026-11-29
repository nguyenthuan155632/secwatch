"""Install or remove the launchd job that runs `secwatch scan` on a fixed interval."""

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


def render(command, interval, home=None):
    log = str(log_path(home))
    return plistlib.dumps({
        "Label": LABEL,
        "ProgramArguments": [command, "scan"],
        "StartInterval": interval,
        "RunAtLoad": False,
        "StandardOutPath": log,
        "StandardErrorPath": log,
    })


def _launchctl(*args, check=True):
    domain = f"gui/{os.getuid()}"
    return subprocess.run(["launchctl", args[0], domain, *args[1:]], capture_output=True, text=True, check=check)


def install(config, interval=DEFAULT_INTERVAL, home=None):
    if interval < MIN_INTERVAL:
        raise ValueError(f"--interval must be at least {MIN_INTERVAL} seconds")
    if interval <= config.agent_timeout:
        raise ValueError(f"--interval must be longer than agent_timeout_minutes ({config.agent_timeout // 60} min), "
                         "so a stuck agent is stopped before the next tick")
    path = plist_path(home)
    path.parent.mkdir(parents=True, exist_ok=True)
    log_path(home).parent.mkdir(parents=True, exist_ok=True)
    command = program()
    if path.exists():
        _launchctl("bootout", str(path), check=False)
    path.write_bytes(render(command, interval, home))
    try:
        _launchctl("bootstrap", str(path))
    except subprocess.CalledProcessError as error:
        raise RuntimeError(f"launchctl bootstrap failed: {(error.stderr or '').strip() or error.returncode}") from None
    return path, command


def remove(home=None):
    path = plist_path(home)
    if not path.exists():
        return None
    _launchctl("bootout", str(path), check=False)
    path.unlink()
    return path
