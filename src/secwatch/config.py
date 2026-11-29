"""Runtime configuration.

Secrets live in the operator config directory, outside both the installed package and the agent
workspace. The agent workspace must sit outside the home directory so one permission rule can deny the
agent every file under home (reports, credentials, Cursor state, this config directory).
"""

import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path

CONFIG_DIR = Path.home() / ".config" / "secwatch"
DEFAULT_AGENT = Path.home() / ".local" / "bin" / "agent"
DEFAULT_WORKSPACE = Path("/Users/Shared/secwatch/workspace")
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "secwatch"
DEFAULT_TIMEOUT_MINUTES = 40  # Below the hourly schedule, so a stuck agent never blocks the next tick.
KEYS = {"slack_channel", "agent", "workspace", "agent_timeout_minutes", "state_dir"}


@dataclass(frozen=True)
class Config:
    state_dir: Path
    workspace: Path
    agent: Path
    agent_timeout: int
    slack_channel: str
    config_dir: Path

    @property
    def playbook_overrides(self):
        """Site-specific playbook files that replace the packaged defaults of the same name."""
        return self.config_dir / "playbook"

    @property
    def reports(self):
        return self.state_dir / "reports"

    def slack_token(self):
        return read_secret(self.config_dir / "slack.token")


def read_secret(path):
    """Read a one-line secret that only the scheduler account can read."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd) as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise PermissionError(f"{path} must be a regular file owned by you with mode 0600")
        value = handle.read().strip()
    if not value or "\n" in value:
        raise ValueError(f"{path} must contain exactly one line")
    return value


def load(config_dir=CONFIG_DIR, home=None):
    path = config_dir / "config.json"
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    if not isinstance(data, dict) or data.keys() - KEYS:
        raise ValueError(f"{path} accepts only: {', '.join(sorted(KEYS))}")
    channel = data.get("slack_channel")
    if not isinstance(channel, str) or not channel:
        raise ValueError(f"Set slack_channel in {path}")
    timeout = data.get("agent_timeout_minutes", DEFAULT_TIMEOUT_MINUTES)
    if not isinstance(timeout, int) or not 5 <= timeout <= 59:
        raise ValueError("agent_timeout_minutes must be an integer between 5 and 59")
    workspace = Path(data.get("workspace", DEFAULT_WORKSPACE)).expanduser().absolute()
    home = Path(home or Path.home()).resolve()
    if workspace.resolve() == home or home in workspace.resolve().parents:
        raise ValueError("The agent workspace must be outside the home directory")
    state_dir = Path(data.get("state_dir", DEFAULT_STATE_DIR)).expanduser().absolute()
    if state_dir.resolve() == workspace.resolve() or workspace.resolve() in state_dir.resolve().parents:
        raise ValueError("state_dir must be outside the agent workspace")
    return Config(
        state_dir=state_dir,
        workspace=workspace,
        agent=Path(data.get("agent", DEFAULT_AGENT)).expanduser(),
        agent_timeout=timeout * 60,
        slack_channel=channel,
        config_dir=config_dir,
    )
