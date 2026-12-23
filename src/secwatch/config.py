"""Runtime configuration.

Secrets live in the operator config directory, outside both the installed package and the agent
workspace. The agent workspace must sit outside the home directory so one permission rule can deny the
agent every file under home (reports, credentials, Cursor state, this config directory).
"""

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

from secwatch import cloud

CONFIG_DIR = Path.home() / ".config" / "secwatch"
DEFAULT_AGENT = Path.home() / ".local" / "bin" / "agent"
DEFAULT_CLAUDE = Path.home() / ".local" / "bin" / "claude"
DEFAULT_DATADOG_MCP_URL = "https://mcp.datadoghq.com/v1/mcp?toolsets=core,security"
DEFAULT_WORKSPACE = Path("/Users/Shared/secwatch/workspace")
DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "secwatch"
DEFAULT_TIMEOUT_MINUTES = 40  # Below the hourly schedule, so a stuck agent never blocks the next tick.
DEFAULT_SETTLE_MINUTES = 5  # Datadog indexes most logs within a few minutes of the event.
DEFAULT_MAX_WINDOW_HOURS = 2  # An older checkpoint is skipped up to this point, so one scan stays affordable.
DEFAULT_EXPERIMENT_HOURS = 24  # One adaptive experiment a day. Each one lengthens that scan.
SERVICE_PATTERN = re.compile(r"[A-Za-z0-9*][A-Za-z0-9._*-]{0,99}")  # A Datadog service name, with `*` as wildcard.
MAX_SERVICE_PATTERNS = 20
KEYS = {"slack_channel", "agent", "workspace", "agent_timeout_minutes", "state_dir", "model", "settle_minutes",
        "experiment_interval_hours", "claude_path", "claude_model", "datadog_mcp_url",
        "max_window_hours", "slack_mode", "collect", "collect_model", "investigate", "investigate_minutes", "investigate_hours",
        "investigate_severity", "history_days", "cloud_logs", "indicators", "recheck_days", "alert_severity"}
SLACK_MODES = ("every-scan", "changes")
INDICATOR_LEVELS = ("store", "report", "slack")  # Each level includes the ones before it.
HEARTBEAT = 24 * 3600  # In `changes` mode a quiet scanner still posts this often, so silence means trouble.


@dataclass(frozen=True)
class Config:
    state_dir: Path
    workspace: Path
    agent: Path
    agent_timeout: int
    slack_channel: str
    config_dir: Path
    model: str = ""  # Empty means the Cursor account default.
    settle: int = 0  # Seconds a window end stays behind the clock, so late-indexed events are not skipped.
    experiment_hours: int = 0  # Minimum hours between adaptive experiments. 0 allows one in every scan.
    agent_kind: str = "cursor"  # Which agent CLI runs the scan. Set per command with `--agent`.
    claude: Path = DEFAULT_CLAUDE
    claude_model: str = ""  # Empty means the Claude CLI default.
    max_window: int = 0  # Longest window in seconds. Older time is skipped and reported. 0 means no limit.
    datadog_mcp_url: str = DEFAULT_DATADOG_MCP_URL  # Claude CLI only. Cursor reads its own ~/.cursor/mcp.json.
    services: tuple = ()  # Service name patterns from `--service`. Empty means every production service.
    backfill_since: object = None  # From `scan --backfill --since`: the earliest time to backfill. None means 7 days back.
    slack: bool = True  # False with `--no-slack`: nothing is posted, and `secwatch show` prints the result instead.
    collect: bool = False  # Run the query pack before each scan and give the agent the leads it produces.
    collect_model: str = ""  # Model for the collection run. Empty means the scan's own model.
    slack_mode: str = "every-scan"  # `changes` posts only when an incident changes or the scan needs attention.
    investigate: int = 0  # Incidents to investigate after each scan: those newly opened or raised at medium or high.
    investigate_minutes: int = 20  # Time for each agent run of an investigation. A scheduled scan must still fit in the hour.
    investigate_hours: int = 0  # How far back an investigation looks. 0 means as far as `max_window_hours`.
    history_days: int = 7  # How far back an investigation reads Datadog for the incident's own subjects: what Datadog keeps.
    investigate_severity: str = "medium"  # The least severity a scan investigates by itself: medium or high.
    cloud_logs: object = None  # Which cloud logs an investigation may query. None means Datadog only.
    indicators: str = "store"  # Where a finding's addresses, agent strings and IDs may go: see INDICATOR_LEVELS.
    alert_severity: str = "medium"  # The least severity whose verified incident changes are announced in Slack.
    recheck_days: int = 30  # How long after its last evidence an incident's indicators are rechecked. 0 turns it off.

    @property
    def playbook_overrides(self):
        """Site-specific playbook files that replace the packaged defaults of the same name."""
        return self.config_dir / "playbook"

    @property
    def scope(self):
        """Directory name for a service-scoped scan, or "" for a scan of everything.

        The readable part comes from the first pattern. The digest keeps two pattern sets apart.
        """
        if not self.services:
            return ""
        label = re.sub(r"[^a-z0-9]+", "-", self.services[0].lower()).strip("-") or "services"
        return f"{label[:40]}-{hashlib.sha256(','.join(self.services).encode()).hexdigest()[:6]}"

    @property
    def scope_dir(self):
        """Where the checkpoint lives. A scoped scan has its own, so it never moves the full scan's checkpoint."""
        return self.state_dir / "scopes" / self.scope if self.services else self.state_dir

    @property
    def reports(self):
        return self.scope_dir / "reports"

    def slack_token(self):
        return read_secret(self.config_dir / "slack.token")


def service_patterns(values):
    """Validate `--service` values. Return them sorted and without duplicates."""
    patterns = tuple(sorted(set(values)))
    if len(patterns) > MAX_SERVICE_PATTERNS:
        raise ValueError(f"--service accepts at most {MAX_SERVICE_PATTERNS} patterns")
    for pattern in patterns:
        if not SERVICE_PATTERN.fullmatch(pattern) or not pattern.strip("*"):
            raise ValueError(f"--service `{pattern}` must be a service name of letters, digits, `.`, `_` and `-`, "
                             "with `*` as a wildcard, for example `storefront*`")
    return patterns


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


NOTES = re.compile(r'''("(?:[^"\\\n]|\\.)*")|//[^\n]*|/\*.*?\*/|,(?=\s*[}\]])''', re.S)


def plain(text):
    """JSON text without `//` and `/* */` comments and without a comma before a closing bracket.

    Strings are kept as they are, so `https://` in a value is not a comment. A comma is dropped
    only when nothing but space follows it before the bracket.
    """
    blank = lambda found: found[1] or "\n" * found[0].count("\n") or " "  # Line numbers in an error stay right.
    return NOTES.sub(blank, NOTES.sub(blank, text))  # Twice: a comma before a comment is seen once the comment is gone.


def settings_file(config_dir):
    """`config.jsonc` when it exists, otherwise `config.json`. Both accept comments. Having both is an error."""
    named = [config_dir / name for name in ("config.jsonc", "config.json") if (config_dir / name).exists()]
    if len(named) > 1:
        raise ValueError(f"Keep one of {named[0]} and {named[1]}, not both")
    return named[0] if named else config_dir / "config.json"


def load(config_dir=CONFIG_DIR, home=None):
    path = settings_file(config_dir)
    try:
        data = json.loads(plain(path.read_text(encoding="utf-8"))) if path.exists() else {}
    except json.JSONDecodeError as error:
        raise ValueError(f"{path} is not valid JSON, line {error.lineno}: {error.msg}") from error
    if not isinstance(data, dict) or data.keys() - KEYS:
        raise ValueError(f"{path} accepts only: {', '.join(sorted(KEYS))}")
    channel = data.get("slack_channel")
    if not isinstance(channel, str) or not channel:
        raise ValueError(f"Set slack_channel in {path}")
    timeout = data.get("agent_timeout_minutes", DEFAULT_TIMEOUT_MINUTES)
    if not isinstance(timeout, int) or not 5 <= timeout <= 59:
        raise ValueError("agent_timeout_minutes must be an integer between 5 and 59")
    model = data.get("model", "")
    if not isinstance(model, str) or model.startswith("-"):
        raise ValueError("model must be a Cursor model name, as listed by `agent --list-models`")
    claude_model = data.get("claude_model", "")
    if not isinstance(claude_model, str) or claude_model.startswith("-"):
        raise ValueError("claude_model must be a Claude model name or alias")
    url = data.get("datadog_mcp_url", DEFAULT_DATADOG_MCP_URL)
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError("datadog_mcp_url must be an https:// URL")
    settle = data.get("settle_minutes", DEFAULT_SETTLE_MINUTES)
    if not isinstance(settle, int) or isinstance(settle, bool) or not 0 <= settle <= 30:
        raise ValueError("settle_minutes must be an integer between 0 and 30")
    experiment_hours = data.get("experiment_interval_hours", DEFAULT_EXPERIMENT_HOURS)
    if not isinstance(experiment_hours, int) or isinstance(experiment_hours, bool) or not 0 <= experiment_hours <= 168:
        raise ValueError("experiment_interval_hours must be an integer between 0 and 168")
    max_window = data.get("max_window_hours", DEFAULT_MAX_WINDOW_HOURS)
    if not isinstance(max_window, int) or isinstance(max_window, bool) or not 0 <= max_window <= 168:
        raise ValueError("max_window_hours must be an integer between 0 and 168")
    collect, collect_model = data.get("collect", False), data.get("collect_model", "")
    if not isinstance(collect, bool) or not isinstance(collect_model, str) or collect_model.startswith("-"):
        raise ValueError("collect must be true or false, and collect_model a model name")
    slack_mode = data.get("slack_mode", SLACK_MODES[0])
    if slack_mode not in SLACK_MODES:
        raise ValueError(f"slack_mode must be one of: {', '.join(SLACK_MODES)}")
    investigate = data.get("investigate", 0)
    if not isinstance(investigate, int) or isinstance(investigate, bool) or not 0 <= investigate <= 3:
        raise ValueError("investigate must be an integer between 0 and 3: the incidents to investigate after a scan")
    minutes, hours = data.get("investigate_minutes", 20), data.get("investigate_hours", 0)
    if not isinstance(minutes, int) or isinstance(minutes, bool) or not 5 <= minutes <= 59:
        raise ValueError("investigate_minutes must be an integer between 5 and 59")
    if not isinstance(hours, int) or isinstance(hours, bool) or not 0 <= hours <= 168:
        raise ValueError("investigate_hours must be an integer between 0 and 168; 0 follows max_window_hours")
    history = data.get("history_days", 7)
    if not isinstance(history, int) or isinstance(history, bool) or not 1 <= history <= 90:
        raise ValueError("history_days must be an integer between 1 and 90: the days of logs Datadog keeps")
    least = data.get("investigate_severity", "medium")
    if least not in ("medium", "high"):
        raise ValueError("investigate_severity must be medium or high")
    indicators = data.get("indicators", INDICATOR_LEVELS[0])
    if indicators not in INDICATOR_LEVELS:
        raise ValueError(f"indicators must be one of: {', '.join(INDICATOR_LEVELS)}")
    alert = data.get("alert_severity", "medium")
    if alert not in ("low", "medium"):
        raise ValueError("alert_severity must be low or medium")
    recheck = data.get("recheck_days", 30)
    if not isinstance(recheck, int) or isinstance(recheck, bool) or not 0 <= recheck <= 365:
        raise ValueError("recheck_days must be an integer between 0 and 365; 0 turns the recheck off")
    cloud_logs = cloud.settings(data.get("cloud_logs"))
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
        model=model,
        settle=settle * 60,
        experiment_hours=experiment_hours,
        claude=Path(data.get("claude_path", DEFAULT_CLAUDE)).expanduser(),
        claude_model=claude_model,
        datadog_mcp_url=url,
        max_window=max_window * 3600,
        slack_mode=slack_mode,
        collect=collect,
        collect_model=collect_model,
        investigate=investigate,
        investigate_minutes=minutes,
        investigate_hours=hours,
        history_days=history,
        investigate_severity=least,
        cloud_logs=cloud_logs,
        indicators=indicators,
        recheck_days=recheck,
        alert_severity=alert,
    )
