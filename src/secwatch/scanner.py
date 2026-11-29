"""Run one production scan. The last published report is the coverage checkpoint.

Flow: lock -> assign window -> Datadog gate preflight -> stage isolated workspace -> agent ->
audit tool calls -> validate draft -> publish without overwrite -> Slack.
A failure anywhere before publication leaves the checkpoint unchanged, so the next run retries.
"""

import fcntl
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

from secwatch import gate, notify
from secwatch.report import (JST, REPORT_NAME, UTC, UTC_FORMAT, jst_range, parse_utc, read_header, slack_summary,
                             thread_summary, validate)

PLAYBOOK = Path(__file__).resolve().parent / "playbook"  # Packaged defaults.
# Site-specific files an operator may replace from the config directory. The investigation contract
# (playbook.md) and the per-run message stay with the package, so the runner and the agent agree on them.
SITE_FILES = ("datadog-queries.md", "adaptive-rules.md")
FIRST_WINDOW = timedelta(hours=1)  # Matches the hourly schedule.


def playbook_files(config):
    """Map each playbook file name to its source: an operator override, or the packaged default."""
    files = {path.name: path for path in sorted(PLAYBOOK.glob("*.md"))}
    for name in SITE_FILES:
        override = config.playbook_overrides / name
        if override.is_file() and not override.is_symlink():
            files[name] = override
    return files


def display(path):
    """A path for Slack, with the home directory shortened to ~."""
    try:
        return f"~/{path.relative_to(Path.home())}"
    except ValueError:
        return str(path)


def latest_report(reports):
    return max((path for path in reports.glob("*.md") if REPORT_NAME.fullmatch(path.name)),
               key=lambda path: path.name, default=None)


def instructions(start, end, previous):
    return (PLAYBOOK / "run-instructions.md").read_text(encoding="utf-8") + (
        f"\nwindow_start_utc: {start.strftime(UTC_FORMAT)}\nwindow_end_utc: {end.strftime(UTC_FORMAT)}\n"
        f"previous_report: {gate.PREVIOUS if previous else 'none'}\ndraft_path: {gate.DRAFT}\n"
    )


def alert(config, message):
    """Best-effort operator alert that never masks the original failure."""
    try:
        notify.post(config.slack_token(), config.slack_channel, message)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Slack alert not delivered: {error}", file=sys.stderr)


def runner_secrets(config):
    try:
        return (config.slack_token(),)
    except (OSError, ValueError):
        return ()


def publish(text, target):
    """Write the report atomically and never replace an existing report."""
    staging = target.with_name(f".{target.name}.tmp")
    staging.write_text(text, encoding="utf-8")
    try:
        os.link(staging, target)
    finally:
        staging.unlink()


def investigate(config, end):
    reports = config.reports
    reports.mkdir(parents=True, exist_ok=True)
    previous = latest_report(reports)
    first_start = config.state_dir / "first-window-start.utc"
    if previous:
        try:
            start = read_header(previous.read_text(encoding="utf-8"))[2]
        except (OSError, ValueError):
            alert(config, "*Production security scan could not resume*\n\n"
                  f"Check the coverage header in `{display(previous)}`.")
            raise
    else:
        # Preserve the first window even if the agent exits before publishing its first report.
        if not first_start.exists():
            pending = first_start.with_suffix(".tmp")
            pending.write_text((end - FIRST_WINDOW).strftime(UTC_FORMAT))
            pending.replace(first_start)
        start = parse_utc(first_start.read_text().strip())

    target = reports / end.astimezone(JST).strftime("%Y-%m-%dT%H%M%S%z.md")
    if end < start:
        raise ValueError("The coverage checkpoint is ahead of the current clock")
    if end == start or (previous and target.name <= previous.name):
        print("Waiting for the clock to pass the previous run")
        return

    try:
        servers, tools = gate.preflight(config)
        gate.stage(config.workspace, playbook_files(config), previous, gate.permissions(servers, tools, Path.home()))
        stream = gate.invoke(config, instructions(start, end, previous))
        calls, blocked = gate.audit(stream, config.workspace)
        draft = gate.read_draft(config.workspace)
        body, through, status = validate(draft, start, end, runner_secrets(config))
        publish(draft, target)
    except (OSError, ValueError, gate.GateError) as error:
        alert(config, f"*Production security scan failed*\n_{jst_range(start, end)}_\n\n"
              f"*Coverage*\nThe runner could not publish a valid report: {error}\n\n"
              "*Next scan*\nRetries this window.")
        raise

    first_start.unlink(missing_ok=True)
    print(f"Published {target.name}: {status or 'legacy'}, {calls} tool calls, {len(blocked)} blocked")
    message = slack_summary(body, start, end, through, status, display(target))
    if blocked:
        message += (f"\n\n*Gate*\nBlocked {len(blocked)} tool call(s) outside the Datadog read gate "
                    f"({', '.join(blocked)}). Check the reviewed telemetry for prompt-injection content.")
    token = config.slack_token()
    ts = notify.post(token, config.slack_channel, message)
    reply = thread_summary(body)
    if not reply or not ts:
        print("Thread reply skipped: " + ("no Plain summary section" if not reply else "Slack returned no ts"))
        return
    try:
        # Supplementary: the report and the main message are already delivered.
        notify.post(token, config.slack_channel, reply, thread_ts=ts)
    except (OSError, RuntimeError) as error:
        print(f"Thread summary not delivered: {error}", file=sys.stderr)


def run(config):
    config.state_dir.mkdir(parents=True, exist_ok=True)
    with (config.state_dir / "run.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Previous scan still active")
            return
        investigate(config, datetime.now(UTC).replace(microsecond=0))
