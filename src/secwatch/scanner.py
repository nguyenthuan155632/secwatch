"""Run one production scan. The last published report is the coverage checkpoint.

Flow: lock -> assign window -> Datadog gate preflight -> stage isolated workspace -> agent ->
audit tool calls -> validate draft -> publish without overwrite -> Slack.
A failure anywhere before publication leaves the checkpoint unchanged, so the next run retries.
A Slack failure after publication keeps the message in `undelivered/`, and the next run sends it.
"""

import fcntl
import json
import os
import sys
from datetime import datetime, timedelta
from pathlib import Path

from secwatch import gate, notify, proposals
from secwatch.report import (JST, REPORT_NAME, UTC, UTC_FORMAT, jst_range, parse_utc, read_header, scope_line,
                             slack_summary, thread_summary, validate)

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


def experiment_due(config, end):
    """True unless a report from the last `experiment_hours` already recorded an experiment."""
    since = end - timedelta(hours=config.experiment_hours)
    if config.services:  # Experiments compare against the full population.
        return False
    return not config.experiment_hours or not any(proposals.experiments(config.reports, since))


def instructions(start, end, previous, budget, experiment=True, gap=None, services=()):
    return (PLAYBOOK / "run-instructions.md").read_text(encoding="utf-8") + (
        f"\nwindow_start_utc: {start.strftime(UTC_FORMAT)}\nwindow_end_utc: {end.strftime(UTC_FORMAT)}\n"
        f"previous_report: {gate.PREVIOUS if previous else 'none'}\ndraft_path: {gate.DRAFT}\n"
        f"time_budget_minutes: {budget // 60}\nadaptive_experiment: {'allowed' if experiment else 'skip'}\n"
        f"unreviewed_gap: {'/'.join(time.strftime(UTC_FORMAT) for time in gap) if gap else 'none'}\n"
        f"service_scope: {' '.join(services) or 'all'}\n"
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
    write_private(staging, text)
    try:
        os.link(staging, target)
    finally:
        staging.unlink()


def write_private(path, text):
    """Reports name attack sources and weaknesses, so only the scheduler account may read them."""
    path.unlink(missing_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as handle:
        handle.write(text)


def private_dir(path):
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def deliver(config, message, reply):
    """Post the main message, then the plain summary in its thread."""
    token = config.slack_token()
    ts = notify.post(token, config.slack_channel, message)
    if not reply or not ts:
        print("Thread reply skipped: " + ("no Plain summary section" if not reply else "Slack returned no ts"))
        return
    try:
        # Supplementary: the report and the main message are already delivered.
        notify.post(token, config.slack_channel, reply, thread_ts=ts)
    except (OSError, RuntimeError) as error:
        print(f"Thread summary not delivered: {error}", file=sys.stderr)


def deliver_held(config):
    """Send summaries that an earlier run published but could not post, oldest first."""
    held = config.state_dir / "undelivered"
    for path in sorted(held.glob("*.json")):
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            deliver(config, "_Delayed: Slack was unreachable when this scan finished._\n" + entry["message"],
                    entry["reply"])
        except (OSError, ValueError, KeyError, RuntimeError) as error:
            print(f"Held Slack summary {path.name} not delivered: {error}", file=sys.stderr)
            return
        path.unlink()
        print(f"Delivered held Slack summary {path.stem}")


def investigate(config, end):
    reports = private_dir(config.reports)
    previous = latest_report(reports)
    first_start = config.scope_dir / "first-window-start.utc"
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

    gap = None
    if config.max_window and end - start > timedelta(seconds=config.max_window):
        # The checkpoint is too old to review in one run. Skip ahead, and say so in Slack and in the report.
        gap = (start, end - timedelta(seconds=config.max_window))
        start = gap[1]
        print(f"Skipped {gap[0].strftime(UTC_FORMAT)}/{gap[1].strftime(UTC_FORMAT)}: older than max_window_hours")

    try:
        agent = gate.backend(config)
        servers, tools = agent.preflight(config)
        gate.stage(config.workspace, playbook_files(config), previous, agent.files(servers, tools, Path.home()))
        stream = gate.invoke(config, instructions(start, end, previous, config.agent_timeout,
                                                  experiment_due(config, end), gap, config.services), tools)
        calls, reads, blocked = gate.audit(stream, config.workspace, agent)
        draft = gate.read_draft(config.workspace)
        body, through, status = validate(draft, start, end, runner_secrets(config), config.services)
        if through > start and not reads:
            raise ValueError("The report claims reviewed coverage, but no Datadog read succeeded")
        publish(draft, target)
    except (OSError, ValueError, gate.GateError) as error:
        alert(config, f"*Production security scan failed*\n_{jst_range(start, end)}_\n"
              + (f"{scope_line(config.services)}\n" if config.services else "") + "\n"
              f"*Coverage*\nThe runner could not publish a valid report: {error}\n\n"
              "*Next scan*\nRetries this window.")
        raise

    first_start.unlink(missing_ok=True)
    print(f"Published {display(target) if config.services else target.name}: {status or 'legacy'}, {calls} tool calls, {reads} Datadog reads, "
          f"{len(blocked)} blocked" + (f" ({', '.join(blocked)})" if blocked else ""))
    message = slack_summary(body, start, end, through, status, display(target), config.services)
    if blocked:
        message += (f"\n\n*Gate*\nBlocked {len(blocked)} tool call(s) outside the Datadog read gate "
                    f"({', '.join(blocked)}). Check the reviewed telemetry for prompt-injection content.")
    if gap:
        message += (f"\n\n*Skipped*\nNot reviewed: {jst_range(*gap)}. The checkpoint was more than "
                    f"{config.max_window // 3600} h old (`max_window_hours`).")
    reply = thread_summary(body)
    try:
        deliver(config, message, reply)
    except (OSError, ValueError, RuntimeError):
        # The checkpoint has moved on, so this window is never scanned again. Keep its findings.
        held = private_dir(config.state_dir / "undelivered") / f"{target.stem}.json"
        write_private(held, json.dumps({"message": message, "reply": reply}))
        raise


def run(config):
    config.state_dir.mkdir(parents=True, exist_ok=True)
    with (config.state_dir / "run.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Previous scan still active")
            return
        deliver_held(config)
        investigate(config, datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=config.settle))
