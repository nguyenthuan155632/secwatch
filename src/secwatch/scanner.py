"""Run one production scan. The last published report is the coverage checkpoint.

Flow: lock -> assign window -> Datadog gate preflight -> stage isolated workspace -> agent ->
audit tool calls -> validate draft -> publish without overwrite -> Slack.
A failure anywhere before publication leaves the checkpoint unchanged, so the next run retries.
A Slack failure after publication keeps the message in `undelivered/`, and the next run sends it.
"""

import dataclasses
import fcntl
import json
import os
import re
import sys
from collections import namedtuple
from datetime import datetime, timedelta
import sqlite3
import time
from pathlib import Path

from secwatch import collect, dashboard, detect, evals, gate, notify, proposals, schedule, store
from secwatch.config import HEARTBEAT
from secwatch.report import (JST, REPORT_NAME, UTC, UTC_FORMAT, indicators_section, jst_range, parse_utc, read_header, redact, scope_line, section_preview,
                             slack_summary, slug, split_indicators, thread_summary, validate, without_ips)

PLAYBOOK = Path(__file__).resolve().parent / "playbook"  # Packaged defaults.
# Site-specific files an operator may replace from the config directory. The investigation contract
# (playbook.md) and the per-run message stay with the package, so the runner and the agent agree on them.
SITE_FILES = ("datadog-queries.md", "adaptive-rules.md")
DATA_FILES = ("query-pack.json", "rules.json")  # Site files the runner reads itself. The agent never sees them.
FIRST_WINDOW = timedelta(hours=1)  # Matches the hourly schedule.
COLLECT_TIMEOUT = 300  # Seconds. The collection run only relays queries, so a slow one is a stuck one.
BACKFILL_DAYS = 7  # Older gaps are usually past the log retention, and past the point of acting on them.
Examined = namedtuple("Examined", "draft subjects removed body through status calls reads blocked")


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


def operator_verdicts(config, end):
    """The agent's copy of the operator's verdicts, or {} when there is none or the store cannot be read."""
    try:
        lines = store.verdicts(config, end)
    except (OSError, sqlite3.Error) as error:
        print(f"Incident store not read: {error}", file=sys.stderr)
        return {}
    return {gate.VERDICTS: "# Operator verdicts\n\nreference | verdict | decided (UTC) | note\n\n" + lines} if lines else {}


def known_indicators(config, end):
    """The agent's list of indicators to recheck, or {} when there is none or the store cannot be read."""
    try:
        text, left = store.known_indicators(config, end)
    except (OSError, sqlite3.Error) as error:
        print(f"Incident store not read: {error}", file=sys.stderr)
        return {}
    if left:
        print(f"Known indicators: {left} value(s) over the limit are not rechecked")
    return {gate.KNOWN: "# Known indicators\n\n" + text} if text else {}


def remember(config, target, subjects):
    """Record the published report in the incident store. Return the Slack lines for its incident changes,
    or None when the store failed, so the caller reports as if there were no store."""
    try:
        if subjects:
            store.keep_subjects(config, target.name, subjects)
        return store.alerting(config, store.sync(config).get(target.name, []))
    except (OSError, sqlite3.Error) as error:
        print(f"Incident store not updated: {error}", file=sys.stderr)
        return None


def slack_view(config, found=None):
    """What `slack_summary` needs beyond the report: the raw values Slack may show, when the operator allows
    that, and the references called benign. `found` are the indicators of the scan at hand, otherwise the
    stored ones are used. Without a readable store the message shows less, never more."""
    view = {"indicators": None, "muted": ()}
    if config.indicators == "slack" and found is not None:
        view["indicators"] = {}
        for reference, kind, value in found:
            view["indicators"].setdefault(slug(reference), []).append((kind, value))
    try:
        view["muted"] = store.muted(config)
        if config.indicators == "slack" and found is None:
            view["indicators"] = store.indicators(config)
    except (OSError, sqlite3.Error) as error:
        print(f"Incident store not read: {error}", file=sys.stderr)
    return view


def quiet(config, status, changes, notable):
    """True when `changes` mode should post nothing: a complete scan, no incident change, nothing else
    to say, and a message already posted within the heartbeat interval."""
    marker = config.scope_dir / "last-slack"
    recent = marker.exists() and time.time() - marker.stat().st_mtime < HEARTBEAT
    return config.slack_mode == "changes" and status == "complete" and changes == [] and not notable and recent


def data_file(config, name):
    """A runner-side site file: the operator's copy, or the packaged default."""
    override = config.playbook_overrides / name
    return override if override.is_file() and not override.is_symlink() else PLAYBOOK / name


def gather(config, agent, servers, tools, start, end):
    """Run the query pack through the gate, store the counts and return this window's leads as Markdown.

    Never raises: a failed collection means a scan without leads, and the log says why.
    """
    try:
        queries = collect.load(data_file(config, DATA_FILES[0]))
        rules = detect.load_rules(data_file(config, DATA_FILES[1]), queries)
        calls = collect.plan(queries, store.collected_through(config, {query["id"] for query in queries}), start, end)
        if calls:
            gate.stage(config.workspace, {}, None, agent.files(servers, tools, Path.home()))
            model = {"model": config.collect_model, "claude_model": config.collect_model} if config.collect_model else {}
            stream = gate.run(agent.command(dataclasses.replace(config, **model), collect.prompt(calls), tools),
                              config.workspace, COLLECT_TIMEOUT)
            gate.audit(stream, config.workspace, agent)
            if gate.draft_exists(config.workspace):
                raise gate.GateError("The collection run wrote a file")
            rows, chunks, missing = collect.harvest(stream, agent, calls, queries)
            store.keep_metrics(config, rows, chunks)
            print(f"Collected {len(chunks)} of {len(calls)} planned queries, {len(rows)} counts"
                  + (f"; {missing} did not come back whole and stay uncollected" if missing else ""))
        begin = -(-int(start.timestamp()) // collect.BUCKET) * collect.BUCKET
        stop = int(end.timestamp()) // collect.BUCKET * collect.BUCKET
        found = []
        for query in queries:
            buckets, values = store.series(config, query["id"], begin - detect.HISTORY, stop)
            found += (detect.level_leads(query, buckets, values, begin, stop, store.tainted(config, query["id"]))
                      if query["kind"] == "level" else detect.novel_leads(query, buckets, values, begin, stop))
        found += detect.rule_leads(rules, queries, lambda name, low, high: store.series(config, name, low, high),
                                   begin, stop)
        leads = store.keep_leads(config, found)
        print(f"Leads: {len(leads)}")
        return detect.render(leads)
    except (OSError, ValueError, gate.GateError, sqlite3.Error) as error:
        print(f"Collection skipped: {error}", file=sys.stderr)
        return ""


def examine(config, start, end, previous, experiment=False, gap=None, collecting=False, history=True):
    """One gated agent run for a window. Return the validated draft and what the audit saw.

    Without `history` the agent gets neither the operator's verdicts nor the known indicators.
    """
    agent = gate.backend(config)
    servers, tools = agent.preflight(config)
    leads = gather(config, agent, servers, tools, start, end) if collecting and config.collect else ""
    inputs = {**agent.files(servers, tools, Path.home()), **({**operator_verdicts(config, end), **known_indicators(config, end)} if history else {})}
    if leads:
        inputs[gate.LEADS] = ("# Leads\n\nid | kind | query or rule | key | interval (UTC) | observed | usual | score\n\n"
                              + leads)
    gate.stage(config.workspace, playbook_files(config), previous, inputs)
    stream = gate.invoke(config, instructions(start, end, previous, config.agent_timeout, experiment, gap,
                                              config.services, gate.VERDICTS in inputs, bool(leads), gate.KNOWN in inputs), tools)
    calls, reads, blocked = gate.audit(stream, config.workspace, agent)
    if not gate.draft_exists(config.workspace):
        raise gate.GateError(f"The agent ended without writing {gate.DRAFT}, after {calls} tool calls and {reads} Datadog reads. "
                             f"Its closing message: {gate.closing(stream)}")
    draft, subjects, dropped = split_indicators(gate.read_draft(config.workspace))
    if dropped:
        print(f"Indicators: {dropped} line(s) not in the expected form were dropped", file=sys.stderr)
    draft, removed = redact(draft, runner_secrets(config))
    if subjects and config.indicators != "store":
        draft += indicators_section(subjects)
    body, through, status = validate(draft, start, end, runner_secrets(config), config.services)
    if through > start and not reads:
        raise ValueError("The report claims reviewed coverage, but no Datadog read succeeded")
    return Examined(draft, subjects, removed, body, through, status, calls, reads, blocked)


def instructions(start, end, previous, budget, experiment=True, gap=None, services=(), verdicts=False, leads=False, known=False):
    return (PLAYBOOK / "run-instructions.md").read_text(encoding="utf-8") + (
        f"\nwindow_start_utc: {start.strftime(UTC_FORMAT)}\nwindow_end_utc: {end.strftime(UTC_FORMAT)}\n"
        f"previous_report: {gate.PREVIOUS if previous else 'none'}\ndraft_path: {gate.DRAFT}\n"
        f"time_budget_minutes: {budget // 60}\nadaptive_experiment: {'allowed' if experiment else 'skip'}\n"
        f"unreviewed_gap: {'/'.join(time.strftime(UTC_FORMAT) for time in gap) if gap else 'none'}\n"
        f"service_scope: {' '.join(services) or 'all'}\n"
        f"operator_verdicts: {gate.VERDICTS if verdicts else 'none'}\n"
        f"leads: {gate.LEADS if leads else 'none'}\n"
        f"known_indicators: {gate.KNOWN if known else 'none'}\n"
    )


def alert(config, message):
    """Best-effort operator alert that never masks the original failure."""
    if not config.slack:
        return  # The caller raises the error, which the command prints and the log keeps.
    try:
        notify.post(config.slack_token(), config.slack_channel, message, hide=models(config))
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Slack alert not delivered: {error}", file=sys.stderr)


def models(config):
    """Model names from the configuration. Slack never shows them."""
    return tuple(name for name in (config.model, config.claude_model, config.collect_model) if name)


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
    ts = notify.post(token, config.slack_channel, message, hide=models(config))
    if not reply or not ts:
        print("Thread reply skipped: " + ("no Plain summary section" if not reply else "Slack returned no ts"))
        return
    try:
        # Supplementary: the report and the main message are already delivered.
        notify.post(token, config.slack_channel, reply, thread_ts=ts, hide=models(config))
    except (OSError, RuntimeError) as error:
        print(f"Thread summary not delivered: {error}", file=sys.stderr)


def deliver_held(config):
    """Send summaries that an earlier run published but could not post, oldest first."""
    if not config.slack:
        return  # They stay held until a run that may post.
    held = config.state_dir / "undelivered"
    for path in sorted(held.glob("*.json")):
        try:
            entry = json.loads(path.read_text(encoding="utf-8"))
            deliver(config, "_Delayed: this summary was not posted when its scan finished._\n" + entry["message"],
                    entry["reply"])
        except (OSError, ValueError, KeyError, RuntimeError) as error:
            print(f"Held Slack summary {path.name} not delivered: {error}", file=sys.stderr)
            return
        path.unlink()
        print(f"Delivered held Slack summary {path.stem}")


def investigation_message(reference, was, severity, sources, conclusion):
    return (f"*Investigation* `{reference}`\n_Reported as {was}. The investigation suggests {severity}. "
            f"Sources: {sources}._\n\n{conclusion}")


def release_pending(config):
    """A run that stopped between its scan and its investigations left a summary waiting. Post it as it is."""
    for path in sorted((config.state_dir / "pending").glob("*.json")):
        path.replace(private_dir(config.state_dir / "undelivered") / path.name)


def deliver_pending(config, outcomes):
    """Post the scan summaries that waited for their investigations, each with what those found.

    A new or raised incident reaches Slack only after its investigation read the subject's history.
    In `changes` mode a summary is not posted at all when every incident change it would announce was
    investigated and came out below `investigate_severity`, and it has nothing else to say: the report,
    the dashboard and `secwatch incidents` keep it. An investigation that failed or was not run counts
    as not ordinary, so its incident is announced as the scan reported it.
    """
    found, told = {reference: rest for reference, *rest in outcomes}, set()
    for path in sorted((config.state_dir / "pending").glob("*.json")):
        entry = json.loads(path.read_text(encoding="utf-8"))
        message, mine = entry["message"], [reference for reference in entry["references"] if reference in found]
        for reference in mine:
            message += "\n\n" + investigation_message(reference, *found[reference])
        told.update(mine)
        least = store.RANK[config.investigate_severity]
        ordinary = len(mine) == len(entry["references"]) and all(store.RANK.get(found[name][1], least) < least for name in mine)
        if ordinary and quiet(config, entry["status"], [], entry["notable"]):
            path.unlink()
            print(f"Slack not posted: the investigation found {', '.join(mine)} ordinary (slack_mode is `changes`)")
            continue
        try:
            deliver(config, message, entry["reply"])
            (config.scope_dir / "last-slack").touch()
        except (OSError, ValueError, RuntimeError):
            write_private(private_dir(config.state_dir / "undelivered") / path.name, json.dumps({"message": message, "reply": entry["reply"]}))
            path.unlink()
            raise
        path.unlink()
    for reference, *rest in outcomes:
        if reference not in told:
            alert(config, investigation_message(reference, *rest))


def report_path(reports, end):
    return reports / end.astimezone(JST).strftime("%Y-%m-%dT%H%M%S%z.md")


def finish(config, found, target, start, end, gap=None, title=""):
    """Record a published report, then tell Slack."""
    print(f"Published {display(target) if config.services else target.name}: {found.status or 'legacy'}, "
          f"{found.calls} tool calls, {found.reads} Datadog reads, {len(found.blocked)} blocked"
          + (f" ({', '.join(found.blocked)})" if found.blocked else ""))
    changes = remember(config, target, found.subjects)
    try:
        build_dashboard(config)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Dashboard not updated: {error}", file=sys.stderr)
    view = slack_view(config, found.subjects)
    message = title + slack_summary(found.body, start, end, found.through, found.status, display(target), config.services, **view)
    if changes:
        message += "\n\n*Incident changes*\n" + "\n".join(f"• {line}" for line in changes)
    if found.removed:
        print(f"Removed from the report before publishing: {', '.join(found.removed)}")
        message += (f"\n\n*Privacy*\nThe runner removed values a report must not hold ({', '.join(found.removed)}) "
                    "and published the rest.")
    if found.blocked:
        message += (f"\n\n*Gate*\nBlocked {len(found.blocked)} tool call(s) outside the Datadog read gate "
                    f"({', '.join(found.blocked)}). Check the reviewed telemetry for prompt-injection content.")
    if gap:
        message += (f"\n\n*Skipped*\nNot reviewed: {jst_range(*gap)}. The checkpoint was more than "
                    f"{config.max_window // 3600} h old (`max_window_hours`). `secwatch scan --backfill` reviews it.")
    message += schedule.scope_note(config, end)
    reply = thread_summary(found.body, view["indicators"])
    if not config.slack:
        print("Slack not posted (--no-slack). Read the result with `secwatch show` or `secwatch dashboard --open`.")
        return
    if quiet(config, found.status, changes, found.blocked or gap or found.removed or title):
        print("Slack not posted: no incident changed (slack_mode is `changes`)")
        return
    if config.investigate and changes:
        # What changed is investigated next. Slack hears about it once, with what the investigation found.
        waiting = private_dir(config.state_dir / "pending") / f"{target.stem}.json"
        write_private(waiting, json.dumps({
            "message": message, "reply": reply, "status": found.status, "notable": bool(found.blocked or gap or found.removed or title),
            "references": [line.split("`")[1] for line in changes]}))
        print("Slack waits for the investigation of what changed")
        return
    try:
        deliver(config, message, reply)
        (config.scope_dir / "last-slack").touch()
    except (OSError, ValueError, RuntimeError):
        # The checkpoint has moved on, so this window is never scanned again. Keep its findings.
        held = private_dir(config.state_dir / "undelivered") / f"{target.stem}.json"
        write_private(held, json.dumps({"message": message, "reply": reply}))
        raise


def failed(config, start, end, error, what="scan", then="Retries this window."):
    # Slack gets the runner's own reason. The agent's closing words are free text, so they stay in the
    # scan log, and `notify.post` removes the name of the agent CLI and the model from what is left.
    reason = str(error).split(" Its closing message:")[0].split(" The agent's reason:")[0]
    alert(config, f"*Production security {what} failed*\n_{jst_range(start, end)}_\n"
          + (f"{scope_line(config.services)}\n" if config.services else "") + "\n"
          f"*Coverage*\nThe runner could not publish a valid report: {reason}\n\n*Next scan*\n{then}")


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

    target = report_path(reports, end)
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
        found = examine(config, start, end, previous, experiment_due(config, end), gap, collecting=True)
        publish(found.draft, target)
    except (OSError, ValueError, gate.GateError) as error:
        failed(config, start, end, error)
        raise
    first_start.unlink(missing_ok=True)
    finish(config, found, target, start, end, gap)


def backfill(config, now):
    """Review time that an earlier scan skipped, as a report of its own.

    The most recent gap goes first: an actor from today may still be active, and old logs matter less
    each day. Inside a gap the oldest part goes first, so each run continues from the report before it.
    The report is named by its window end, which lies before the latest report, so the coverage
    checkpoint does not move.
    """
    reports = private_dir(config.reports)
    store.sync(config)
    since = config.backfill_since or now - timedelta(days=BACKFILL_DAYS)
    scope = f"since {since.astimezone(JST):%Y-%m-%d %H:%M} JST" if config.backfill_since else f"in the last {BACKFILL_DAYS} days"
    gaps = store.gaps(config, since)
    if not gaps:
        print(f"No unreviewed gap {scope}")
        return
    start, end = gaps[-1]
    if config.max_window:
        end = min(end, start + timedelta(seconds=config.max_window))
    target = report_path(reports, end)
    previous = max((path for path in reports.glob("*.md") if REPORT_NAME.fullmatch(path.name) and path.name < target.name),
                   key=lambda path: path.name, default=None)
    try:
        # The window can start after the previous report's checkpoint: after `--since`, a dismissed gap, or
        # an earlier report that reviewed only part of its window. The agent stops on that unless it is told.
        reached = read_header(previous.read_text(encoding="utf-8"))[2] if previous else start
        found = examine(config, start, end, previous, gap=(reached, start) if reached < start else None)
        if found.through <= start:
            raise ValueError(f"The backfill run reviewed nothing ({found.status}), so no report was published. "
                             f"The agent's reason: {' '.join(section_preview(found.body, 'Coverage issue').split())[:400]}")
        named = end
        while target.exists():  # An earlier run reviewed part of a window with this end. The header holds the true window.
            named -= timedelta(seconds=1)
            target = report_path(reports, named)
        publish(found.draft, target)
    except (OSError, ValueError, gate.GateError) as error:
        failed(config, start, end, error, "backfill", "Unchanged. Run `secwatch scan --backfill` again to retry.")
        raise
    finish(config, found, target, start, end, title="_Backfill of time an earlier scan skipped._\n")
    left = store.gaps(config, since)
    minutes = int(sum((end - start).total_seconds() for start, end in left) // 60)
    print(f"{len(left)} gap(s) left {scope}" + (f", {minutes} min: run the same command again" if left else ""))


def evaluate(config, case):
    """Run the agent on one eval case and judge the draft. Nothing is published. Return (results, draft path)."""
    scoped = dataclasses.replace(config, services=case["services"], collect=False)
    found = examine(scoped, case["start"], case["end"], None, history=False)
    target = private_dir(config.state_dir / "evals" / case["name"]) / f"{evals.stamp()}.md"
    write_private(target, found.draft)
    return evals.judge(found.body, case), target


def run_evals(config, name=None, report=None):
    """Judge every case, or the named one. With `report`, judge that file and run no agent. Return the failures."""
    chosen = evals.cases(config.config_dir / "evals", name)
    if report and len(chosen) != 1:
        raise ValueError("--report judges one case: name it, as in `secwatch eval CASE --report FILE`")
    failures = 0
    config.state_dir.mkdir(parents=True, exist_ok=True)
    with (config.state_dir / "run.lock").open("a") as lock:
        if not report:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError("A scan is running. Evals use the same workspace, so try again when it ends.") from None
        for case in chosen:
            try:
                if report:
                    results, shown = evals.judge(Path(report).read_text(encoding="utf-8").split("\n---\n", 1)[-1], case), report
                else:
                    results, shown = evaluate(config, case)
            except (OSError, ValueError, gate.GateError) as error:
                results, shown = [(False, f"no valid draft: {error}")], "-"
            failed_checks = sum(not passed for passed, _ in results)
            failures += bool(failed_checks)
            print(f"{'FAIL' if failed_checks else 'PASS'}  {case['name']}  ({len(results) - failed_checks}/{len(results)})  {shown}")
            for passed, description in results:
                print(f"      {'ok  ' if passed else 'FAIL'}  {description}")
    return failures


def build_dashboard(config, now=None):
    """Write the local results page. Return its path."""
    target = dashboard.path(config)
    write_private(target, dashboard.render(config, now or dashboard.now()))
    return target


TRIAGE_BATCH = 25
SUGGESTION = re.compile(r"^- `([a-z0-9-]+)` \| (attack|benign|unsure) \| (.+)$", re.M)


def triage_cases(config, rows):
    """What the triage run reads: each incident with the latest report text about it."""
    wanted, texts = {row[0] for row in rows}, {}
    for path in sorted(config.reports.glob("*.md"), key=lambda path: path.name, reverse=True)[:200]:
        if len(texts) == len(wanted):
            break
        found = store.FINDINGS.search(path.read_text(encoding="utf-8")) if REPORT_NAME.fullmatch(path.name) else None
        for part in re.split(r"(?m)^(?=### )", found[1]) if found else ():
            pieces = re.split(r"\s[—–-]\s", part.splitlines()[0][4:]) if part.startswith("### ") else []
            reference = store.slug(" ".join(pieces[:-1])) if len(pieces) > 1 else ""
            if reference in wanted and reference not in texts:
                texts[reference] = "\n".join(part.strip().splitlines()[1:])[:1800]
    return "# Incidents to triage\n\n" + "\n".join(
        f"## `{reference}`\n\nseverity {severity}, {'verified' if verified else 'unverified'}, first seen {first}, "
        f"last evidence {evidence}, in {count} report(s)\n\n{texts.get(reference, '(no report text found)')}\n"
        for reference, severity, verified, first, evidence, count in rows)


def suggest(config, now):
    """One gated agent run that suggests a verdict for open incidents nobody has decided. Return how many."""
    store.sync(config)
    rows = store.undecided(config, TRIAGE_BATCH)
    if not rows:
        print("Every open incident has a verdict or a suggestion")
        return 0
    agent = gate.backend(config)
    servers, tools = agent.preflight(config)
    gate.stage(config.workspace, playbook_files(config), None,
               {**agent.files(servers, tools, Path.home()), gate.CASES: triage_cases(config, rows)})
    prompt = ((PLAYBOOK / "triage-instructions.md").read_text(encoding="utf-8")
              + f"\nTRIAGE_CASES\ncases: {gate.CASES}\ndraft_path: {gate.DRAFT}\ntime_budget_minutes: {config.agent_timeout // 60}\n")
    stream = gate.invoke(config, prompt, tools)
    calls, reads, blocked = gate.audit(stream, config.workspace, agent)
    if not gate.draft_exists(config.workspace):
        raise gate.GateError(f"The triage run ended without writing {gate.DRAFT}, after {calls} tool calls. "
                             f"Its closing message: {gate.closing(stream)}")
    draft, _ = redact(without_ips(gate.read_draft(config.workspace)), runner_secrets(config))
    asked, items = {row[0] for row in rows}, {}
    for reference, verdict, reason in SUGGESTION.findall(draft):
        if reference in asked:
            items.setdefault(reference, (reference, verdict, reason.strip()))
    store.suggest(config, items.values(), now)
    print(f"Suggested a verdict for {len(items)} of {len(rows)} incidents ({calls} tool calls, {reads} Datadog reads). "
          "Accept them on the dashboard (`secwatch dashboard --serve`) or with `secwatch triage --accept`.")
    try:
        build_dashboard(config)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Dashboard not updated: {error}", file=sys.stderr)
    return len(items)


def show(config, name=None):
    """Print one published report the way Slack would get it: the summary, then the plain summary."""
    reports = config.reports
    report = latest_report(reports) if name is None else next(
        (path for path in sorted(reports.glob("*.md"), reverse=True) if REPORT_NAME.fullmatch(path.name) and name in path.name), None)
    if report is None:
        raise ValueError(f"No report matches `{name}` in {reports}" if name else f"No report yet in {reports}")
    text = report.read_text(encoding="utf-8")
    start, end, through, status = read_header(text)
    body = text.split("\n---\n", 1)[1].strip()
    view = slack_view(config)
    print(slack_summary(body, start, end, through, status, display(report), config.services, **view))
    reply = thread_summary(body, view["indicators"])
    if reply:
        print("\n" + reply)
    found = store.indicators(config, {row[0] for row in store.sightings(body)})
    if found:
        print("\nIndicators (from the local store)")
        for reference, values in found.items():
            print("\n".join([f"  {reference}", *(f"    {kind:<22} {value}" for kind, value in values)]))


def run(config, backfilling=False, suggesting=False, investigating=None, cloud=True, hours=None):
    config.state_dir.mkdir(parents=True, exist_ok=True)
    with (config.state_dir / "run.lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("Previous scan still active")
            return
        release_pending(config)
        deliver_held(config)
        now = datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=config.settle)
        from secwatch import inquiry  # It imports this module.
        if investigating:
            inquiry.investigate(config, investigating, now, cloud, hours)
            return
        (suggest if suggesting else backfill if backfilling else investigate)(config, now)
        if config.investigate and not suggesting:
            deliver_pending(config, inquiry.after_scan(config, datetime.now(UTC).replace(microsecond=0)))
