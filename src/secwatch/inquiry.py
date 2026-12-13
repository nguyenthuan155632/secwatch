"""Investigate one incident in depth.

A scan covers an hour of everything and may verify three candidates, so its findings often end
with an open question. An investigation takes one incident and follows it: first with the Datadog
read tools, through the same gate as a scan, then, when the note asks and the operator has
configured them, with queries on the cloud account's own logs.

Flow: case file and catalogue -> agent run (Datadog) -> queries the note asks for -> the runner
checks and runs them -> agent run with the results, up to `rounds` times -> note stored with the
incident -> dashboard -> Slack.

Two limits bound what it reads. `look_from` bounds everything it may explore. The incident's own
subjects may be read further back, with a filter on their identifier: in Datadog as far as it keeps
logs (`history_days`), and before that in the cloud logs (`cloud_logs.history_days`), which only a
working cloud session can reach. A scan's Slack summary waits for the investigations it starts, so
what Slack hears about a new incident already rests on that history.

The agent never gets cloud access. A missing cloud session skips those steps and the note says
so. The note stays on this machine, so it may name the accounts and addresses involved. Slack
gets the conclusion with those values removed.
"""

import dataclasses
import re
import sqlite3
import sys
from datetime import timedelta
from pathlib import Path

from secwatch import cloud, gate, scanner, store
from secwatch.report import PRIVATE_DATA, REPORT_NAME, UTC_FORMAT, redact, without_ips

SECTION = r"^## {}[ \t]*\n(.*?)(?=^## |\Z)"
SEVERITY = re.compile(r"\s*`?(low|medium|high)\b", re.I)
SECRET_KINDS = ("credential", "private key")
EXCERPTS = 3  # Report sections about the incident that go into the case, newest first.


def part(note, title):
    found = re.search(SECTION.format(re.escape(title)), note, re.M | re.S)
    return found[1].strip() if found else ""


def scrub(note, secrets):
    """Remove credentials from a note. Account IDs and addresses stay: the operator needs them."""
    for secret in secrets:
        note = note.replace(secret, "[removed]")
    for label, pattern in PRIVATE_DATA:
        if any(kind in label for kind in SECRET_KINDS):
            note = pattern.sub("[removed]", note)
    return note


def case(config, known):
    """What the agent reads first: the incident as the store and the reports know it."""
    reference = known["reference"]
    severity, peak, verified, state, first, last, evidence, count = known["incident"]
    excerpts = []
    for path in sorted(config.reports.glob("*.md"), key=lambda path: path.name, reverse=True)[:300]:
        if len(excerpts) == EXCERPTS:
            break
        found = store.FINDINGS.search(path.read_text(encoding="utf-8")) if REPORT_NAME.fullmatch(path.name) else None
        for section in re.split(r"(?m)^(?=### )", found[1]) if found else ():
            pieces = re.split(r"\s[—–-]\s", section.splitlines()[0][4:]) if section.startswith("### ") else []
            if len(pieces) > 1 and store.slug(" ".join(pieces[:-1])) == reference:
                excerpts.append(f"### From report {path.name}\n\n" + "\n".join(section.strip().splitlines()[1:])[:6000])
    lines = [
        f"# Incident `{reference}`", "",
        f"severity {severity} (peak {peak}), {'verified' if verified else 'unverified'}, {state}, first seen {first}, "
        f"last evidence {evidence}, in {count} report(s)", "",
        "## Identifiers the scans recorded", "",
        *([f"- {system}: {value}" for system, value, _, _ in known["subjects"]] or ["None recorded."]), "",
        "## Operator verdicts", "",
        *([f"- {at}: {verdict}" + (f" ({note})" if note else "") for at, verdict, note in known["labels"]] or ["None."]), "",
        "## What the scans reported", "", *(excerpts or ["No report text found."]),
    ]
    if known["investigations"]:
        at, _, sources, note = known["investigations"][-1]
        lines += ["", f"## Earlier investigation ({at}, {sources})", "", note[:6000]]
    return "\n".join(lines) + "\n"


def ask(config, agent, servers, tools, files, queries, window, history):
    """One gated agent run. Return (note, tool calls, Datadog reads)."""
    gate.stage(config.workspace, scanner.playbook_files(config), None, {**agent.files(servers, tools, Path.home()), **files})
    named = lambda name: name if name in files else "none"
    prompt = ((scanner.PLAYBOOK / "investigate-instructions.md").read_text(encoding="utf-8")
              + f"\nINVESTIGATION\ncase: {gate.CASE}\ncloud_sources: {named(gate.SOURCES)}\ncloud_results: {named(gate.RESULTS)}\n"
              f"cloud_queries: {queries}\nlook_from: {window[0].strftime(UTC_FORMAT)}\nlook_to: {window[1].strftime(UTC_FORMAT)}\n"
              f"history_from: {history[0].strftime(UTC_FORMAT)}\ncloud_history_from: {history[1].strftime(UTC_FORMAT) if history[1] else 'none'}\n"
              f"draft_path: {gate.DRAFT}\ntime_budget_minutes: {config.agent_timeout // 60}\n")
    stream = gate.invoke(config, prompt, tools)
    calls, reads, _ = gate.audit(stream, config.workspace, agent)
    if not gate.draft_exists(config.workspace):
        raise gate.GateError(f"The investigation ended without writing {gate.DRAFT}, after {calls} tool calls. "
                             f"Its closing message: {gate.closing(stream)}")
    note = scrub(gate.read_draft(config.workspace), scanner.runner_secrets(config))
    if not part(note, "Conclusion"):
        raise gate.GateError("The investigation note has no Conclusion section")
    return note, calls, reads


def investigate(config, text, now, use_cloud=True, hours=None):
    """Investigate one incident, store the note and tell Slack. Return the reference."""
    reference, *outcome = examine(config, text, now, use_cloud, hours)
    scanner.alert(config, scanner.investigation_message(reference, *outcome))
    return reference


def examine(config, text, now, use_cloud=True, hours=None):
    """Investigate one incident and store the note. Return (reference, reported severity, suggested
    severity, sources, conclusion for Slack).

    The agent is told to look no further back than `hours` before `now`: by default
    `investigate_hours`, or without it the longest window a scan covers, so an investigation costs
    about what the scan that raised it did. The incident's own subjects may be read further back:
    see the module text.
    """
    window = (now - timedelta(hours=hours or config.investigate_hours or max(config.max_window // 3600, 1)), now)
    store.sync(config)
    known = store.resolve(config, text)
    reference = known["reference"]
    config = dataclasses.replace(config, agent_timeout=config.investigate_minutes * 60)
    agent = gate.backend(config)
    servers, tools = agent.preflight(config)
    logs = config.cloud_logs if use_cloud and config.cloud_logs and cloud.available(config.cloud_logs) else None
    reach = lambda days: min(window[0], now - timedelta(days=days))
    history = (reach(config.history_days), reach(logs["history_days"]) if logs else None)
    files = {gate.CASE: case(config, known)}
    if logs:
        files[gate.SOURCES] = cloud.catalogue(logs)
    note, calls, reads = ask(config, agent, servers, tools, files, f"allowed, at most {logs['queries']}" if logs else "unavailable", window, history)
    sources, results = "Datadog", ""
    for left in reversed(range(logs["rounds"] if logs else 0)):
        accepted, refused = cloud.requests(part(note, "Cloud queries"), logs, history[1], now)
        if not accepted and not refused:
            break
        rows, summary = cloud.evidence(logs, accepted, refused)
        print(f"Cloud logs: {summary}")
        results += rows
        files = {**files, gate.RESULTS: results, gate.CASE: case(config, known) + "\n## Your note so far\n\n" + note}
        try:
            note, more, again = ask(config, agent, servers, tools, files,
                                    f"allowed, at most {logs['queries']}" if left else "done, write the final note", window, history)
        except gate.GateError as error:
            print(f"Run after the cloud queries failed, keeping the earlier note: {error}", file=sys.stderr)
            break
        calls, reads, sources = calls + more, reads + again, "Datadog, cloud logs"
    note = re.sub(SECTION.format("Cloud queries"), "", note, flags=re.M | re.S).strip() + "\n"
    found = SEVERITY.match(part(note, "Severity"))
    severity, conclusion = (found[1].lower() if found else "unknown"), part(note, "Conclusion")
    store.keep_investigation(config, reference, now, severity, sources, conclusion, note)
    print(f"Investigated {reference}: suggested severity {severity}, from {sources} ({calls} tool calls, {reads} Datadog reads). "
          f"Read it with `secwatch resolve {reference}` or on the dashboard.")
    try:
        scanner.build_dashboard(config)
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Dashboard not updated: {error}", file=sys.stderr)
    was = known["incident"][0]
    public, _ = redact(without_ips(conclusion), scanner.runner_secrets(config))
    return reference, was, severity, sources, public


def after_scan(config, now):
    """Investigate what the scan just opened or raised. A failure here never fails the scan.
    Return what each investigation found, as `examine` returns it, for the caller to tell Slack."""
    outcomes = []
    try:
        references = store.to_investigate(config, now, config.investigate)
    except (OSError, sqlite3.Error) as error:
        print(f"Investigations skipped: {error}", file=sys.stderr)
        return outcomes
    for reference in references:
        try:
            outcomes.append(examine(config, reference, now))
        except (gate.GateError, OSError, ValueError, sqlite3.Error) as error:
            print(f"Investigation of {reference} failed: {error}", file=sys.stderr)
    return outcomes
