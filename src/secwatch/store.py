"""Incident store: one SQLite file that remembers what the reports found.

The published reports stay the source of truth, and the header of the latest one is still the only
coverage checkpoint. The store is built from them: every finding heading becomes a sighting of an
incident, keyed by its reference, so an incident keeps one identity and one history across scans.
Two things live only here: the operator's own verdicts, and, unless `indicators` says otherwise, the
raw values behind a finding (addresses, agent strings, callback domains, account IDs) to act on.

A store failure never fails a scan. The runner then reports as if no store existed.
"""

import os
import re
import sqlite3
from contextlib import closing
from datetime import timedelta

from secwatch.report import REPORT_NAME, UTC_FORMAT, parse_utc, read_header, split_indicators

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    scope TEXT NOT NULL, report TEXT NOT NULL, window_start TEXT NOT NULL, window_end TEXT NOT NULL,
    reviewed_through TEXT NOT NULL, status TEXT, PRIMARY KEY (scope, report));
CREATE TABLE IF NOT EXISTS sightings (
    scope TEXT NOT NULL, report TEXT NOT NULL, reference TEXT NOT NULL, phase TEXT, severity TEXT NOT NULL,
    verified INTEGER, note TEXT NOT NULL, PRIMARY KEY (scope, report, reference));
CREATE TABLE IF NOT EXISTS incidents (
    scope TEXT NOT NULL, reference TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
    last_evidence TEXT NOT NULL, severity TEXT NOT NULL, peak TEXT NOT NULL, verified INTEGER NOT NULL,
    state TEXT NOT NULL, sightings INTEGER NOT NULL, PRIMARY KEY (scope, reference));
CREATE TABLE IF NOT EXISTS changes (
    id INTEGER PRIMARY KEY, scope TEXT NOT NULL, reference TEXT NOT NULL, at TEXT NOT NULL,
    report TEXT NOT NULL, change TEXT NOT NULL, detail TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS subjects (
    scope TEXT NOT NULL, reference TEXT NOT NULL, system TEXT NOT NULL, value TEXT NOT NULL,
    first_report TEXT NOT NULL, last_report TEXT NOT NULL, PRIMARY KEY (scope, reference, system, value));
CREATE TABLE IF NOT EXISTS metrics (
    scope TEXT NOT NULL, query TEXT NOT NULL, bucket INTEGER NOT NULL, key TEXT NOT NULL, value INTEGER NOT NULL,
    PRIMARY KEY (scope, query, key, bucket)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS collected (
    scope TEXT NOT NULL, query TEXT NOT NULL, bucket INTEGER NOT NULL, PRIMARY KEY (scope, query, bucket)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS leads (
    id INTEGER PRIMARY KEY, scope TEXT NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL, key TEXT NOT NULL,
    first INTEGER NOT NULL, last INTEGER NOT NULL, observed REAL NOT NULL, usual REAL NOT NULL, score REAL NOT NULL,
    UNIQUE (scope, kind, source, key, first));
CREATE TABLE IF NOT EXISTS dismissed (
    scope TEXT NOT NULL, start TEXT NOT NULL, end TEXT NOT NULL, at TEXT NOT NULL, PRIMARY KEY (scope, start, end));
CREATE TABLE IF NOT EXISTS suggestions (
    scope TEXT NOT NULL, reference TEXT NOT NULL, at TEXT NOT NULL, verdict TEXT NOT NULL, reason TEXT NOT NULL,
    PRIMARY KEY (scope, reference));
CREATE TABLE IF NOT EXISTS investigations (
    id INTEGER PRIMARY KEY, scope TEXT NOT NULL, reference TEXT NOT NULL, at TEXT NOT NULL, severity TEXT NOT NULL,
    sources TEXT NOT NULL, conclusion TEXT NOT NULL, note TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS labels (
    id INTEGER PRIMARY KEY, scope TEXT NOT NULL, reference TEXT NOT NULL, at TEXT NOT NULL,
    verdict TEXT NOT NULL, note TEXT NOT NULL);
"""
RANK = {"low": 1, "medium": 2, "high": 3}
VERDICTS = ("attack", "benign", "unsure")
REFERENCE = re.compile(r"[a-z0-9][a-z0-9-]{2,79}")
EXPIRY = timedelta(days=7)  # Playbook section 7: an item without new evidence for this long is dropped.
FINDINGS = re.compile(r"^## Findings[ \t]*\n(.*?)(?=^## |\Z)", re.M | re.S)
# Changes worth an operator's attention, when the incident is verified and at least medium.
ALERTING = ("opened", "reopened", "escalated", "verified")


def slug(text):
    """A reference as a stable key: older reports wrote the same reference with spaces or capitals."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:80]


def sightings(body):
    """Yield (reference, phase, severity, verified, note) for each finding heading that states a severity.

    Every field has passed a strict pattern or comes from a fixed word list, so report text, which
    may echo attacker-controlled telemetry, cannot reach the store or the operator's terminal as is.
    """
    section = FINDINGS.search(body)
    seen = set()
    for heading in re.findall(r"^### (.+)$", section[1] if section else "", re.M):
        parts = re.split(r"\s[—–-]\s", heading)
        if len(parts) < 2:
            continue
        reference = slug(" ".join(parts[:-1]))
        notes = " ".join(re.findall(r"\((.*?)\)", parts[-1])).lower()
        words = set(re.findall(r"[a-z]+", re.sub(r"\(.*?\)", "", parts[-1]).lower()))
        severity = [level for level in ("high", "medium", "low") if level in words]
        if not severity or not REFERENCE.fullmatch(reference) or reference in seen:
            continue
        seen.add(reference)
        phase = next((word for word in ("escalating", "new", "recurring") if word in words), None)
        verified = 0 if "unverified" in words else 1 if "verified" in words else None
        note = "closed" if "closed" in notes or "closed" in words else "quiet" if "no new evidence" in notes else ""
        yield reference, phase, severity[0], verified, note


def path(config):
    return config.state_dir / "secwatch.db"


def connect(config):
    """Open the store, creating it with the same privacy as the reports."""
    target = path(config)
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        os.close(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    database = sqlite3.connect(target, timeout=30)
    database.executescript(SCHEMA)
    return database


def _change(database, scope, reference, at, report, change, detail=""):
    database.execute("INSERT INTO changes (scope, reference, at, report, change, detail) VALUES (?,?,?,?,?,?)",
                     (scope, reference, at, report, change, detail))
    return reference, change, detail


def _ingest(database, scope, name, text):
    """Record one report. Return its incident changes as (reference, change, detail)."""
    start, end, through, status = read_header(text)
    at = end.strftime(UTC_FORMAT)
    database.execute("INSERT INTO runs VALUES (?,?,?,?,?,?)",
                     (scope, name, start.strftime(UTC_FORMAT), at, through.strftime(UTC_FORMAT), status))
    _keep(database, scope, name, split_indicators(text)[1])  # A report holds them only when the operator chose so.
    changes = []
    for reference, phase, severity, verified, note in sightings(text.split("\n---\n", 1)[1]):
        database.execute("INSERT INTO sightings VALUES (?,?,?,?,?,?,?)",
                         (scope, name, reference, phase, severity, verified, note))
        row = database.execute("SELECT severity, peak, verified, state, last_seen FROM incidents WHERE scope=? AND "
                               "reference=?", (scope, reference)).fetchone()
        if not row:
            if note == "closed":
                continue  # A report that only closes an item we never saw opens nothing.
            database.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?,?)",
                             (scope, reference, at, at, at, severity, severity, int(bool(verified)), "open", 1))
            changes.append(_change(database, scope, reference, at, name, "opened", severity))
            continue
        before, peak, was_verified, state, last_seen = row
        if at < last_seen:
            # A backfilled window, older than what the store already knows. It adds history, not state.
            database.execute("UPDATE incidents SET first_seen=MIN(first_seen, ?), peak=?, sightings=sightings+1 "
                             "WHERE scope=? AND reference=?",
                             (at, max(peak, severity, key=RANK.get), scope, reference))
            continue
        evidence = not note
        if note == "closed":
            if state == "open":
                changes.append(_change(database, scope, reference, at, name, "closed"))
            state = "closed"
        elif state != "open" and not note:
            state = "open"
            changes.append(_change(database, scope, reference, at, name, "reopened", severity))
        if RANK[severity] > RANK[before]:
            changes.append(_change(database, scope, reference, at, name, "escalated", f"{before} to {severity}"))
            evidence = True
        if verified and not was_verified:
            changes.append(_change(database, scope, reference, at, name, "verified", severity))
        database.execute(
            "UPDATE incidents SET last_seen=?, last_evidence=CASE WHEN ? THEN ? ELSE last_evidence END, severity=?, "
            "peak=?, verified=?, state=?, sightings=sightings+1 WHERE scope=? AND reference=?",
            (at, evidence, at, severity, max(peak, severity, key=RANK.get),
             int(was_verified if verified is None else verified), state, scope, reference))
    cutoff = (end - EXPIRY).strftime(UTC_FORMAT)
    for (reference,) in database.execute("SELECT reference FROM incidents WHERE scope=? AND state='open' AND "
                                         "last_evidence<?", (scope, cutoff)).fetchall():
        database.execute("UPDATE incidents SET state='expired' WHERE scope=? AND reference=?", (scope, reference))
        _change(database, scope, reference, at, name, "expired")
    return changes


def sync(config):
    """Ingest every published report of this scope that the store has not seen, oldest first.

    Return {report name: changes} for the reports ingested now. The first call reads the whole
    history, so the store can be deleted and rebuilt, apart from identifiers and verdicts.
    """
    scope, ingested = config.scope, {}
    with closing(connect(config)) as database:
        known = {name for (name,) in database.execute("SELECT report FROM runs WHERE scope=?", (scope,))}
        for report in sorted(config.reports.glob("*.md")):
            if report.name in known or not REPORT_NAME.fullmatch(report.name):
                continue
            try:
                with database:
                    ingested[report.name] = _ingest(database, scope, report.name, report.read_text(encoding="utf-8"))
            except (OSError, ValueError, IndexError):
                continue  # An unreadable or legacy report is skipped and tried again next time.
    return ingested


def alerting(config, changes):
    """The changes an operator should hear about, as lines for Slack.

    A change counts when the incident is verified and at least medium afterwards. An incident the
    operator marked benign stays quiet until its severity rises.
    """
    lines = []
    with closing(connect(config)) as database:
        for reference, change, detail in changes:
            row = database.execute("SELECT severity, verified FROM incidents WHERE scope=? AND reference=?",
                                   (config.scope, reference)).fetchone()
            if change not in ALERTING or not row or not row[1] or RANK[row[0]] < RANK["medium"]:
                continue
            if _verdict(database, config.scope, reference) == "benign" and change != "escalated":
                continue
            lines.append(f"`{reference}` {change}" + (f" ({detail})" if detail else ""))
    return lines


def _verdict(database, scope, reference):
    row = database.execute("SELECT verdict FROM labels WHERE scope=? AND reference=? ORDER BY id DESC LIMIT 1",
                           (scope, reference)).fetchone()
    return row[0] if row else ""


def _keep(database, scope, report, subjects):
    # Report names sort by time, so a backfilled or rebuilt report widens the range in either direction.
    database.executemany("INSERT INTO subjects VALUES (?,?,?,?,?,?) ON CONFLICT (scope, reference, system, value) DO UPDATE "
                         "SET first_report=min(first_report, excluded.first_report), "
                         "last_report=max(last_report, excluded.last_report)",
                         [(scope, slug(reference), kind, value, report, report) for reference, kind, value in subjects])


def keep_subjects(config, report, subjects):
    """Save the indicators the runner took out of a draft."""
    with closing(connect(config)) as database, database:
        _keep(database, config.scope, report, subjects)


def indicators(config, references=None):
    """{reference: [(kind, value)]} of every incident that has any, or of `references`. The latest come first,
    in the order the report gave them."""
    found = {}
    with closing(connect(config)) as database:
        for reference, kind, value in database.execute("SELECT reference, system, value FROM subjects WHERE scope=? "
                                                       "ORDER BY system, last_report DESC, rowid", (config.scope,)):
            if references is None or reference in references:
                found.setdefault(reference, []).append((kind, value))
    return found


def brief(values, shown=3, width=120):
    """Indicators on one line: the first few of each kind, then how many more there are."""
    kinds = {}
    for kind, value in values:
        kinds.setdefault(kind, []).append(value if len(value) <= width else value[:width] + "…")
    return " · ".join(f"{kind} {', '.join(found[:shown])}" + (f" +{len(found) - shown} more" if len(found) > shown else "")
                      for kind, found in sorted(kinds.items(), key=lambda item: item[0] != "ip"))


def incidents(config, everything=False):
    """Rows for `secwatch incidents`, most severe and most recent first."""
    with closing(connect(config)) as database:
        rows = database.execute(
            "SELECT reference, severity, verified, state, first_seen, last_evidence, sightings FROM incidents "
            "WHERE scope=? AND (? OR state='open') ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 "
            "ELSE 2 END, last_evidence DESC", (config.scope, everything)).fetchall()
        return [(*row, _verdict(database, config.scope, row[0])) for row in rows]


def changes(config, since, limit=100):
    """Incident changes at or after `since`, newest first, as (at, reference, change, detail)."""
    with closing(connect(config)) as database:
        return database.execute("SELECT at, reference, change, detail FROM changes WHERE scope=? AND at>=? "
                                "ORDER BY at DESC, id DESC LIMIT ?",
                                (config.scope, since.strftime(UTC_FORMAT), limit)).fetchall()


def find(database, scope, text):
    """The one incident reference that `text` names, exactly or as a unique part."""
    wanted = slug(text)
    names = [name for (name,) in database.execute("SELECT reference FROM incidents WHERE scope=?", (scope,))]
    matches = [wanted] if wanted in names else [name for name in names if wanted and wanted in name]
    if len(matches) != 1:
        raise ValueError(f"No incident matches `{wanted}`" if not matches else
                         f"`{wanted}` matches {len(matches)} incidents: {', '.join(sorted(matches)[:8])}")
    return matches[0]


def triage(config, text, verdict, note, now):
    """Record the operator's verdict. A benign verdict also closes the incident."""
    if verdict not in VERDICTS:
        raise ValueError(f"The verdict must be one of: {', '.join(VERDICTS)}")
    note = " ".join(note.split())[:500]
    with closing(connect(config)) as database, database:
        reference = find(database, config.scope, text)
        at = now.strftime(UTC_FORMAT)
        database.execute("INSERT INTO labels (scope, reference, at, verdict, note) VALUES (?,?,?,?,?)",
                         (config.scope, reference, at, verdict, note))
        database.execute("DELETE FROM suggestions WHERE scope=? AND reference=?", (config.scope, reference))
        if verdict == "benign":
            database.execute("UPDATE incidents SET state='closed' WHERE scope=? AND reference=?",
                             (config.scope, reference))
            _change(database, config.scope, reference, at, "operator", "closed", "benign")
    return reference


def undecided(config, limit):
    """Open incidents with neither an operator verdict nor a suggestion that saw their latest evidence,
    most severe first, as (reference, severity, verified, first_seen, last_evidence, sightings)."""
    with closing(connect(config)) as database:
        return database.execute(
            "SELECT reference, severity, verified, first_seen, last_evidence, sightings FROM incidents i "
            "WHERE scope=:scope AND state='open' "
            "AND NOT EXISTS (SELECT 1 FROM labels WHERE scope=:scope AND reference=i.reference) "
            "AND NOT EXISTS (SELECT 1 FROM suggestions WHERE scope=:scope AND reference=i.reference AND at>=i.last_evidence) "
            "ORDER BY CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, last_evidence DESC LIMIT :limit",
            {"scope": config.scope, "limit": limit}).fetchall()


def suggest(config, items, now):
    """Keep suggested verdicts, as (reference, verdict, reason). A suggestion decides nothing until it is accepted."""
    with closing(connect(config)) as database, database:
        database.executemany("INSERT OR REPLACE INTO suggestions VALUES (?,?,?,?,?)", [
            (config.scope, reference, now.strftime(UTC_FORMAT), verdict, " ".join(reason.split())[:300])
            for reference, verdict, reason in items if verdict in VERDICTS])


def suggestions(config):
    """Suggestions for open incidents, as {reference: (verdict, reason)}."""
    with closing(connect(config)) as database:
        return {reference: (verdict, reason) for reference, verdict, reason in database.execute(
            "SELECT s.reference, s.verdict, s.reason FROM suggestions s JOIN incidents i ON i.scope=s.scope AND "
            "i.reference=s.reference WHERE s.scope=? AND i.state='open'", (config.scope,))}


def accept(config, now, reference=None, verdict=None):
    """Turn suggestions into verdicts: the one for `reference`, or every one with `verdict`, or all. Return them."""
    chosen = [(name, suggested, reason) for name, (suggested, reason) in sorted(suggestions(config).items())
              if (reference is None or name == reference) and (verdict is None or suggested == verdict)]
    for name, suggested, reason in chosen:
        triage(config, name, suggested, f"Suggested by a triage run and accepted: {reason}", now)
    return chosen


INVESTIGATE_WITHIN = "-1 day"  # A change older than this no longer starts an investigation by itself.


def to_investigate(config, now, limit):
    """Open incidents that deserve a closer look now, most severe first.

    One qualifies when it is verified and at least `investigate_severity`, the operator has not called it benign,
    and it was opened, reopened, raised or verified in the last day and not investigated since.
    """
    with closing(connect(config)) as database:
        rows = database.execute(
            "SELECT i.reference, max(c.at) FROM incidents i JOIN changes c ON c.scope=i.scope AND c.reference=i.reference "
            "WHERE i.scope=? AND i.state='open' AND i.verified=1 AND i.severity IN ('high', ?) "
            f"AND c.change IN ({','.join('?' * len(ALERTING))}) AND c.at >= strftime('%Y-%m-%dT%H:%M:%SZ', ?, ?) "
            "AND NOT EXISTS (SELECT 1 FROM investigations n WHERE n.scope=i.scope AND n.reference=i.reference AND n.at>=c.at) "
            "GROUP BY i.reference ORDER BY CASE i.severity WHEN 'high' THEN 0 ELSE 1 END, max(c.at) DESC",
            (config.scope, config.investigate_severity, *ALERTING, now.strftime(UTC_FORMAT), INVESTIGATE_WITHIN)).fetchall()
        return [reference for reference, _ in rows if _verdict(database, config.scope, reference) != "benign"][:limit]


def keep_investigation(config, reference, now, severity, sources, conclusion, note):
    with closing(connect(config)) as database, database:
        database.execute("INSERT INTO investigations (scope, reference, at, severity, sources, conclusion, note) "
                         "VALUES (?,?,?,?,?,?,?)", (config.scope, reference, now.strftime(UTC_FORMAT), severity,
                                                    sources, " ".join(conclusion.split())[:600], note))


def investigations(config, reference=None, limit=30):
    """The latest investigation of each incident, newest first, as (reference, at, severity, sources, conclusion, note)."""
    with closing(connect(config)) as database:
        return database.execute(
            "SELECT reference, at, severity, sources, conclusion, note FROM investigations n WHERE scope=? "
            "AND id=(SELECT max(id) FROM investigations WHERE scope=n.scope AND reference=n.reference) "
            + ("AND reference=? " if reference else "") + "ORDER BY id DESC LIMIT ?",
            (config.scope, *((reference,) if reference else ()), limit)).fetchall()


def resolve(config, text):
    """Everything the store knows about one incident: the row, identifiers, history and verdicts."""
    with closing(connect(config)) as database:
        reference = find(database, config.scope, text)
        key = (config.scope, reference)
        return {
            "reference": reference,
            "incident": database.execute("SELECT severity, peak, verified, state, first_seen, last_seen, "
                                         "last_evidence, sightings FROM incidents WHERE scope=? AND reference=?",
                                         key).fetchone(),
            "subjects": database.execute("SELECT system, value, first_report, last_report FROM subjects WHERE "
                                         "scope=? AND reference=? ORDER BY system, last_report DESC, rowid", key).fetchall(),
            "changes": database.execute("SELECT at, change, detail, report FROM changes WHERE scope=? AND "
                                        "reference=? ORDER BY id", key).fetchall(),
            "labels": database.execute("SELECT at, verdict, note FROM labels WHERE scope=? AND reference=? "
                                       "ORDER BY id", key).fetchall(),
            "investigations": database.execute("SELECT at, severity, sources, note FROM investigations WHERE scope=? "
                                               "AND reference=? ORDER BY id", key).fetchall(),
        }


def verdicts(config, now, days=30):
    """Operator verdicts of the last `days`, newest per incident, as a Markdown input for the agent."""
    since = (now - timedelta(days=days)).strftime(UTC_FORMAT)
    with closing(connect(config)) as database:
        rows = database.execute(
            "SELECT reference, verdict, at, note FROM labels WHERE scope=? AND at>=? AND id IN "
            "(SELECT MAX(id) FROM labels WHERE scope=? GROUP BY reference) ORDER BY at DESC LIMIT 100",
            (config.scope, since, config.scope)).fetchall()
    return "".join(f"- `{reference}` | {verdict} | {at}" + (f" | {note}" if note else "") + "\n"
                   for reference, verdict, at, note in rows)


KNOWN_PER_KIND = 20  # Values of one kind that one incident may have rechecked, the most recently reported first.
KNOWN_VALUES = 300  # Values rechecked in one scan.


def known_indicators(config, end):
    """What a scan ending at `end` rechecks, as a Markdown input for the agent. Return (text, values left out).

    Incidents that are open, expired or called an attack, with evidence in the last `recheck_days`. An
    expired one stays: its reminders ended, but its actor may come back. A scoped scan also gets those
    of the full scan, because an actor crosses services. A benign verdict in either keeps a reference out.
    """
    if not config.recheck_days:
        return "", 0
    since, items, benign = (end - timedelta(days=config.recheck_days)).strftime(UTC_FORMAT), {}, set()
    with closing(connect(config)) as database:
        for scope in dict.fromkeys((config.scope, "")):
            for reference, severity, state, evidence in database.execute(
                    "SELECT reference, severity, state, last_evidence FROM incidents WHERE scope=? AND last_evidence>=?",
                    (scope, since)).fetchall():
                verdict = _verdict(database, scope, reference)
                if verdict == "benign":
                    benign.add(reference)
                if reference in items or (state == "closed" and verdict != "attack"):
                    continue
                values, counts = [], {}
                for kind, value in database.execute("SELECT system, value FROM subjects WHERE scope=? AND reference=? "
                                                    "ORDER BY last_report DESC, rowid", (scope, reference)):
                    counts[kind] = counts.get(kind, 0) + 1
                    values.append((kind, value, counts[kind] <= KNOWN_PER_KIND))
                if values:
                    items[reference] = (verdict != "attack", -RANK[severity], evidence, state, verdict,
                                        "this scan" if scope == config.scope else "full scan", severity, values)
    kept, lines, left = [], [], 0
    chosen = sorted((item for item in items.items() if item[0] not in benign), key=lambda item: item[1][2], reverse=True)
    for reference, (_, _, evidence, state, verdict, origin, severity, values) in sorted(chosen, key=lambda item: item[1][:2]):
        fitting = [(kind, value) for kind, value, fits in values if fits][:KNOWN_VALUES - len(lines)]
        left += len(values) - len(fitting)
        if fitting:
            kept.append(f"- `{reference}` | {severity} | {state} | {verdict or 'none'} | {evidence} | {origin}\n")
            lines += [(kind, f"- `{reference}` | {kind} | {value}\n") for kind, value in fitting]
    if not kept:
        return "", left
    return ("## Items\n\nreference | severity | state | operator verdict | last evidence (UTC) | recorded by\n\n" + "".join(kept)
            + "\n## Indicators\n\nreference | kind | value\n\n"
            + "".join(line for _, line in sorted(lines, key=lambda line: line[0]))), left


def gaps(config, since):
    """Intervals after `since` that no published report reviewed, oldest first, as (start, end) datetimes.

    A report covers its window up to `reviewed_through`. Time before the first report is not a gap,
    and neither is time the operator dismissed.
    """
    with closing(connect(config)) as database:
        covered = sorted((parse_utc(start), parse_utc(through)) for start, through in database.execute(
            "SELECT window_start, reviewed_through FROM runs WHERE scope=:scope AND reviewed_through>window_start "
            "UNION ALL SELECT start, end FROM dismissed WHERE scope=:scope", {"scope": config.scope}))
    found, reached = [], None
    for start, through in covered:
        if reached is not None and start > reached and start > since:
            found.append((max(reached, since), start))
        reached = through if reached is None else max(reached, through)
    return found


EPOCH = parse_utc("2000-01-01T00:00:00Z")


def dismiss(config, before, now):
    """Accept every gap, or part of one, that lies before `before` as never reviewed. Return those intervals."""
    accepted = [(start, min(end, before)) for start, end in gaps(config, EPOCH) if start < before]
    with closing(connect(config)) as database, database:
        database.executemany("INSERT OR IGNORE INTO dismissed VALUES (?, ?, ?, ?)", [
            (config.scope, start.strftime(UTC_FORMAT), end.strftime(UTC_FORMAT), now.strftime(UTC_FORMAT))
            for start, end in accepted])
    return accepted


def dismissed(config):
    """Dismissed intervals, oldest first, as (start, end) datetimes."""
    with closing(connect(config)) as database:
        return [(parse_utc(start), parse_utc(end)) for start, end in database.execute(
            "SELECT start, end FROM dismissed WHERE scope=? ORDER BY start", (config.scope,))]


def restore(config):
    """Forget every dismissal. Return how many there were."""
    with closing(connect(config)) as database, database:
        return database.execute("DELETE FROM dismissed WHERE scope=?", (config.scope,)).rowcount


def tainted(config, query):
    """{key: buckets that produced a baseline lead}, so they stay out of later baselines."""
    marked = {}
    with closing(connect(config)) as database:
        for key, first, last in database.execute("SELECT key, first, last FROM leads WHERE scope=? AND source=? AND "
                                                 "kind IN ('spike', 'sustained')", (config.scope, query)):
            marked.setdefault(key, set()).update(range(first, last + 300, 300))
    return marked


RETENTION = 35 * 86400  # Seconds of collected counts to keep: four weeks of baseline and a margin.


def collected_through(config, queries):
    """{query id: epoch second its collected data ends at}, for queries that have any."""
    with closing(connect(config)) as database:
        rows = database.execute("SELECT query, MAX(bucket) FROM collected WHERE scope=? GROUP BY query", (config.scope,))
        return {query: last + step for query, last in rows for step in (300,) if query in queries}


def keep_metrics(config, rows, chunks):
    """Save collected counts, mark every bucket of a whole chunk as collected, and drop old data."""
    with closing(connect(config)) as database, database:
        database.executemany("INSERT OR REPLACE INTO metrics VALUES (?,?,?,?,?)",
                             [(config.scope, query, bucket, key, value) for query, bucket, key, value in rows])
        database.executemany("INSERT OR IGNORE INTO collected VALUES (?,?,?)",
                             [(config.scope, query, bucket) for query, begin, stop in chunks
                              for bucket in range(begin, stop, 300)])
        newest = database.execute("SELECT MAX(bucket) FROM collected WHERE scope=?", (config.scope,)).fetchone()[0]
        if newest:
            for table in ("metrics", "collected"):
                database.execute(f"DELETE FROM {table} WHERE scope=? AND bucket<?", (config.scope, newest - RETENTION))


def series(config, query, begin, stop):
    """(collected buckets, {key: {bucket: value}}) of one query in [begin, stop)."""
    with closing(connect(config)) as database:
        buckets = [bucket for (bucket,) in database.execute(
            "SELECT bucket FROM collected WHERE scope=? AND query=? AND bucket>=? AND bucket<? ORDER BY bucket",
            (config.scope, query, begin, stop))]
        values = {}
        for key, bucket, value in database.execute(
                "SELECT key, bucket, value FROM metrics WHERE scope=? AND query=? AND bucket>=? AND bucket<?",
                (config.scope, query, begin, stop)):
            values.setdefault(key, {})[bucket] = value
    return buckets, values


def keep_leads(config, leads):
    """Save leads, once each. Return them with their ids, strongest first."""
    with closing(connect(config)) as database, database:
        kept = []
        for kind, source, key, first, last, observed, usual, score in leads:
            database.execute("INSERT INTO leads (scope, kind, source, key, first, last, observed, usual, score) "
                             "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT (scope, kind, source, key, first) DO UPDATE SET "
                             "last=excluded.last, observed=excluded.observed, score=excluded.score",
                             (config.scope, kind, source, key, first, last, observed, usual, score))
            number = database.execute("SELECT id FROM leads WHERE scope=? AND kind=? AND source=? AND key=? AND first=?",
                                      (config.scope, kind, source, key, first)).fetchone()[0]
            kept.append((number, kind, source, key, first, last, observed, usual, score))
    return sorted(kept, key=lambda lead: -lead[8])


def leads(config, since=0):
    """Stored leads whose last bucket is at or after `since`, newest first."""
    with closing(connect(config)) as database:
        return database.execute("SELECT id, kind, source, key, first, last, observed, usual, score FROM leads "
                                "WHERE scope=? AND last>=? ORDER BY first DESC, score DESC", (config.scope, since)).fetchall()


def age(value, now):
    """A UTC timestamp as a short age such as `3h` or `5d`."""
    seconds = max(0, int((now - parse_utc(value)).total_seconds()))
    return f"{seconds // 86400}d" if seconds >= 86400 else f"{seconds // 3600}h" if seconds >= 3600 else f"{seconds // 60}m"
