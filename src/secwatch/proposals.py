"""Summarize adaptive experiments from published reports so an operator can promote rules by PR.

Read-only. Only the structured `- experiment:` tracking lines in `## Method state` are parsed.
Every printed field has passed a strict pattern, so report text (which may echo attacker-controlled
telemetry) cannot inject terminal escapes or misleading prose into the summary.
"""

import re
from collections import defaultdict
from datetime import timedelta

from secwatch.report import REPORT_NAME, parse_utc, read_header

LINE = re.compile(
    r"^- experiment: ([a-z0-9][a-z0-9-]{2,62}) \| (edge|identity|authorization|data|workload) \| "
    r"(win|no-gain|inconclusive|lost-coverage) \| (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)/(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)[ \t]*$",
    re.M,
)
METHOD_STATE = re.compile(r"^## Method state[ \t]*\n(.*?)(?=^## |\Z)", re.M | re.S)


def experiments(reports, since):
    """Yield (report name, id, area, result, start, end) for valid lines in reports ending after `since`."""
    for path in sorted(reports.glob("*.md")):
        if not REPORT_NAME.fullmatch(path.name):
            continue
        text = path.read_text(encoding="utf-8")
        try:
            _, window_end, _, _ = read_header(text)
        except ValueError:
            continue
        section = METHOD_STATE.search(text)
        if window_end < since or not section:
            continue
        for candidate, area, result, start, end in LINE.findall(section[1]):
            start, end = parse_utc(start), parse_utc(end)
            if start < end:
                yield path.name, candidate, area, result, start, end


def disjoint_wins(intervals):
    """Greedy count of pairwise non-overlapping intervals. A replayed interval counts once."""
    count, last_end = 0, None
    for start, end in sorted(set(intervals), key=lambda item: item[1]):
        if last_end is None or start >= last_end:
            count, last_end = count + 1, end
    return count


def active_rule_ids(adaptive_rules):
    text = adaptive_rules.read_text(encoding="utf-8")
    active = text.split("## Active rules", 1)[1] if "## Active rules" in text else ""
    return set(re.findall(r"`([a-z0-9][a-z0-9-]{2,62})`", active))


def summarize(reports, adaptive_rules, now, days=14):
    """Return one row per candidate: id, area, wins, other, status, win evidence."""
    grouped = defaultdict(list)
    for entry in experiments(reports, now - timedelta(days=days)):
        grouped[entry[1]].append(entry)
    active = active_rule_ids(adaptive_rules)
    rows = []
    for candidate, entries in sorted(grouped.items()):
        wins = [(start, end) for _, _, _, result, start, end in entries if result == "win"]
        evidence = sorted({(start, end, name) for name, _, _, result, start, end in entries if result == "win"})
        independent = disjoint_wins(wins)
        if candidate in active:
            status = "active"
        elif any(result == "lost-coverage" for _, _, _, result, _, _ in entries):
            status = "rejected"
        elif independent >= 2:
            status = "ready"
        elif independent == 1:
            status = "needs-1-more-win"
        else:
            status = "no-gain"
        areas = sorted({area for _, _, area, _, _, _ in entries})
        rows.append({"id": candidate, "area": ",".join(areas), "wins": independent,
                     "other": len(entries) - len(wins), "status": status, "evidence": evidence})
    return rows


def render(rows, days):
    if not rows:
        return f"No experiment lines in reports from the last {days} days."
    lines = [f"{'ID':<32} {'AREA':<14} {'WINS':>4} {'OTHER':>5}  STATUS"]
    lines += [f"{r['id']:<32} {r['area']:<14} {r['wins']:>4} {r['other']:>5}  {r['status']}" for r in rows]
    ready = [r for r in rows if r["status"] == "ready"]
    for row in ready:
        lines += ["", f"Ready to promote: {row['id']}"]
        lines += [f"  win {start:%Y-%m-%dT%H:%M:%SZ}/{end:%Y-%m-%dT%H:%M:%SZ}  {name}"
                  for start, end, name in row["evidence"]]
    if ready:
        lines += ["", "Next: read the Method state of those reports, copy the rule into "
                  "~/.config/secwatch/playbook/adaptive-rules.md under Active rules, and commit it to your config repository."]
    return "\n".join(lines)
