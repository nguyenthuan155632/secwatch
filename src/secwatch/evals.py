"""Regression cases for the investigation: a past window and the facts a good report must state.

A case is a JSON file in `~/.config/secwatch/evals/`. `secwatch eval` runs the agent on the case's
window through the same gate as a scan and judges the draft with fixed patterns, not with a model:

- every `expect` entry must match a finding of at least the given severity that mentions the given
  facts, so the agent has to have looked;
- no `reject` entry may match a finding above the given severity, so a known-benign pattern must
  stay quiet.

An eval run publishes nothing: no report, no checkpoint, no Slack, no incident. The draft is kept
under `evals/` in the state directory. `--report` judges an existing report without running anything,
which also works after the window has left the log retention.
"""

import json
import re
from datetime import datetime

from secwatch.config import service_patterns
from secwatch.report import UTC, parse_utc

RANK = {"low": 1, "medium": 2, "high": 3}
NAME = re.compile(r"[a-z0-9][a-z0-9-]{1,62}")
FINDINGS = re.compile(r"^## Findings[ \t]*\n(.*?)(?=^## |\Z)", re.M | re.S)


def load(path):
    """Read and validate one case file."""
    case = json.loads(path.read_text(encoding="utf-8"))
    allowed = {"window_start_utc", "window_end_utc", "services", "expect", "reject", "note"}
    if not isinstance(case, dict) or case.keys() - allowed or not NAME.fullmatch(path.stem):
        raise ValueError(f"{path}: a case is named in lowercase letters, digits and hyphens and accepts only: "
                         + ", ".join(sorted(allowed)))
    start, end = parse_utc(case["window_start_utc"]), parse_utc(case["window_end_utc"])
    if not start < end:
        raise ValueError(f"{path}: the window start must be before its end")
    checks = []
    for kind, limit in (("expect", "min_severity"), ("reject", "max_severity")):
        for entry in case.get(kind, []):
            if not isinstance(entry, dict) or entry.keys() - {"finding", limit, "verified", "mentions"}:
                raise ValueError(f"{path}: an {kind} entry accepts only finding, {limit}, verified and mentions")
            mentions = entry.get("mentions", [])
            if (not isinstance(entry.get("finding"), str) or entry.get(limit, "low") not in RANK
                    or not isinstance(mentions, list) or (kind == "reject" and (mentions or "verified" in entry))):
                raise ValueError(f"{path}: an {kind} entry needs `finding`, a pattern, and a severity of low, medium or high")
            for pattern in (entry["finding"], *mentions):
                re.compile(pattern)
            checks.append((kind, entry["finding"], entry.get(limit, "low"), entry.get("verified"), mentions))
    if not checks:
        raise ValueError(f"{path}: a case needs at least one expect or reject entry")
    return {"name": path.stem, "start": start, "end": end, "services": service_patterns(case.get("services", [])),
            "checks": checks}


def cases(directory, name=None):
    paths = sorted(directory.glob("*.json")) if directory.is_dir() else []
    chosen = [path for path in paths if name in (None, path.stem)]
    if not chosen:
        raise ValueError(f"No eval case `{name}` in {directory}" if name else
                         f"No eval cases yet. Add JSON files to {directory} (see the README).")
    return [load(path) for path in chosen]


def findings(body):
    """Each finding of a report as (heading and text, severity or None, verified or None)."""
    section = FINDINGS.search(body)
    found = []
    for block in re.split(r"^(?=### )", section[1] if section else "", flags=re.M):
        if not block.startswith("### "):
            continue
        label = re.split(r"\s[—–-]\s", block.split("\n", 1)[0])[-1]
        words = set(re.findall(r"[a-z]+", re.sub(r"\(.*?\)", "", label.lower())))
        severity = next((level for level in ("high", "medium", "low") if level in words), None)
        found.append((block, severity, False if "unverified" in words else True if "verified" in words else None))
    return found


def judge(body, case):
    """Return [(passed, description)] for every check of the case."""
    found, results = findings(body), []
    for kind, pattern, level, verified, mentions in case["checks"]:
        matching = [(text, severity, checked) for text, severity, checked in found if re.search(pattern, text, re.I)]
        if kind == "reject":
            loud = [severity for _, severity, _ in matching if severity is None or RANK[severity] > RANK[level]]
            results.append((not loud, f"reject /{pattern}/ above {level}"
                            + (f": reported as {', '.join(str(severity) for severity in loud)}" if loud else "")))
            continue
        reasons = ["no finding matches"] if not matching else []
        passed = False
        for text, severity, checked in matching:
            missing = [mention for mention in mentions if not re.search(mention, text, re.I)]
            problems = ([f"severity {severity}"] if severity is None or RANK[severity] < RANK[level] else []) + (
                [f"{'verified' if checked else 'unverified'}"] if verified is not None and checked is not verified else []) + (
                [f"does not mention /{mention}/" for mention in missing])
            passed = passed or not problems
            reasons += problems
        results.append((passed, f"expect /{pattern}/ at least {level}" + ("" if passed else f": {'; '.join(reasons)}")))
    return results


def stamp():
    return datetime.now(UTC).strftime("%Y-%m-%dT%H%M%SZ")
