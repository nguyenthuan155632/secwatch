"""Deterministic detection over the collected counts: baselines, new values and correlation rules.

Everything here produces leads, never findings. A lead says where the numbers moved, with the
figures that say so, and the agent verifies it under the playbook. The same data always gives the
same leads.

Baseline (query kind `level`). Each key is compared with its own history at the same hour of the
week, one hour either side, over four weeks. Two tests must agree: a robust z-score on the median
and the median absolute deviation, and a rank test that turns the count into a probability, so a
large service and a small one are judged on one scale. A bucket that produced a lead is left out
of later baselines, so an attack cannot teach the baseline that it is normal. A sustained shift
that never spikes is caught separately, by a whole window sitting above the usual upper range.

New values (query kind `novel`). A key never seen in at least a week of history is a lead.

Rules (`rules.json`). Count, distinct-count and ordered-sequence rules in the shape of Sigma
correlation rules, evaluated over the same counts.
"""

import json
from statistics import median

from secwatch.collect import BUCKET, IDENTIFIER, _utc

WEEK = 7 * 86400
HISTORY = 4 * WEEK
MIN_SAMPLES = 36  # Three hours of buckets. Below this a key has no baseline, and says so by giving no lead.
Z_LIMIT = 6.0
P_LIMIT = 0.03
SUSTAINED_BUCKETS = 6
NOVEL_HISTORY = WEEK
TYPES = ("event_count", "value_count", "temporal_ordered")


def baseline(values, buckets, bucket, tainted):
    """History of one key for `bucket`: same hour of the week one hour either side, else every hour."""
    usable = [past for past in buckets if bucket - HISTORY <= past < bucket - 3600 and past not in tainted]
    near = [past for past in usable if min((bucket - past) % WEEK, (past - bucket) % WEEK) <= 3600 + BUCKET]
    chosen = near if len(near) >= MIN_SAMPLES else usable
    return [values.get(past, 0) for past in chosen] if len(chosen) >= MIN_SAMPLES else None


def judge(observed, history):
    """(usual, z, p) of one count against its history."""
    usual = median(history)
    spread = max(1.4826 * median(abs(value - usual) for value in history), 0.1 * usual, 1.0)
    return usual, (observed - usual) / spread, (1 + sum(value >= observed for value in history)) / (len(history) + 1)


def level_leads(query, buckets, values, begin, stop, tainted):
    """Spike and sustained leads of one `level` query for the buckets in [begin, stop)."""
    recent = [bucket for bucket in buckets if begin <= bucket < stop]
    leads = []
    for key, counts in values.items():
        skip = tainted.get(key, set())
        hits, judged = [], []
        for bucket in recent:
            history = baseline(counts, buckets, bucket, skip)
            if history is None:
                continue
            observed = counts.get(bucket, 0)
            usual, z, p = judge(observed, history)
            judged.append((bucket, observed, sorted(history)[int(len(history) * 0.9)], usual))
            if observed >= query["min"] and z >= Z_LIMIT and p <= P_LIMIT:
                hits.append((bucket, observed, usual, z))
        for run in _runs(hits):
            peak = max(run, key=lambda hit: hit[3])
            leads.append(("spike", query["id"], key, run[0][0], run[-1][0], peak[1], peak[2], round(peak[3], 1)))
        if not hits and len(judged) >= SUSTAINED_BUCKETS and all(observed > upper for _, observed, upper, _ in judged):
            level, usual = median(observed for _, observed, _, _ in judged), median(usual for *_, usual in judged)
            if level >= query["min"] and level >= 2 * max(usual, 1):
                leads.append(("sustained", query["id"], key, judged[0][0], judged[-1][0], level, usual,
                              round(level / max(usual, 1), 1)))
    return leads


def novel_leads(query, buckets, values, begin, stop):
    """Keys that appear in [begin, stop) after at least a week of history without them."""
    past = [bucket for bucket in buckets if bucket < begin]
    if not past or begin - past[0] < NOVEL_HISTORY:
        return []
    leads = []
    for key, counts in values.items():
        new = sorted(bucket for bucket in counts if begin <= bucket < stop)
        total = sum(counts[bucket] for bucket in new)
        if new and total >= query["min"] and not any(bucket < begin for bucket in counts):
            leads.append(("novel", query["id"], key, new[0], new[-1], total, 0, float(total)))
    return leads


def _runs(hits):
    """Group hits on consecutive buckets, so one burst is one lead."""
    runs = []
    for hit in hits:
        if runs and hit[0] - runs[-1][-1][0] <= BUCKET:
            runs[-1].append(hit)
        else:
            runs.append([hit])
    return runs


def load_rules(path, queries):
    """Read and validate correlation rules against the query pack. Return a list of rule dicts."""
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    columns = {query["id"]: query["keys"] for query in queries}
    if not isinstance(data, list) or len(data) > 30:
        raise ValueError(f"{path} must be a JSON list of at most 30 rules")
    rules, names = [], set()
    for rule in data:
        name = rule.get("id") if isinstance(rule, dict) else None
        if not isinstance(name, str) or not IDENTIFIER.fullmatch(name) or name in names or rule.get("type") not in TYPES:
            raise ValueError(f"{path}: each rule needs a unique id and a type of {', '.join(TYPES)}")
        span = rule.get("timespan_minutes")
        if not isinstance(span, int) or isinstance(span, bool) or not 5 <= span <= 1440 or span % 5:
            raise ValueError(f"{path}: rule `{name}` needs timespan_minutes, a multiple of 5 up to 1440")
        if rule["type"] == "temporal_ordered":
            parts = rule.get("rules")
            if (rule.keys() - {"id", "type", "rules", "timespan_minutes"} or not isinstance(parts, list) or len(parts) != 2
                    or not all(part in names for part in parts)):
                raise ValueError(f"{path}: rule `{name}` needs `rules`: two ids of rules defined before it")
            groups = [next(known["group_by"] for known in rules if known["id"] == part) for part in parts]
            if len(groups[0]) != len(groups[1]):
                raise ValueError(f"{path}: the two rules of `{name}` must group by the same number of columns")
        else:
            keys = columns.get(rule.get("metric"))
            allowed = {"id", "type", "metric", "where", "group_by", "timespan_minutes", "gte", "generate", "distinct"}
            where, group = rule.get("where", {}), rule.get("group_by", [])
            if rule.keys() - allowed or keys is None:
                raise ValueError(f"{path}: rule `{name}` needs `metric`, the id of a query in the query pack")
            if (not isinstance(where, dict) or not isinstance(group, list) or not set(where) | set(group) <= set(keys)
                    or not all(isinstance(value, list) and all(isinstance(item, str) for item in value)
                               for value in where.values())):
                raise ValueError(f"{path}: rule `{name}`: where and group_by may name only {', '.join(keys)}")
            if not isinstance(rule.get("gte"), int) or isinstance(rule["gte"], bool) or rule["gte"] < 1:
                raise ValueError(f"{path}: rule `{name}` needs gte, a whole number of at least 1")
            if (rule["type"] == "value_count") != (rule.get("distinct") in keys) or rule.get("distinct") in group:
                raise ValueError(f"{path}: a value_count rule, and only it, needs `distinct`: a column outside group_by")
            rule = {"where": {}, "group_by": [], "generate": True, **rule}
            if not isinstance(rule["generate"], bool):
                raise ValueError(f"{path}: rule `{name}`: generate must be true or false")
        names.add(name)
        rules.append(rule)
    return rules


def _matches(rule, keys, series, begin, stop):
    """{group: [(bucket, measure)]} for every bucket in [begin, stop) where the rule's condition holds
    over the timespan that ends with that bucket."""
    buckets, values = series
    span = rule["timespan_minutes"] * 60
    index = {name: position for position, name in enumerate(keys)}
    grouped = {}
    for key, counts in values.items():
        parts = json.loads(key)
        if any(parts[index[name]] not in allowed for name, allowed in rule["where"].items()):
            continue
        group = json.dumps([parts[index[name]] for name in rule["group_by"]])
        member = parts[index[rule["distinct"]]] if rule["type"] == "value_count" else None
        for bucket, count in counts.items():
            grouped.setdefault(group, []).append((bucket, member, count))
    found = {}
    for group, events in grouped.items():
        for bucket in (bucket for bucket in buckets if begin <= bucket < stop):
            inside = [(member, count) for at, member, count in events if bucket - span < at <= bucket]
            measure = (len({member for member, _ in inside}) if rule["type"] == "value_count"
                       else sum(count for _, count in inside))
            if measure >= rule["gte"]:
                found.setdefault(group, []).append((bucket, measure))
    return found


def rule_leads(rules, queries, load, begin, stop):
    """Leads of the correlation rules for [begin, stop). `load(query id, begin, stop)` returns a series."""
    keys = {query["id"]: query["keys"] for query in queries}
    matches, leads = {}, []
    for rule in rules:
        span = rule["timespan_minutes"] * 60
        if rule["type"] == "temporal_ordered":
            first, second = (matches[part] for part in rule["rules"])
            for group in sorted(set(first) & set(second)):
                start = first[group][0][0]
                later = [(bucket, measure) for bucket, measure in second[group] if start <= bucket <= start + span]
                if later:
                    leads.append(("rule", rule["id"], group, start, later[0][0], later[0][1], 0, float(later[0][1])))
            continue
        # The first rule of a sequence may have fired up to a day before this window.
        reach = max((other["timespan_minutes"] * 60 for other in rules
                     if other["type"] == "temporal_ordered" and rule["id"] in other["rules"]), default=0)
        series = load(rule["metric"], begin - span - reach, stop)
        matches[rule["id"]] = _matches(rule, keys[rule["metric"]], series, begin - reach, stop)
        if rule["generate"]:
            for group, hits in matches[rule["id"]].items():
                hits = [hit for hit in hits if hit[0] >= begin]
                if hits:
                    peak = max(measure for _, measure in hits)
                    leads.append(("rule", rule["id"], group, hits[0][0], hits[-1][0], peak, rule["gte"],
                                  round(peak / rule["gte"], 1)))
    return leads


def render(leads, limit=12):
    """Leads as the Markdown run input for the agent, strongest first."""
    lines = []
    for number, kind, source, key, first, last, observed, usual, score in leads[:limit]:
        what = " / ".join(json.loads(key)) or "(all)"
        lines.append(f"- L{number} | {kind} | `{source}` | {what} | {_utc(first)} to {_utc(last + BUCKET)} | "
                     f"observed {observed:g} | usual {usual:g} | score {score:g}")
    return "\n".join(lines) + "\n" if lines else ""
