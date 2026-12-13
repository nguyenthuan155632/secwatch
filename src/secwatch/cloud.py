"""Cloud logs: what an investigation may read beyond Datadog.

The cloud account keeps logs that never reach Datadog or reach it sampled: firewall and load
balancer requests, the audit trail of the account itself, network flows, name lookups, and the
raw output of containers. An investigation may need any of them, so the agent is not held to a
fixed menu. It reads a catalogue of what exists and writes its own queries in its note.

The agent still never gets cloud access. The runner runs each query with the operator's own `aws`
command line session, and only when the query can do nothing but read:

- Athena: one statement that starts with SELECT or WITH and holds no statement keyword that
  writes, changes or exports, checked outside its string literals. It runs in a database the
  operator listed.
- CloudWatch Logs Insights: a query on a log group under a prefix the operator listed, inside
  the investigation's look-back window. That language cannot write.
- CloudTrail event history and GuardDuty findings: one fixed lookup each, by one attribute and a
  time range inside the window. They are API reads that the account is not billed for.

A query is stopped when it has scanned more than `max_scan_gb`, and a note may ask for at most
`queries` of them per round. Nothing runs unless `cloud_logs` is configured, and without a valid
session this step is skipped, not failed.
"""

import json
import re
import subprocess
import time
from secwatch.report import UTC_FORMAT, parse_utc

KEYS = {"aws_profile", "athena_workgroup", "athena_databases", "log_groups", "cloudtrail", "guardduty", "regions",
        "max_scan_gb", "queries", "rounds", "rows", "query_minutes", "max_tables", "max_log_groups", "history_days"}
NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
GROUP = re.compile(r"/?[A-Za-z0-9_./-]{1,256}")
REQUEST = re.compile(r"^```(athena|insights|cloudtrail|guardduty)[ \t]+([^\n`]+)\n(.*?)^```[ \t]*$", re.M | re.S)
ATTRIBUTE = re.compile(r"(EventName|Username|ResourceName|EventSource|AccessKeyId|EventId|ReadOnly|ResourceType)=([\w.:/@+*-]{1,200})")
REGION = re.compile(r"[a-z]{2}(?:-[a-z]+)+-\d")
HEADINGS = {"insights": "insights <log group> <from UTC> <to UTC>",
            "cloudtrail": "cloudtrail <attribute>=<value> <from UTC> <to UTC> [region]",
            "guardduty": "guardduty <from UTC> <to UTC> [region]"}
LITERAL = re.compile(r"'(?:[^']|'')*'")
COMMENT = re.compile(r"--[^\n]*|/\*.*?\*/", re.S)
WRITES = re.compile(r"\b(?:insert|create|drop|alter|unload|msck|delete|update|merge|grant|revoke|call|execute|prepare|"
                    r"deallocate|truncate|vacuum|optimize|use|set|reset|start|commit|rollback|analyze|refresh|comment)\b", re.I)
MAX_STATEMENT = 6000
MAX_ROWS = 120  # Defaults. `cloud_logs` may change the rows, tables, log groups and the time a query may take.
MAX_CELL = 240
MAX_TABLES = 40
MAX_GROUPS = 80
MAX_FINDINGS = 50  # The most the service returns in one read.
POLL_SECONDS = 3
HISTORY_DAYS = 30  # How far back a query about the incident's own subject may read, unless the operator says otherwise.
QUERY_TIMEOUT = 300


class CloudError(RuntimeError):
    """The cloud logs could not be read."""


class Refused(ValueError):
    """A query the note asked for may not run."""


def settings(data):
    """Validate the `cloud_logs` configuration object. Return it with defaults, or None when absent."""
    if data is None:
        return None
    if not isinstance(data, dict) or set(data) - KEYS:
        raise ValueError(f"cloud_logs must be an object with only: {', '.join(sorted(KEYS))}")
    for key in ("aws_profile", "athena_workgroup"):
        if key == "athena_workgroup" and key not in data and not data.get("athena_databases"):
            continue  # Only Athena needs a workgroup.
        if not isinstance(data.get(key), str) or not NAME.fullmatch(data[key]):
            raise ValueError(f"cloud_logs.{key} must be a name of letters, digits, `_`, `.` or `-`")
    databases, groups = data.get("athena_databases", []), data.get("log_groups", [])
    if (not isinstance(databases, list) or len(databases) > 20
            or not all(isinstance(name, str) and NAME.fullmatch(name) for name in databases)):
        raise ValueError("cloud_logs.athena_databases must be a list of at most 20 database names")
    if not isinstance(groups, list) or len(groups) > 20 or not all(isinstance(name, str) and GROUP.fullmatch(name) for name in groups):
        raise ValueError("cloud_logs.log_groups must be a list of at most 20 log group name prefixes")
    regions = data.get("regions", [])
    if not isinstance(regions, list) or len(regions) > 6 or not all(isinstance(name, str) and REGION.fullmatch(name) for name in regions):
        raise ValueError("cloud_logs.regions must be a list of at most 6 region names")
    switches = {key: data.get(key, False) for key in ("cloudtrail", "guardduty")}
    if not all(isinstance(value, bool) for value in switches.values()):
        raise ValueError("cloud_logs.cloudtrail and cloud_logs.guardduty must be true or false")
    if not databases and not groups and not any(switches.values()):
        raise ValueError("cloud_logs needs athena_databases, log_groups, cloudtrail or guardduty")
    limits = {}
    for key, default, most in (("max_scan_gb", 150, 5000), ("queries", 4, 8), ("rounds", 2, 3), ("rows", MAX_ROWS, 500),
                               ("query_minutes", QUERY_TIMEOUT // 60, 15), ("max_tables", MAX_TABLES, 200), ("max_log_groups", MAX_GROUPS, 500),
                               ("history_days", HISTORY_DAYS, 400)):
        limits[key] = data.get(key, default)
        if not isinstance(limits[key], int) or isinstance(limits[key], bool) or not 1 <= limits[key] <= most:
            raise ValueError(f"cloud_logs.{key} must be an integer between 1 and {most}")
    return {**data, "athena_databases": databases, "log_groups": groups, "regions": regions, **switches, **limits}


def readonly(statement):
    """Why an Athena statement may not run, or None when it can only read."""
    bare = COMMENT.sub(" ", LITERAL.sub("''", statement)).strip()
    if "'" in bare.replace("''", ""):
        return "a string literal is not closed"
    if ";" in bare:
        return "more than one statement"
    if not re.match(r"(?:select|with)\b", bare, re.I):
        return "it does not start with SELECT or WITH"
    found = WRITES.search(bare)
    return f"it holds the keyword {found[0].upper()}" if found else None


def _span(start, end, since, now):
    start, end = parse_utc(start), parse_utc(end)
    if not since <= start < end <= now:
        raise Refused(f"the time range must lie inside {since.strftime(UTC_FORMAT)} to {now.strftime(UTC_FORMAT)}")
    return start, end


def _region(cloud, words):
    """The region a heading names, or None for the profile's own. It must be one the operator listed."""
    if words and words[0] not in cloud["regions"]:
        raise Refused(f"region `{words[0]}` is not listed")
    return words[0] if words else None


def _target(kind, heading, statement, cloud, since, now):
    """What one request names, checked. Raise Refused with the reason when it may not run."""
    words = heading.split()
    if kind in ("athena", "insights") and (not statement or len(statement) > MAX_STATEMENT):
        raise Refused("the query is empty or too long")
    if kind == "athena":
        if heading not in cloud["athena_databases"]:
            raise Refused(f"database `{heading}` is not listed")
        reason = readonly(statement)
        if reason:
            raise Refused(reason)
        return heading
    if kind == "insights":
        if len(words) != 3:
            raise ValueError(heading)
        if not GROUP.fullmatch(words[0]) or not any(words[0].startswith(prefix) for prefix in cloud["log_groups"]):
            raise Refused(f"log group `{words[0]}` is not under a listed prefix")
        return (words[0], *_span(words[1], words[2], since, now))
    if not cloud[kind]:
        raise Refused(f"`{kind}` is not turned on in cloud_logs")
    if kind == "cloudtrail":
        found = ATTRIBUTE.fullmatch(words[0]) if len(words) in (3, 4) else None
        if not found:
            raise ValueError(heading)
        return (found[1], found[2], *_span(words[1], words[2], since, now), _region(cloud, words[3:]))
    if len(words) not in (2, 3):
        raise ValueError(heading)
    return (*_span(words[0], words[1], since, now), _region(cloud, words[2:]))


def requests(note, cloud, since, now):
    """The queries a note asks for. Return (accepted, refused) where accepted holds
    (kind, target, statement) and refused holds one line of explanation each.

    A time range must lie between `since` and `now`. An Athena statement carries its own time
    filter, which is not parsed: the scan limit is what bounds it."""
    accepted, refused = [], []
    for kind, heading, statement in REQUEST.findall(note):
        try:
            target = _target(kind, heading.strip(), statement.strip(), cloud, since, now)
        except Refused as reason:
            refused.append(f"{kind} query refused: {reason}")
        except (ValueError, IndexError):
            refused.append(f"{kind} query refused: the heading must be: {HEADINGS[kind]}")
        else:
            if len(accepted) >= cloud["queries"]:
                refused.append(f"{kind} query refused: only {cloud['queries']} queries per round")
            else:
                accepted.append((kind, target, statement.strip()))
    return accepted, refused


def _aws(cloud, *arguments, timeout=60, region=None):
    """Run one `aws` command with the configured profile. It never prompts: without a session it fails."""
    try:
        done = subprocess.run(["aws", *arguments, "--profile", cloud["aws_profile"], "--output", "json", "--no-cli-pager",
                               *(["--region", region] if region else [])],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CloudError(f"the aws command did not run ({type(error).__name__})") from error
    if done.returncode:
        raise CloudError(" ".join((done.stderr or done.stdout).split())[-240:])
    return json.loads(done.stdout) if done.stdout.strip() else {}


def available(cloud):
    """True when the profile has a session that works without asking for a code."""
    try:
        _aws(cloud, "sts", "get-caller-identity", timeout=20)
        return True
    except (CloudError, ValueError):
        return False


def catalogue(cloud):
    """What can be queried, as a Markdown file for the agent: tables with their columns, and log groups."""
    lines = ["# Cloud log sources", "", "Queries on these are run for you by the runner. Column types are cut short.", ""]
    for database in cloud["athena_databases"]:
        lines += [f"## Athena database `{database}`", ""]
        try:
            tables = _aws(cloud, "glue", "get-tables", "--database-name", database, "--max-items", str(cloud["max_tables"])).get("TableList", [])
        except (CloudError, ValueError) as error:
            lines += [f"Not readable: {error}", ""]
            continue
        for table in tables:
            columns = ", ".join(f"{column['Name']} {column.get('Type', '')[:60]}"
                                for column in table.get("StorageDescriptor", {}).get("Columns", []))
            keys = ", ".join(f"{key['Name']} {key.get('Type', '')}" for key in table.get("PartitionKeys", []))
            form = table.get("Parameters", {}).get("projection.date.format") or table.get("Parameters", {}).get("projection.dt.format")
            lines += [f"- `{table['Name']}`" + (f" (partitioned by {keys}" + (f", written as {form}" if form else "") + ")" if keys else "")
                      + f": {columns[:1500]}"]
        lines.append("")
    for prefix in cloud["log_groups"]:
        lines += [f"## Log groups under `{prefix}`", ""]
        try:
            groups = _aws(cloud, "logs", "describe-log-groups", "--log-group-name-prefix", prefix,
                          "--max-items", str(cloud["max_log_groups"])).get("logGroups", [])
            lines += [f"- `{group['logGroupName']}`" for group in groups] or ["None."]
        except (CloudError, ValueError) as error:
            lines.append(f"Not readable: {error}")
        lines.append("")
    places = "the profile's own region" + "".join(f", `{name}`" for name in cloud["regions"])
    if cloud["cloudtrail"]:
        lines += ["## CloudTrail event history", "", "Who did what on the cloud account itself: sign-ins, and calls that create, change or delete "
                  "a resource. Not the reads and writes of data. One lookup takes one attribute: EventName, Username, ResourceName, EventSource, "
                  "AccessKeyId, EventId, ReadOnly or ResourceType. `ReadOnly=false` lists every change, but the applications' own routine calls fill its "
                  f"{cloud['rows']} rows, so name the service (`EventSource=iam.amazonaws.com`) or the call (`EventName=ConsoleLogin`) when you can. Events of account-wide services such as "
                  f"identity management are kept in `us-east-1`. Regions: {places}.", ""]
    if cloud["guardduty"]:
        lines += ["## GuardDuty findings", ""]
        for name in (None, *cloud["regions"]):
            try:
                on = bool(_aws(cloud, "guardduty", "list-detectors", region=name).get("DetectorIds"))
                lines.append(f"- {name or 'the profile region'}: " + ("the account's own threat findings, by the time they were last updated."
                                                                        if on else "not turned on."))
            except (CloudError, ValueError) as error:
                lines.append(f"- {name or 'the profile region'}: not readable: {error}")
        lines.append("")
    return "\n".join(lines)


def _wait(cloud, poll, stop, sleep):
    """Poll until the query ends. Return its last state, or stop it when it scans too much or takes too long."""
    limit = cloud["max_scan_gb"] * 1e9
    for _ in range(cloud["query_minutes"] * 60 // POLL_SECONDS):
        state, scanned, detail = poll()
        if scanned > limit:
            stop()
            raise CloudError(f"stopped after scanning {scanned / 1e9:.0f} GB, over the limit of {cloud['max_scan_gb']} GB. "
                             "Narrow the partition or time filter.")
        if state != "running":
            if state != "done":
                raise CloudError(f"the query failed: {detail}")
            return scanned
        sleep(POLL_SECONDS)
    stop()
    raise CloudError("the query did not finish in time")


def athena(cloud, database, statement, sleep=time.sleep):
    """Run one Athena query. Return (rows as lists of text with the header first, bytes scanned)."""
    run = _aws(cloud, "athena", "start-query-execution", "--work-group", cloud["athena_workgroup"],
               "--query-execution-context", f"Database={database}", "--query-string", statement)["QueryExecutionId"]

    def poll():
        execution = _aws(cloud, "athena", "get-query-execution", "--query-execution-id", run)["QueryExecution"]
        state = {"SUCCEEDED": "done", "FAILED": "failed", "CANCELLED": "failed"}.get(execution["Status"]["State"], "running")
        return (state, execution.get("Statistics", {}).get("DataScannedInBytes", 0),
                " ".join(str(execution["Status"].get("StateChangeReason", "")).split())[:300])
    scanned = _wait(cloud, poll, lambda: _aws(cloud, "athena", "stop-query-execution", "--query-execution-id", run), sleep)
    result = _aws(cloud, "athena", "get-query-results", "--query-execution-id", run, "--max-items", str(cloud["rows"] + 1))
    return [[cell.get("VarCharValue", "") for cell in row["Data"]] for row in result["ResultSet"]["Rows"]], scanned


def insights(cloud, group, start, end, statement, sleep=time.sleep):
    """Run one CloudWatch Logs Insights query. Return (rows with the header first, bytes scanned)."""
    run = _aws(cloud, "logs", "start-query", "--log-group-name", group, "--start-time", str(int(start.timestamp())),
               "--end-time", str(int(end.timestamp())), "--limit", str(cloud["rows"]), "--query-string", statement)["queryId"]
    last = {}

    def poll():
        last.update(_aws(cloud, "logs", "get-query-results", "--query-id", run))
        state = {"Complete": "done", "Failed": "failed", "Cancelled": "failed", "Timeout": "failed"}.get(last.get("status"), "running")
        return state, last.get("statistics", {}).get("bytesScanned", 0), str(last.get("status"))
    scanned = _wait(cloud, poll, lambda: _aws(cloud, "logs", "stop-query", "--query-id", run), sleep)
    records = [{cell["field"]: cell.get("value", "") for cell in row if cell["field"] != "@ptr"} for row in last.get("results", [])]
    header = list(dict.fromkeys(field for record in records for field in record))
    return [header, *([record.get(field, "") for field in header] for record in records)], scanned


def trail(cloud, key, value, start, end, region=None):
    """Look up CloudTrail events by one attribute. Return (rows with the header first, 0 bytes billed)."""
    events = _aws(cloud, "cloudtrail", "lookup-events", "--lookup-attributes", json.dumps([{"AttributeKey": key, "AttributeValue": value}]),
                  "--start-time", start.strftime(UTC_FORMAT), "--end-time", end.strftime(UTC_FORMAT), "--max-items", str(cloud["rows"]),
                  region=region).get("Events", [])
    rows = [["time", "event", "service", "user", "from address", "agent", "error", "region", "resources"]]
    for event in events:
        try:
            detail = json.loads(event.get("CloudTrailEvent") or "{}")
        except ValueError:
            detail = {}
        rows.append([detail.get("eventTime", ""), event.get("EventName", ""), event.get("EventSource", ""), event.get("Username", ""),
                     detail.get("sourceIPAddress", ""), detail.get("userAgent", ""), detail.get("errorCode", ""), detail.get("awsRegion", ""),
                     ", ".join(str(item.get("ResourceName", "")) for item in event.get("Resources", [])[:5])])
    return rows, 0


def findings(cloud, start, end, region=None):
    """Read GuardDuty findings last updated in a time range. Return (rows with the header first, 0 bytes billed)."""
    detectors = _aws(cloud, "guardduty", "list-detectors", region=region).get("DetectorIds", [])
    if not detectors:
        raise CloudError("GuardDuty is not turned on in this region")
    between = {"GreaterThanOrEqual": int(start.timestamp() * 1000), "LessThanOrEqual": int(end.timestamp() * 1000)}
    found = _aws(cloud, "guardduty", "list-findings", "--detector-id", detectors[0], "--finding-criteria",
                 json.dumps({"Criterion": {"updatedAt": between}}), "--max-items", str(MAX_FINDINGS), region=region).get("FindingIds", [])
    details = _aws(cloud, "guardduty", "get-findings", "--detector-id", detectors[0], "--finding-ids", *found,
                   region=region).get("Findings", []) if found else []
    rows = [["updated", "severity", "type", "title", "resource", "count", "first seen", "region"]]
    for item in sorted(details, key=lambda item: -float(item.get("Severity") or 0)):
        service = item.get("Service") or {}
        rows.append([item.get("UpdatedAt", ""), item.get("Severity", ""), item.get("Type", ""), item.get("Title", ""),
                     (item.get("Resource") or {}).get("ResourceType", ""), service.get("Count", ""), service.get("EventFirstSeen", ""),
                     item.get("Region", "")])
    return rows, 0


RUNNERS = {"athena": lambda cloud, target, statement, sleep: athena(cloud, target, statement, sleep),
           "insights": lambda cloud, target, statement, sleep: insights(cloud, *target, statement, sleep),
           "cloudtrail": lambda cloud, target, statement, sleep: trail(cloud, *target),
           "guardduty": lambda cloud, target, statement, sleep: findings(cloud, *target)}


def _where(target):
    """One line that names what a query read."""
    if isinstance(target, str):
        return target
    return " ".join(part.strftime(UTC_FORMAT) if hasattr(part, "strftime") else str(part) for part in target if part is not None)


def _table(rows, most):
    if len(rows) < 2:
        return "No row matched."
    clean = lambda cell: " ".join(str(cell).replace("|", "/").split())[:MAX_CELL]
    return "\n".join(["| " + " | ".join(clean(cell) for cell in rows[0]) + " |", "| " + " | ".join("---" for _ in rows[0]) + " |",
                      *("| " + " | ".join(clean(cell) for cell in row) + " |" for row in rows[1:most + 1])])


def evidence(cloud, accepted, refused, sleep=time.sleep):
    """Run the accepted queries. Return (a Markdown file with every result or error, a summary line)."""
    parts, ran, scanned_all = ["# Cloud query results", "", f"At most {cloud['rows']} rows per query are shown. Times are UTC.", ""], 0, 0
    for number, (kind, target, statement) in enumerate(accepted, 1):
        parts += [f"## Query {number}: {kind} `{_where(target)}`", "", *(["```", statement, "```", ""] if statement else [])]
        try:
            rows, scanned = RUNNERS[kind](cloud, target, statement, sleep)
            ran, scanned_all = ran + 1, scanned_all + scanned
            parts += [f"{max(len(rows) - 1, 0)} row(s), {scanned / 1e9:.2f} GB scanned.", "", _table(rows, cloud["rows"]), ""]
        except (CloudError, ValueError, KeyError) as error:
            parts += [f"Not run: {error}", ""]
    parts += [f"- {line}" for line in refused]
    return "\n".join(parts) + "\n", f"{ran} of {len(accepted)} cloud queries ran, {scanned_all / 1e9:.1f} GB scanned, {len(refused)} refused"
