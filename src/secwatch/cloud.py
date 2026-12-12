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

A query is stopped when it has scanned more than `max_scan_gb`, and a note may ask for at most
`queries` of them per round. Nothing runs unless `cloud_logs` is configured, and without a valid
session this step is skipped, not failed.
"""

import json
import re
import subprocess
import time
from secwatch.report import UTC_FORMAT, parse_utc

KEYS = {"aws_profile", "athena_workgroup", "athena_databases", "log_groups", "max_scan_gb", "queries"}
NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
GROUP = re.compile(r"/?[A-Za-z0-9_./-]{1,256}")
REQUEST = re.compile(r"^```(athena|insights)[ \t]+([^\n`]+)\n(.*?)^```[ \t]*$", re.M | re.S)
LITERAL = re.compile(r"'(?:[^']|'')*'")
COMMENT = re.compile(r"--[^\n]*|/\*.*?\*/", re.S)
WRITES = re.compile(r"\b(?:insert|create|drop|alter|unload|msck|delete|update|merge|grant|revoke|call|execute|prepare|"
                    r"deallocate|truncate|vacuum|optimize|use|set|reset|start|commit|rollback|analyze|refresh|comment)\b", re.I)
MAX_STATEMENT = 6000
MAX_ROWS = 120
MAX_CELL = 240
MAX_TABLES = 40
MAX_GROUPS = 80
POLL_SECONDS = 3
QUERY_TIMEOUT = 300


class CloudError(RuntimeError):
    """The cloud logs could not be read."""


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
    if not databases and not groups:
        raise ValueError("cloud_logs needs athena_databases or log_groups")
    limits = {}
    for key, default, most in (("max_scan_gb", 150, 5000), ("queries", 4, 8)):
        limits[key] = data.get(key, default)
        if not isinstance(limits[key], int) or isinstance(limits[key], bool) or not 1 <= limits[key] <= most:
            raise ValueError(f"cloud_logs.{key} must be an integer between 1 and {most}")
    return {**data, "athena_databases": databases, "log_groups": groups, **limits}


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


def requests(note, cloud, since, now):
    """The queries a note asks for. Return (accepted, refused) where accepted holds
    (kind, target, statement) and refused holds one line of explanation each.

    A Logs Insights range must lie between `since` and `now`. An Athena statement carries its own
    time filter, which is not parsed: the scan limit is what bounds it."""
    accepted, refused = [], []
    for kind, target, statement in REQUEST.findall(note):
        statement, target, reason = statement.strip(), target.strip(), None
        if not statement or len(statement) > MAX_STATEMENT:
            reason = "the query is empty or too long"
        elif kind == "athena":
            reason = (f"database `{target}` is not listed" if target not in cloud["athena_databases"] else readonly(statement))
        else:
            words = target.split()
            try:
                start, end = (parse_utc(word) for word in words[1:3])
                if len(words) != 3 or not GROUP.fullmatch(words[0]) or not any(words[0].startswith(prefix) for prefix in cloud["log_groups"]):
                    reason = f"log group `{words[0] if words else ''}` is not under a listed prefix"
                elif not since <= start < end <= now:
                    reason = f"the time range must lie inside {since.strftime(UTC_FORMAT)} to {now.strftime(UTC_FORMAT)}"
                else:
                    target = (words[0], start, end)
            except (ValueError, IndexError):
                reason = "the heading must be: insights <log group> <from UTC> <to UTC>"
        if reason:
            refused.append(f"{kind} query refused: {reason}")
        elif len(accepted) >= cloud["queries"]:
            refused.append(f"{kind} query refused: only {cloud['queries']} queries per round")
        else:
            accepted.append((kind, target, statement))
    return accepted, refused


def _aws(cloud, *arguments, timeout=60):
    """Run one `aws` command with the configured profile. It never prompts: without a session it fails."""
    try:
        done = subprocess.run(["aws", *arguments, "--profile", cloud["aws_profile"], "--output", "json", "--no-cli-pager"],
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
            tables = _aws(cloud, "glue", "get-tables", "--database-name", database, "--max-items", str(MAX_TABLES)).get("TableList", [])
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
                          "--max-items", str(MAX_GROUPS)).get("logGroups", [])
            lines += [f"- `{group['logGroupName']}`" for group in groups] or ["None."]
        except (CloudError, ValueError) as error:
            lines.append(f"Not readable: {error}")
        lines.append("")
    return "\n".join(lines)


def _wait(cloud, poll, stop, sleep):
    """Poll until the query ends. Return its last state, or stop it when it scans too much or takes too long."""
    limit = cloud["max_scan_gb"] * 1e9
    for _ in range(QUERY_TIMEOUT // POLL_SECONDS):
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
    result = _aws(cloud, "athena", "get-query-results", "--query-execution-id", run, "--max-items", str(MAX_ROWS + 1))
    return [[cell.get("VarCharValue", "") for cell in row["Data"]] for row in result["ResultSet"]["Rows"]], scanned


def insights(cloud, group, start, end, statement, sleep=time.sleep):
    """Run one CloudWatch Logs Insights query. Return (rows with the header first, bytes scanned)."""
    run = _aws(cloud, "logs", "start-query", "--log-group-name", group, "--start-time", str(int(start.timestamp())),
               "--end-time", str(int(end.timestamp())), "--limit", str(MAX_ROWS), "--query-string", statement)["queryId"]
    last = {}

    def poll():
        last.update(_aws(cloud, "logs", "get-query-results", "--query-id", run))
        state = {"Complete": "done", "Failed": "failed", "Cancelled": "failed", "Timeout": "failed"}.get(last.get("status"), "running")
        return state, last.get("statistics", {}).get("bytesScanned", 0), str(last.get("status"))
    scanned = _wait(cloud, poll, lambda: _aws(cloud, "logs", "stop-query", "--query-id", run), sleep)
    records = [{cell["field"]: cell.get("value", "") for cell in row if cell["field"] != "@ptr"} for row in last.get("results", [])]
    header = list(dict.fromkeys(field for record in records for field in record))
    return [header, *([record.get(field, "") for field in header] for record in records)], scanned


def _table(rows):
    if len(rows) < 2:
        return "No row matched."
    clean = lambda cell: " ".join(str(cell).replace("|", "/").split())[:MAX_CELL]
    return "\n".join(["| " + " | ".join(clean(cell) for cell in rows[0]) + " |", "| " + " | ".join("---" for _ in rows[0]) + " |",
                      *("| " + " | ".join(clean(cell) for cell in row) + " |" for row in rows[1:MAX_ROWS + 1])])


def evidence(cloud, accepted, refused, sleep=time.sleep):
    """Run the accepted queries. Return (a Markdown file with every result or error, a summary line)."""
    parts, ran, scanned_all = ["# Cloud query results", "", f"At most {MAX_ROWS} rows per query are shown. Times are UTC.", ""], 0, 0
    for number, (kind, target, statement) in enumerate(accepted, 1):
        where = target if kind == "athena" else f"{target[0]} {target[1].strftime(UTC_FORMAT)} to {target[2].strftime(UTC_FORMAT)}"
        parts += [f"## Query {number}: {kind} `{where}`", "", "```", statement, "```", ""]
        try:
            rows, scanned = athena(cloud, target, statement, sleep) if kind == "athena" else insights(cloud, *target, statement, sleep)
            ran, scanned_all = ran + 1, scanned_all + scanned
            parts += [f"{max(len(rows) - 1, 0)} row(s), {scanned / 1e9:.2f} GB scanned.", "", _table(rows), ""]
        except (CloudError, ValueError, KeyError) as error:
            parts += [f"Not run: {error}", ""]
    parts += [f"- {line}" for line in refused]
    return "\n".join(parts) + "\n", f"{ran} of {len(accepted)} cloud queries ran, {scanned_all / 1e9:.1f} GB scanned, {len(refused)} refused"
