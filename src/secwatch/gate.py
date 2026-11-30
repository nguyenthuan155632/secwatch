"""The single gate to production telemetry: Cursor Agent restricted to Datadog MCP read tools.

Three independent layers:

1. Preflight. Datadog MCP must be authenticated for the isolated workspace. Server and tool
   inventories are read live, so a new server or a new Datadog tool is denied by default.
2. Permissions. The workspace `.cursor/cli.json` allows only approved Datadog read tools, reads
   inside the workspace and the draft write. Shell, web fetch, every other MCP server, every other
   Datadog tool, everything under the home directory and the run's own inputs (`.cursor/`,
   `playbook/`, the previous report) are denied. Deny rules win over allow rules. The agent runs
   with `--force`, which allows whatever is not denied, so the deny list is the preventive control
   and the audit is the backstop for everything it cannot enumerate.
3. Audit. The runner replays the agent's tool-call stream. A successful call outside the gate
   rejects the run. Blocked attempts are returned so operators can look for prompt injection.
"""

import json
import os
import re
import shutil
import signal
import stat
import subprocess
from pathlib import Path

DATADOG = "datadog"
DRAFT = "report.md"
PREVIOUS = "previous-report.md"
# Read-only Datadog MCP tools a security scan needs. Anything else the server exposes is denied,
# including notebook/dashboard writes, code execution, URL fetch and feedback submission.
READ_TOOLS = frozenset({
    "analyze_datadog_logs", "search_datadog_logs", "aggregate_events", "search_datadog_events",
    "aggregate_spans", "search_datadog_spans", "get_datadog_trace", "search_datadog_hosts",
    "search_datadog_monitors", "search_datadog_incidents", "get_datadog_incident", "get_datadog_metric",
    "search_datadog_metrics", "get_datadog_metric_context", "search_datadog_entities", "get_change_stories",
    "list_datadog_skills", "load_datadog_skill",
    # `security` toolset (served only when the MCP URL ends in `?toolsets=core,security`). Triage,
    # rule, suppression and denylist writes in that toolset stay denied.
    "get_datadog_security_signals_schema", "search_datadog_security_signals", "analyze_datadog_security_signals",
    "get_datadog_security_signal", "get_datadog_security_ioc_schema", "search_datadog_security_ioc_indicators",
    "get_datadog_security_ioc_indicator", "get_datadog_security_findings_schema",
    "analyze_datadog_security_findings", "search_datadog_security_findings",
    "get_datadog_security_detection_rules", "get_datadog_security_suppressions",
})
REQUIRED_TOOLS = frozenset({"analyze_datadog_logs", "search_datadog_logs"})
DISCOVERY_KINDS = {"getMcpToolsToolCall", "updateTodosToolCall", "readTodosToolCall"}
READ_KINDS = {"readToolCall", "grepToolCall", "globToolCall", "lsToolCall"}
WRITE_KINDS = {"editToolCall", "writeToolCall"}
# Run inputs the agent must never rewrite. `.cursor/` holds the permissions themselves, and Cursor
# would also load rules, hooks and MCP servers from it on the next run.
PROTECTED = (".cursor", ".cursor/**", "playbook/**", PREVIOUS, ".cursorrules", "AGENTS.md")
SEARCH_ARGS = ("pattern", "regex", "query")  # Search text, not a location. It may start with "/".
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


class GateError(RuntimeError):
    """The Datadog gate is unavailable or the agent stepped outside it."""


def run(command, cwd, timeout):
    """Run one agent command in its own process group and kill the whole group on timeout."""
    with subprocess.Popen(command, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          text=True, start_new_session=True) as process:
        try:
            output, _ = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.communicate()
            raise GateError(f"Cursor Agent exceeded {timeout}s and was stopped") from None
    if process.returncode:
        raise GateError(f"Cursor Agent `{' '.join(command[1:3])}` exited with status {process.returncode}")
    return ANSI.sub("", output)


def prepare_workspace(workspace):
    if workspace.is_symlink():
        raise GateError(f"{workspace} must not be a symlink")
    workspace.mkdir(parents=True, exist_ok=True)
    os.chmod(workspace, 0o700)


def preflight(config):
    """Return (MCP server names, Datadog tool names). Fail before any scan if Datadog is not ready."""
    prepare_workspace(config.workspace)
    listing = run([str(config.agent), "mcp", "list"], config.workspace, 120)
    servers = dict(re.findall(r"^([\w.-]+): (.+?)\s*$", listing, re.M))
    if servers.get(DATADOG) != "ready":
        raise GateError(f"Datadog MCP status is `{servers.get(DATADOG, 'not configured')}` for the secwatch workspace. "
                        "Run `secwatch login`.")
    tools = set(re.findall(r"^- ([\w-]+) \(", run([str(config.agent), "mcp", "list-tools", DATADOG],
                                                  config.workspace, 120), re.M))
    missing = REQUIRED_TOOLS - tools
    if missing:
        raise GateError(f"Datadog MCP no longer exposes {', '.join(sorted(missing))}")
    return set(servers), tools


def permissions(servers, tools, home):
    allow = ["Read(**)", f"Write({DRAFT})", *(f"Mcp({DATADOG}:{tool})" for tool in sorted(READ_TOOLS & tools))]
    deny = [
        "Shell(*)", "WebFetch(*)", f"Read({home}/**)", f"Write({home}/**)", "Mcp(plugin-*:*)",
        *(f"Write({path})" for path in PROTECTED),
        *(f"Mcp({server}:*)" for server in sorted(servers - {DATADOG})),
        *(f"Mcp({DATADOG}:{tool})" for tool in sorted(tools - READ_TOOLS)),
    ]
    return {"allow": allow, "deny": deny}


def stage(workspace, playbook, previous, rules):
    """Reset the workspace to exactly the inputs this run needs.

    `.cursor/` is rebuilt too. Cursor keeps the MCP login and workspace trust under the home directory
    (`~/.cursor/projects/`), so nothing an earlier run left here (rules, hooks, an MCP server
    definition) can carry over into this one.
    """
    prepare_workspace(workspace)
    for entry in workspace.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    (workspace / ".cursor").mkdir()
    (workspace / ".cursor" / "cli.json").write_text(json.dumps({"permissions": rules}, indent=2) + "\n")
    (workspace / "playbook").mkdir()
    for name, source in playbook.items():
        shutil.copyfile(source, workspace / "playbook" / name)
    if previous:
        shutil.copyfile(previous, workspace / PREVIOUS)


def invoke(config, prompt):
    model = ["--model", config.model] if config.model else []
    return run([str(config.agent), "-p", "--force", "--trust", "--sandbox", "enabled", *model,
                "--workspace", str(config.workspace), "--output-format", "stream-json", prompt],
               config.workspace, config.agent_timeout)


def _inside(path, root):
    """True when `path`, taken relative to the workspace as the agent's tools do, stays inside it."""
    resolved = os.path.realpath(os.path.join(root, os.path.expanduser(path)))
    return resolved == root or resolved.startswith(root + os.sep)


def _paths(value, key=""):
    """Every location a read-type call names, whatever the argument is called.

    Search text is skipped, because a grep for `/wp-login` is not a read of `/wp-login`. A glob counts
    up to its first wildcard. Any other string counts when its argument name or its shape (absolute,
    home-relative, or holding a `..` step) says it is a path, so `../../etc/hosts` is checked too.
    """
    if isinstance(value, dict):
        return [path for name, item in value.items() for path in _paths(item, str(name).lower())]
    if isinstance(value, list):
        return [path for item in value for path in _paths(item, key)]
    if not isinstance(value, str):
        return []
    if "glob" in key:
        return [re.split(r"[*?\[{]", value, maxsplit=1)[0]]
    if any(word in key for word in SEARCH_ARGS):
        return []
    named = any(word in key for word in ("path", "dir", "file", "folder"))
    return [value] if named or value.startswith(("/", "~")) or ".." in value.split("/") else []


def _permitted(kind, args, root):
    if kind == "mcpToolCall":
        return args.get("serverIdentifier") == DATADOG and args.get("toolName") in READ_TOOLS
    if kind in DISCOVERY_KINDS:
        return True
    if kind in READ_KINDS:
        return all(_inside(path, root) for path in _paths(args))
    if kind in WRITE_KINDS:
        path = args.get("path")
        return isinstance(path, str) and os.path.realpath(os.path.join(root, path)) == os.path.join(root, DRAFT)
    return False  # Unknown tool kinds fail closed.


def _name(kind, args):
    if kind == "mcpToolCall":
        return f"{args.get('serverIdentifier')}:{args.get('toolName')}"
    return kind.removesuffix("ToolCall") or "unknown"


def audit(stream, workspace):
    """Return (completed tool calls, successful Datadog reads, blocked attempts).

    Raise if any call outside the gate succeeded.
    """
    root = os.path.realpath(workspace)
    calls, reads, blocked, violations = 0, 0, set(), set()
    for line in stream.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict) or (event.get("type"), event.get("subtype")) != ("tool_call", "completed"):
            continue
        call = event.get("tool_call")
        kinds = [key for key in call if key.endswith("ToolCall")] if isinstance(call, dict) else []
        if len(kinds) != 1:
            violations.add("unrecognized tool call")
            continue
        body = call[kinds[0]] if isinstance(call[kinds[0]], dict) else {}
        args = body.get("args") if isinstance(body.get("args"), dict) else {}
        result = body.get("result") if isinstance(body.get("result"), dict) else {}
        calls += 1
        if _permitted(kinds[0], args, root):
            reads += kinds[0] == "mcpToolCall" and "success" in result
            continue
        (violations if "success" in result else blocked).add(_name(kinds[0], args))
    if violations:
        raise GateError("Agent used tools outside the Datadog read gate: " + ", ".join(sorted(violations)))
    return calls, reads, sorted(blocked)


def read_draft(workspace, limit=1024 * 1024):
    fd = os.open(Path(workspace) / DRAFT, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise GateError("The draft must be a regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("The report is larger than 1 MiB")
    return data.decode("utf-8")
