"""The single gate to production telemetry: Cursor Agent restricted to Datadog MCP read tools.

Three independent layers:

1. Preflight. Datadog MCP must be authenticated for the isolated workspace. Server and tool
   inventories are read live, so a new server or a new Datadog tool is denied by default.
2. Permissions. The workspace `.cursor/cli.json` allows only approved Datadog read tools, reads
   inside the workspace and the draft write. Shell, web fetch, every other MCP server, every other
   Datadog tool and everything under the home directory are denied. Deny rules win over allow rules.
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
})
REQUIRED_TOOLS = frozenset({"analyze_datadog_logs", "search_datadog_logs"})
DISCOVERY_KINDS = {"getMcpToolsToolCall", "updateTodosToolCall", "readTodosToolCall"}
READ_KINDS = {"readToolCall", "grepToolCall", "globToolCall", "lsToolCall"}
WRITE_KINDS = {"editToolCall", "writeToolCall"}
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
        *(f"Mcp({server}:*)" for server in sorted(servers - {DATADOG})),
        *(f"Mcp({DATADOG}:{tool})" for tool in sorted(tools - READ_TOOLS)),
    ]
    return {"allow": allow, "deny": deny}


def stage(workspace, playbook, previous, rules):
    """Reset the workspace to exactly the inputs this run needs. `.cursor/` keeps Cursor's own state."""
    prepare_workspace(workspace)
    for entry in workspace.iterdir():
        if entry.name == ".cursor":
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    (workspace / ".cursor").mkdir(exist_ok=True)
    (workspace / ".cursor" / "cli.json").write_text(json.dumps({"permissions": rules}, indent=2) + "\n")
    (workspace / "playbook").mkdir()
    for name, source in playbook.items():
        shutil.copyfile(source, workspace / "playbook" / name)
    if previous:
        shutil.copyfile(previous, workspace / PREVIOUS)


def invoke(config, prompt):
    return run([str(config.agent), "-p", "--force", "--trust", "--sandbox", "enabled",
                "--workspace", str(config.workspace), "--output-format", "stream-json", prompt],
               config.workspace, config.agent_timeout)


def _inside(path, root):
    resolved = os.path.realpath(path)
    return resolved == root or resolved.startswith(root + os.sep)


def _paths(value):
    if isinstance(value, str):
        return [value] if value.startswith("/") else []
    if isinstance(value, dict):
        return [path for item in value.values() for path in _paths(item)]
    if isinstance(value, list):
        return [path for item in value for path in _paths(item)]
    return []


def _permitted(kind, args, root):
    if kind == "mcpToolCall":
        return args.get("serverIdentifier") == DATADOG and args.get("toolName") in READ_TOOLS
    if kind in DISCOVERY_KINDS:
        return True
    if kind in READ_KINDS:
        return all(_inside(path, root) for path in _paths(args))
    if kind in WRITE_KINDS:
        path = args.get("path")
        return isinstance(path, str) and os.path.realpath(path) == os.path.join(root, DRAFT)
    return False  # Unknown tool kinds fail closed.


def _name(kind, args):
    if kind == "mcpToolCall":
        return f"{args.get('serverIdentifier')}:{args.get('toolName')}"
    return kind.removesuffix("ToolCall") or "unknown"


def audit(stream, workspace):
    """Return (completed tool calls, blocked attempts). Raise if any call outside the gate succeeded."""
    root = os.path.realpath(workspace)
    calls, blocked, violations = 0, set(), set()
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
            continue
        (violations if "success" in result else blocked).add(_name(kinds[0], args))
    if violations:
        raise GateError("Agent used tools outside the Datadog read gate: " + ", ".join(sorted(violations)))
    return calls, sorted(blocked)


def read_draft(workspace, limit=1024 * 1024):
    fd = os.open(Path(workspace) / DRAFT, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise GateError("The draft must be a regular file")
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("The report is larger than 1 MiB")
    return data.decode("utf-8")
