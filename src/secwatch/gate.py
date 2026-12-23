"""The single gate to production telemetry: an agent CLI restricted to Datadog MCP read tools.

Two agent backends share the gate: Cursor Agent (`Cursor`) and Claude CLI (`Claude`). Each one
knows how to check Datadog MCP, how to start its CLI with the permissions below, and how to turn
its tool-call stream into the common form that `audit` checks. The layers below describe Cursor.
Claude gets the same result from an allowlist: only five file tools exist, only the `datadog`
server is loaded, and anything not explicitly allowed is denied.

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
VERDICTS = "operator-verdicts.md"
LEADS = "leads.md"
KNOWN = "known-indicators.md"
CASES = "triage-cases.md"
CASE = "investigation-case.md"
SOURCES = "cloud-sources.md"
RESULTS = "cloud-results.md"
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
PROTECTED = (".cursor", ".cursor/**", "playbook/**", PREVIOUS, VERDICTS, LEADS, KNOWN, CASES, CASE, SOURCES, RESULTS, ".cursorrules", "AGENTS.md")
SEARCH_ARGS = ("pattern", "regex", "query")  # Search text, not a location. It may start with "/".
# Claude CLI: the only built-in tools that exist in the session, and its name for each audit kind.
CLAUDE_TOOLS = {"Read": "readToolCall", "Grep": "grepToolCall", "Glob": "globToolCall", "Write": "writeToolCall",
                "Edit": "editToolCall"}  # Edit lets the agent correct its own draft. The allowlist limits it to the draft.
PROBE = "Reply with the single word ok. Call no tools."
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
            raise GateError(f"The agent exceeded {timeout}s and was stopped") from None
    if process.returncode:
        raise GateError(f"Agent command `{' '.join(command[1:3])}` exited with status {process.returncode}")
    return ANSI.sub("", output)


def prepare_workspace(workspace):
    if workspace.is_symlink():
        raise GateError(f"{workspace} must not be a symlink")
    workspace.mkdir(parents=True, exist_ok=True)
    os.chmod(workspace, 0o700)


def permissions(servers, tools, home):
    allow = ["Read(**)", f"Write({DRAFT})", *(f"Mcp({DATADOG}:{tool})" for tool in sorted(READ_TOOLS & tools))]
    deny = [
        "Shell(*)", "WebFetch(*)", f"Read({home}/**)", f"Write({home}/**)", "Mcp(plugin-*:*)",
        *(f"Write({path})" for path in PROTECTED),
        *(f"Mcp({server}:*)" for server in sorted(servers - {DATADOG})),
        *(f"Mcp({DATADOG}:{tool})" for tool in sorted(tools - READ_TOOLS)),
    ]
    return {"allow": allow, "deny": deny}


def stage(workspace, playbook, previous, files):
    """Reset the workspace to exactly the inputs this run needs.

    `files` are the agent's own generated inputs, such as Cursor's `.cursor/cli.json`. Everything
    is rebuilt, `.cursor/` included. The agent CLIs keep the MCP login under the home directory, so
    nothing an earlier run left here (rules, hooks, an MCP server definition) can carry over.
    """
    prepare_workspace(workspace)
    for entry in workspace.iterdir():
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry)
        else:
            entry.unlink()
    for name, text in files.items():
        (workspace / name).parent.mkdir(parents=True, exist_ok=True)
        (workspace / name).write_text(text)
    (workspace / "playbook").mkdir()
    for name, source in playbook.items():
        shutil.copyfile(source, workspace / "playbook" / name)
    if previous:
        shutil.copyfile(previous, workspace / PREVIOUS)


def _events(stream):
    for line in stream.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict):
            yield event


class Cursor:
    """Cursor Agent CLI. Permissions come from the generated `.cursor/cli.json`."""

    kind = "cursor"
    label = "Cursor Agent"

    @staticmethod
    def spill(root):
        return None  # This CLI keeps long tool results in the conversation.

    @staticmethod
    def binary(config):
        return config.agent

    @staticmethod
    def preflight(config):
        """Return (MCP server names, Datadog tool names). Fail before any scan if Datadog is not ready."""
        prepare_workspace(config.workspace)
        listing = run([str(config.agent), "mcp", "list"], config.workspace, 120)
        servers = dict(re.findall(r"^([\w.-]+): (.+?)\s*$", listing, re.M))
        if servers.get(DATADOG) != "ready":
            raise GateError(f"Datadog MCP status is `{servers.get(DATADOG, 'not configured')}` for the secwatch "
                            "workspace. Run `secwatch login`.")
        tools = set(re.findall(r"^- ([\w-]+) \(", run([str(config.agent), "mcp", "list-tools", DATADOG],
                                                      config.workspace, 120), re.M))
        _require(tools)
        return set(servers), tools

    @staticmethod
    def files(servers, tools, home):
        return {".cursor/cli.json": json.dumps({"permissions": permissions(servers, tools, home)}, indent=2) + "\n"}

    @staticmethod
    def summary(servers, tools, home):
        rules = permissions(servers, tools, home)
        return [f"other MCP servers denied: {', '.join(sorted(servers - {DATADOG})) or 'none'}",
                f"permission rules: {len(rules['allow'])} allow, {len(rules['deny'])} deny"]

    @staticmethod
    def command(config, prompt, tools):
        model = ["--model", config.model] if config.model else []
        return [str(config.agent), "-p", "--force", "--trust", "--sandbox", "enabled", *model,
                "--workspace", str(config.workspace), "--output-format", "stream-json", prompt]

    @staticmethod
    def calls(stream):
        """Yield (kind, args, succeeded) per completed tool call. A kind of None is an unreadable call."""
        for event in _events(stream):
            if (event.get("type"), event.get("subtype")) != ("tool_call", "completed"):
                continue
            call = event.get("tool_call")
            kinds = [key for key in call if key.endswith("ToolCall")] if isinstance(call, dict) else []
            if len(kinds) != 1:
                yield None, {}, True
                continue
            body = call[kinds[0]] if isinstance(call[kinds[0]], dict) else {}
            args = body.get("args") if isinstance(body.get("args"), dict) else {}
            result = body.get("result") if isinstance(body.get("result"), dict) else {}
            yield kinds[0], args, "success" in result

    @staticmethod
    def results(stream):
        """Yield (tool name, tool arguments, result text) per successful Datadog call."""
        for event in _events(stream):
            call = event.get("tool_call") if (event.get("type"), event.get("subtype")) == ("tool_call", "completed") else None
            body = call.get("mcpToolCall") if isinstance(call, dict) else None
            args = body.get("args") if isinstance(body, dict) and isinstance(body.get("args"), dict) else {}
            result = body.get("result") if isinstance(body, dict) and isinstance(body.get("result"), dict) else {}
            if args.get("serverIdentifier") != DATADOG or "success" not in result:
                continue
            nested = next((value for value in args.values() if isinstance(value, dict)), {})
            yield str(args.get("toolName")), nested, "\n".join(_strings(result["success"]))

    @staticmethod
    def login(config):
        os.execv(str(config.agent), [str(config.agent), "mcp", "login", DATADOG])


class Claude:
    """Claude CLI. Permissions are an allowlist passed on the command line.

    `--restricted` removes shell and web tools, confines file tools to the workspace and ignores the
    account's settings files. `--strict-mcp-config` loads the `datadog` server and no other. In
    `dontAsk` mode every call that is not on the allowlist is denied.
    """

    kind = "claude"
    label = "Claude CLI"

    @staticmethod
    def binary(config):
        return config.claude

    @staticmethod
    def _base(config):
        servers = {"mcpServers": {DATADOG: {"type": "http", "url": config.datadog_mcp_url}}}
        model = ["--model", config.claude_model] if config.claude_model else []
        return [str(config.claude), "-p", "--output-format", "stream-json", "--verbose", "--restricted",
                "--strict-mcp-config", "--mcp-config", json.dumps(servers), "--tools", ",".join(CLAUDE_TOOLS),
                "--permission-mode", "dontAsk", "--permission-prompts", "none", "--setting-sources", "",
                "--no-session-persistence", *model]

    @staticmethod
    def spill(root):
        """Where this CLI saves tool results that are too long, for a session in `root`."""
        return str(Path.home() / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", root))

    @staticmethod
    def _allowed(tools):
        return ["Read", "Grep", "Glob", f"Edit({DRAFT})", *(f"mcp__{DATADOG}__{tool}" for tool in sorted(READ_TOOLS & tools))]

    @staticmethod
    def _session(stream):
        """The session's (MCP server statuses, tool names) from its first event. Fail closed without one."""
        start = next((event for event in _events(stream)
                      if (event.get("type"), event.get("subtype")) == ("system", "init")), None)
        servers, tools = (start or {}).get("mcp_servers"), (start or {}).get("tools")
        if not isinstance(servers, list) or not isinstance(tools, list):
            raise GateError("Claude CLI output is not in the expected stream format")
        statuses = {str(server.get("name")): server.get("status") for server in servers if isinstance(server, dict)}
        outside = sorted({str(tool) for tool in tools if not str(tool).startswith(f"mcp__{DATADOG}__")} - set(CLAUDE_TOOLS))
        if set(statuses) - {DATADOG} or outside:
            raise GateError("Claude CLI started with tools outside the Datadog read gate: "
                            + ", ".join(sorted(set(statuses) - {DATADOG}) + outside))
        return statuses, {str(tool).split("__", 2)[2] for tool in tools if str(tool).startswith(f"mcp__{DATADOG}__")}

    @classmethod
    def preflight(cls, config):
        """One short session without tool calls: its first event lists the servers and tools in effect."""
        prepare_workspace(config.workspace)
        statuses, tools = cls._session(run([*cls._base(config), "--", PROBE], config.workspace, 120))
        if statuses.get(DATADOG) != "connected":
            raise GateError(f"Datadog MCP status is `{statuses.get(DATADOG, 'not configured')}` for Claude CLI. "
                            "Run `secwatch login --agent claude`.")
        _require(tools)
        return {DATADOG}, tools

    @staticmethod
    def files(servers, tools, home):
        return {}

    @classmethod
    def summary(cls, servers, tools, home):
        return ["other MCP servers: not loaded (strict MCP config)",
                f"permission rules: {len(cls._allowed(tools))} allow, everything else denied (dontAsk mode)"]

    @classmethod
    def command(cls, config, prompt, tools):
        return [*cls._base(config), "--allowedTools", *cls._allowed(tools), "--", prompt]

    @classmethod
    def calls(cls, stream):
        """Yield (kind, args, succeeded) per finished tool call, in the form `audit` checks."""
        cls._session(stream)
        uses, finished = {}, False
        for event in _events(stream):
            finished = finished or event.get("type") == "result"
            message = event.get("message") if isinstance(event.get("message"), dict) else {}
            blocks = message.get("content") if isinstance(message.get("content"), list) else []
            for block in (block for block in blocks if isinstance(block, dict)):
                if event.get("type") == "assistant" and block.get("type") == "tool_use":
                    uses[block.get("id")] = (block.get("name"), block.get("input"))
                elif event.get("type") == "user" and block.get("type") == "tool_result":
                    name, args = uses.pop(block.get("tool_use_id"), (None, None))
                    yield (*cls._call(name, args), not block.get("is_error"))
        if not finished:
            raise GateError("Claude CLI output ended without a result")

    @classmethod
    def results(cls, stream):
        """Yield (tool name, tool arguments, result text) per successful Datadog call."""
        prefix, uses = f"mcp__{DATADOG}__", {}
        for event in _events(stream):
            message = event.get("message") if isinstance(event.get("message"), dict) else {}
            blocks = message.get("content") if isinstance(message.get("content"), list) else []
            for block in (block for block in blocks if isinstance(block, dict)):
                if event.get("type") == "assistant" and block.get("type") == "tool_use":
                    uses[block.get("id")] = (block.get("name"), block.get("input"))
                elif event.get("type") == "user" and block.get("type") == "tool_result" and not block.get("is_error"):
                    name, args = uses.pop(block.get("tool_use_id"), (None, None))
                    if isinstance(name, str) and name.startswith(prefix) and isinstance(args, dict):
                        yield name[len(prefix):], args, "\n".join(_strings(block.get("content")))

    @staticmethod
    def _call(name, args):
        if not isinstance(name, str) or not name or not isinstance(args, dict):
            return None, {}
        if name.startswith("mcp__") and name.count("__") >= 2:
            _, server, tool = name.split("__", 2)
            return "mcpToolCall", {"serverIdentifier": server, "toolName": tool}
        if name == "Glob":  # Its pattern is a location, unlike a Grep pattern.
            return "globToolCall", {"globPattern": args.get("pattern"), "path": args.get("path")}
        if name in ("Write", "Edit"):
            return CLAUDE_TOOLS[name], {"path": args.get("file_path")}
        if name in READ_TOOLS:  # A read tool named without its server prefix. The CLI has no such tool, so it fails.
            return "mcpToolCall", {"serverIdentifier": DATADOG, "toolName": name}
        return CLAUDE_TOOLS.get(name, name[0].lower() + name[1:] + "ToolCall"), args

    @staticmethod
    def login(config):
        """Register the server for the workspace, then open the browser login. The login is kept per server URL."""
        claude = str(config.claude)
        subprocess.run([claude, "mcp", "remove", DATADOG, "-s", "local"], capture_output=True, check=False)
        subprocess.run([claude, "mcp", "add", "--transport", "http", "-s", "local", DATADOG, config.datadog_mcp_url],
                       check=True, stdout=subprocess.DEVNULL)
        os.execv(claude, [claude, "mcp", "login", DATADOG])


AGENTS = {agent.kind: agent for agent in (Cursor, Claude)}


def backend(config):
    return AGENTS[config.agent_kind]


def _require(tools):
    missing = REQUIRED_TOOLS - tools
    if missing:
        raise GateError(f"Datadog MCP no longer exposes {', '.join(sorted(missing))}")


def invoke(config, prompt, tools=frozenset()):
    return run(backend(config).command(config, prompt, tools), config.workspace, config.agent_timeout)


def draft_exists(workspace):
    return (Path(workspace) / DRAFT).exists()


def closing(stream, limit=400):
    """How the agent said it ended, from the stream's last result event, as one printable line.

    It is the agent's own text and can repeat telemetry, so it is for an error message only.
    """
    last = None
    for event in _events(stream):
        last = event if event.get("type") == "result" else last
    if last is None:
        return "none"
    parts = [str(last.get("subtype") or "no subtype"), *(f"{last[key]} turns" for key in ("num_turns",) if key in last)]
    text = "".join(char if char.isprintable() else " " for char in str(last.get("result") or "")).strip()
    text = " ".join(text.split())
    return ", ".join(parts) + (f": {text[:limit]}{'…' if len(text) > limit else ''}" if text else ", no text")


def _strings(value):
    """Every string inside a tool result, whatever its nesting."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [text for key, item in value.items() if key != "type" for text in _strings(item)]
    if isinstance(value, list):
        return [text for item in value for text in _strings(item)]
    return []


def results(stream, agent=Cursor):
    return agent.results(stream)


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


def _spilled(path, root, spill):
    """True for a file in the agent CLI's own store of oversized tool results for this workspace.

    A Datadog result that is too long for the conversation is saved there, and the agent is told to
    search the file. Its content is what the gate already let the agent read.
    """
    if not spill:
        return False
    real = os.path.realpath(os.path.join(root, os.path.expanduser(path)))
    return real.startswith(os.path.realpath(spill) + os.sep) and os.path.basename(os.path.dirname(real)) == "tool-results"


def _permitted(kind, args, root, spill=None):
    if kind == "mcpToolCall":
        return args.get("serverIdentifier") == DATADOG and args.get("toolName") in READ_TOOLS
    if kind in DISCOVERY_KINDS:
        return True
    if kind in READ_KINDS:
        return all(_inside(path, root) or _spilled(path, root, spill) for path in _paths(args))
    if kind in WRITE_KINDS:
        path = args.get("path")
        return isinstance(path, str) and os.path.realpath(os.path.join(root, path)) == os.path.join(root, DRAFT)
    return False  # Unknown tool kinds fail closed.


def _name(kind, args):
    if kind == "mcpToolCall":
        return f"{args.get('serverIdentifier')}:{args.get('toolName')}"
    return kind.removesuffix("ToolCall") or "unknown"


def audit(stream, workspace, agent=Cursor):
    """Return (completed tool calls, successful Datadog reads, blocked attempts).

    Raise if any call outside the gate succeeded.
    """
    root, spill = os.path.realpath(workspace), agent.spill(os.path.realpath(workspace))
    calls, reads, blocked, violations = 0, 0, set(), set()
    for kind, args, succeeded in agent.calls(stream):
        if kind is None:
            violations.add("unrecognized tool call")
            continue
        calls += 1
        if _permitted(kind, args, root, spill):
            reads += kind == "mcpToolCall" and succeeded
            continue
        (violations if succeeded else blocked).add(_name(kind, args))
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
