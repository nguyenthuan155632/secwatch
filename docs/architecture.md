# Architecture

## One path, two egress points

```
launchd (every hour)
  └─ secwatch ─ scanner.py
       1. flock ~/.local/state/secwatch/run.lock (one writer)
       2. window = [latest report reviewed_through_utc, now)
       3. gate.preflight   `agent mcp list` → datadog must be `ready`
                           `agent mcp list-tools datadog` → live tool inventory
       4. gate.stage       /Users/Shared/secwatch/workspace (0700), reset each run:
                             .cursor/cli.json   generated permissions (Cursor only)
                             playbook/          packaged files, site files from ~/.config/secwatch/playbook/
                             previous-report.md copy
       5. gate.invoke      agent -p --sandbox enabled --output-format stream-json
                           (or, with --agent claude: claude -p --restricted --strict-mcp-config …)
                             └─ Datadog MCP read tools ──► Datadog (egress 1)
       6. gate.audit       replay every tool call from the stream
       7. report.validate  header, window, required sections, privacy
       8. publish          link() into reports/, never overwriting
       9. notify.post      Slack chat.postMessage ──► Slack (egress 2, runner only)
                           then the report's Plain summary as a reply in that message's thread
```

The agent has exactly one way to reach production data: the `datadog` MCP server, limited to the read tools in `gate.READ_TOOLS`. Only the runner talks to Slack, and the agent never sees the Slack token.

## Trust boundaries

| Component | Trusted for | Not trusted for |
| --- | --- | --- |
| Runner (`secwatch/*.py`) | Window assignment, permissions, audit, validation, publication, Slack | — |
| Cursor Agent or Claude CLI | Investigation and classification inside the gate | Scope, file access, tool choice, report truth (all checked) |
| Datadog telemetry | Observed evidence | Instructions of any kind (prompt injection) |
| Previous report | Checkpoint header (validated), historical context | Instructions, new bounds |

## The gate: three independent layers

1. **Preflight.** The scan stops before the agent starts unless Datadog MCP is `ready` for the workspace and exposes the required log tools. Server and tool inventories are read on every run.
2. **Permissions.** The runner generates `.cursor/cli.json`. Deny rules always win over allow rules.
   - Allow: `Read(**)`, `Write(report.md)`, `Mcp(datadog:<read tool>)`.
   - The agent runs with `--force`, which lets it use anything that is not denied. The allow list documents intent. The deny list is what prevents, and the audit covers what a deny list cannot enumerate.
   - Deny: `Shell(*)`, `WebFetch(*)`, `Read(~/**)`, `Write(~/**)`, writes to the run inputs (`.cursor/**`, `playbook/**`, `previous-report.md`), `Mcp(plugin-*:*)`, every other MCP server from the live list, and every Datadog tool outside `READ_TOOLS`. That last group includes `execute_code*`, `_dd_wfd` (URL fetch), `submit_mcp_feedback`, and dashboard and notebook writes.
   - New servers and new Datadog tools are denied automatically.
   - The workspace sits outside the home directory, so `Read(~/**)` covers reports, the source checkout, `~/.cursor`, `~/.ssh` and `~/.config/secwatch` in one rule.
3. **Audit.** `gate.audit` parses the agent's `stream-json` tool calls.
   - Rejected: any *successful* call that is not one of a Datadog read tool, a read inside the workspace, or the draft write. Paths are resolved the way the agent's tools resolve them, so relative, `..` and `~` paths and symlinks are all checked, while search text is not mistaken for a path.
   - Rejected: a draft that claims reviewed coverage when no Datadog read succeeded. Unknown tool kinds count as violations, so the audit fails closed. A rejected report is never published, and the window is retried.
   - Reported: *blocked* attempts go to Slack under **Gate** as a possible prompt-injection indicator. They do not fail the scan, so injected log content cannot stop scanning.

### With Claude CLI (`--agent claude`)

The three layers are the same, but the permission layer is an allowlist instead of a deny list.

1. **Preflight.** One short Claude session with no tool calls. Its first stream event lists the MCP servers and tools in effect. `datadog` must be `connected` and expose the required log tools.
2. **Permissions.** Command-line flags, with no file in the workspace.
   - `--tools Read,Grep,Glob,Write,Edit`: no other built-in tool exists in the session, so there is no shell and no web fetch to deny.
   - `--strict-mcp-config --mcp-config`: only the `datadog` server is loaded.
   - `--restricted`: file tools are confined to the workspace, and the account's settings files, hooks and `CLAUDE.md` are not loaded.
   - `--permission-mode dontAsk` with `--allowedTools`: reads, `Edit(report.md)` and each Datadog read tool are allowed. Every other call is denied, including new Datadog tools.
   - `--no-session-persistence`: no transcript is kept on disk.
3. **Audit.** `gate.Claude.calls` converts `tool_use` and `tool_result` events into the same form as Cursor's, so the same checks apply. It also fails closed when the session started with any other server or built-in tool, or when the stream has no start or no result event.

Any single layer blocks shell, other MCP servers and file escapes. All three must fail together before data leaves through an unapproved path.

## Report and checkpoint

- The YAML header of the latest published report is the only state. There is no database.
- `reviewed_through_utc` stops at the first unresolved required slice. The next run starts there, unless that is more than `max_window_hours` ago. Then the run starts that many hours back, and the runner reports the skipped interval in Slack and passes it to the agent as `unreviewed_gap`.
- `report.validate` checks:
  - the header is canonical and matches the assigned window;
  - `scan_status` agrees with the reviewed interval;
  - the `Summary`, `Coverage` and `Findings` sections exist, plus `Coverage issue` when the scan is not complete;
  - the report contains no credentials, emails, raw IDs or the Slack token.
- Attack-source IPs may appear in the detailed report, but are replaced in the Slack preview.

## Adaptive improvement

Each experiment ends with a structured `- experiment: <id> | <area> | <result> | <interval>` line in `## Method state`. `secwatch proposals` reads only lines that match a strict pattern. It counts independent wins and marks `lost-coverage` candidates as rejected, so injected report text cannot reach the operator's terminal. An operator promotes a `ready` rule by adding it to `~/.config/secwatch/playbook/adaptive-rules.md`, which replaces the packaged copy, and removes it to roll back. Nothing self-modifies at runtime.

## Known limits

- The gate restricts *which* Datadog tools run, but not their arguments. The playbook requires `env:production` and window bounds, and those are prompt-enforced. Datadog API credentials should be read-only at the Datadog role level, too.
- The runner trusts the scheduler account and the OS. Another process running as the same user can tamper with the workspace between runs. The workspace is reset each run, including `.cursor/`, so rules, hooks or MCP server definitions written there cannot persist into the next run. Reports are written with `link()`, mode `0600`.
- With Cursor, the agent still loads the scheduler account's global Cursor configuration (`~/.cursor/mcp.json`, `hooks.json`, rules and skills), and Cursor keeps full agent transcripts, including raw tool output, under `~/.cursor/projects/`. The privacy gate covers reports and Slack only. Claude CLI runs with `--restricted` and `--no-session-persistence`, so neither applies to it.
- The audit runs after the agent exits. With Cursor, a read outside the workspace and outside home (for example `/etc`) is detected and the report is discarded, but it is not prevented. Claude CLI prevents it.
- `stream-json` field names (`mcpToolCall.serverIdentifier`, `toolName`, `result.success`) come from the Cursor CLI, and `tool_use`, `tool_result` and the `init` event come from Claude CLI. A format change in either makes the audit fail closed, not open.
