# Operations

## Files

| Path | Purpose |
| --- | --- |
| `~/.config/secwatch/config.json` | `slack_channel` (required). Optional: `agent`, `workspace`, `state_dir`, `agent_timeout_minutes` (5–59, default 40; keep it below the schedule interval). |
| `~/.config/secwatch/playbook/` | Optional site files `datadog-queries.md` and `adaptive-rules.md`. Each replaces the packaged default of the same name. Symlinks are ignored. |
| `~/.config/secwatch/slack.token` | Slack bot token on one line. Must be mode `0600`, owned by the scheduler user, and not a symlink. |
| `/Users/Shared/secwatch/workspace/` | Isolated agent workspace. Reset every run, except `.cursor/`. Must be outside `$HOME`. |
| `~/.local/state/secwatch/reports/` | Published reports. The latest header is the checkpoint. Change the base with `state_dir`. |
| `~/.local/state/secwatch/first-window-start.utc` | First-run marker. Removed after the first publication. |
| `~/Library/Logs/secwatch.log` | launchd stdout and stderr, with one `Published …` line per scan. |

## Schedule

Schedule the `secwatch` command every 3600 s with launchd (or cron). Example `~/Library/LaunchAgents/com.example.secwatch.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.example.secwatch</string>
  <key>ProgramArguments</key>
  <array><string>/Users/you/.local/bin/secwatch</string></array>
  <key>StartInterval</key><integer>3600</integer>
  <key>RunAtLoad</key><false/>
  <key>StandardOutPath</key><string>/Users/you/Library/Logs/secwatch.log</string>
  <key>StandardErrorPath</key><string>/Users/you/Library/Logs/secwatch.log</string>
</dict>
</plist>
```

Load or reload it after editing:

```sh
launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.example.secwatch.plist
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.example.secwatch.plist
```

Use the absolute path from `command -v secwatch`. From a source checkout without installing, use `<checkout>/bin/secwatch` instead.

Run only one scheduler. The run lock keeps overlapping ticks from both writing.

## Slack messages and what to do

| Message | Meaning | Action |
| --- | --- | --- |
| *scan complete* | Window fully reviewed. | Read the findings. |
| *partially reviewed* / *unavailable* | Telemetry gap. The checkpoint stopped at the gap. | Read **Coverage**. The next run retries from the gap. |
| *scan failed* … `Datadog MCP status is requires_authentication` | The workspace MCP login expired. | `secwatch login`, then `secwatch doctor`. |
| *scan failed* … `outside the Datadog read gate: X` | The agent ran a tool outside the gate, so the report was discarded. | Treat it as a security event. Review the window in Datadog for injected instructions. If X is a new harmless Cursor tool kind, add it to `gate.DISCOVERY_KINDS` in a new release. |
| *scan failed* … `contains an email address` (or similar) | The privacy gate rejected the draft. | No action is needed if it recurs only rarely. If it repeats, tighten the playbook privacy guidance. |
| *scan failed* … `exceeded …s and was stopped` | The agent timed out, and its process group was killed. | Check Datadog latency. The window is retried. |
| **Gate**: *Blocked N tool call(s)* | The agent attempted a blocked tool. The report is still valid. | Check the reviewed telemetry for prompt-injection content. |
| Main message with no thread reply | The report had no `## Plain summary` section, or the reply failed. The log says `Thread reply skipped` or `Thread summary not delivered`. | Nothing to fix for that scan. If replies are missing repeatedly, check the playbook section 9 table. |
| *could not resume* | The latest report header is unreadable. | Fix or move that report. Never edit a header to skip time. |

## Common tasks

- **Check the gate:** `secwatch doctor`.
- **Approve a query refinement:** run `secwatch proposals`. For a `ready` candidate, read the Method state of the listed reports, then add the rule to `~/.config/secwatch/playbook/adaptive-rules.md`. Keep that directory in git so each change is reviewed and can be reverted.
- **Allow another Datadog read tool:** add it to `gate.READ_TOOLS` in a new release and explain why it is read-only.
- **Rotate the Slack token:** overwrite `slack.token` with `umask 077`, then run `doctor`.
- **Upgrade:** `pipx upgrade secwatch` (or reinstall). Reports, config and the MCP login are outside the package, so they carry over.
- **Reset the first window:** delete `first-window-start.utc` only when no report exists yet.
