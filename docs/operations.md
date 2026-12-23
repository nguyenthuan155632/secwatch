# Operations

## Files

| Path | Purpose |
| --- | --- |
| `~/.config/secwatch/config.json` | `slack_channel` (required). Optional: `agent`, `workspace`, `state_dir`, `agent_timeout_minutes` (5–59, default 40; keep it below the schedule interval), `claude_path`, `claude_model` and `datadog_mcp_url` (used with `--agent claude`; see the README), `model` (a name from `agent --list-models`; default is the Cursor account default, so pin it for consistent scans), `settle_minutes` (0–30, default 5; each window ends this long before the clock so late-indexed events are not skipped), `max_window_hours` (0–168, default 2; a checkpoint older than this is skipped up to the most recent hours, and the skipped interval is reported but never reviewed; 0 removes the limit), `experiment_interval_hours` (0–168, default 24; the agent may run an adaptive experiment only when no report in that many hours recorded one, and 0 allows one in every scan). |
| `~/.config/secwatch/playbook/` | Optional site files `datadog-queries.md` and `adaptive-rules.md`. Each replaces the packaged default of the same name. Symlinks are ignored. |
| `~/.config/secwatch/slack.token` | Slack bot token on one line. Must be mode `0600`, owned by the scheduler user, and not a symlink. |
| `/Users/Shared/secwatch/workspace/` | Isolated agent workspace. Reset every run, including `.cursor/`. Must be outside `$HOME`. |
| `~/.local/state/secwatch/reports/` | Published reports. The latest header is the checkpoint. Change the base with `state_dir`. |
| `~/.local/state/secwatch/undelivered/` | Slack summaries of published reports that Slack did not accept. The next run sends them first, marked as delayed, and deletes them. |
| `~/.local/state/secwatch/scopes/<name>/` | Reports and checkpoint of a service-scoped scan (`scan --service …`). The name is the first pattern plus a short digest of the pattern set. |
| `~/.local/state/secwatch/services.json` | Saved result of `secwatch services`: service names, sources and counts. No customer data. |
| `~/.local/state/secwatch/first-window-start.utc` | First-run marker. Removed after the first publication. |
| `~/Library/Logs/secwatch.log` | launchd stdout and stderr, with one `Published …` line per scan. |

## Schedule

```sh
secwatch schedule install                 # every 3600 s
secwatch schedule install --interval 7200 # replace the job with a new interval
secwatch schedule install --agent claude  # replace the job with one that scans with Claude CLI
secwatch schedule stop                    # pause: disable and unload, keep the plist
secwatch schedule start                   # resume a stopped job
secwatch schedule status                  # loaded/enabled, running pid, last exit code
secwatch schedule remove                  # unload and delete the job
```

`schedule stop` runs `launchctl disable` before `bootout`, so the plist in `~/Library/LaunchAgents` is not loaded again at the next login. A bare `launchctl bootout` lasts only until then. `start` and `install` enable the job again.

`schedule install` writes `~/Library/LaunchAgents/com.secwatch.scan.plist`. The job runs the absolute path of the installed `secwatch` command (from `command -v secwatch`) with `scan`, and logs to `~/Library/Logs/secwatch.log`. The path is not resolved through symlinks, so `pipx upgrade` keeps it valid. The interval must be at least 600 s and longer than `agent_timeout_minutes`.

### Is the full scan still running?

The plist alone does not prove it: launchd can lose the job while the file stays. `secwatch doctor` asks launchd, and also shows the latest full-scan report. Reports of scoped scans do not count. It prints these lines first, even when a later check fails:

| Line | Meaning | Action |
| --- | --- | --- |
| `launchd: PROBLEM: the plist exists but the job is NOT LOADED` | No scheduled scan runs. The line says so if `schedule stop` was the cause. | `secwatch schedule start` |
| `latest full report: … PROBLEM: STALE` | The window of the latest full report ended more than three schedule intervals plus `settle_minutes` ago (3 h 5 min by default). Before the first report, the time counts from the installation. | If the job is loaded, read `~/Library/Logs/secwatch.log` for the failure. |
| `schedule: not installed` | Neutral. Without a plist nothing is called stale. | None if you scan by hand or with another scheduler. |

`secwatch scan --service …` and `secwatch incidents` print a one-line warning on stderr by the same staleness rule. A scoped scan's Slack message then also carries one line: when the last full scan ran, and that the rest of production has not been reviewed since. The line does not cause a post by itself in `changes` mode.

To use cron or another scheduler instead, run `secwatch scan` at the same interval.

Run only one scheduler. The run lock keeps overlapping ticks from both writing.

## Slack messages and what to do

| Message | Meaning | Action |
| --- | --- | --- |
| *scan complete* | Window fully reviewed. | Read the findings. |
| *partially reviewed* / *unavailable* | Telemetry gap. The checkpoint stopped at the gap. | Read **Coverage**. The next run retries from the gap. |
| *scan failed* … `Datadog MCP status is requires_authentication` | The workspace MCP login expired. | `secwatch login`, then `secwatch doctor`. |
| *scan failed* … `Datadog MCP status is needs-auth for Claude CLI` | The Claude CLI login for Datadog MCP is missing or expired. | `secwatch login --agent claude`, then `secwatch doctor --agent claude`. |
| *scan failed* … `outside the Datadog read gate: X` | The agent ran a tool outside the gate, so the report was discarded. | Treat it as a security event. Review the window in Datadog for injected instructions. If X is a new harmless Cursor tool kind, add it to `gate.DISCOVERY_KINDS` in a new release. With Claude, `grep` or `read` here most often means a Datadog result was too large, the CLI saved it to a file outside the workspace, and the agent opened that file. The run instructions forbid it; the window is rescanned by the next run. |
| **Privacy** section in a scan message | The runner replaced private values in the draft with `[removed]` and published the rest. | No action is needed if it recurs only rarely. If it repeats, tighten the playbook privacy guidance. |
| *scan failed* … `contains a runner secret` | The draft held the Slack token, which cannot come from telemetry. | Treat as a possible compromise of the scheduler account: rotate the token and check what else ran as that user. |
| Log line `Collection skipped: …` | The collection run failed, timed out or stepped outside the gate. The scan ran without leads. | Check the reason given. If it names the gate, read that scan's report for prompt-injection content. |
| Log line `… did not come back whole and stay uncollected` | Some planned queries returned too many rows, failed, or were changed by the agent. Their buckets hold no data. | If it repeats for one query, lower the cardinality of its `keys` or narrow its `filter`. If it repeats for all, set `collect_model` to a stronger model. |
| **Skipped** section in a scan message | The scanner was down longer than `max_window_hours`. | `secwatch gaps`, then `secwatch scan --backfill` until none is left. For many old gaps, backfill the recent ones with `--since DATE` and accept the rest with `secwatch gaps --dismiss --before DATE`. |
| `The agent ended without writing report.md …` | The agent stopped early. The message gives its tool calls and its closing words. | Read the closing message. A usage limit or a refusal shows there. Run the scan again. |
| `The backfill run reviewed nothing …` | The agent could not review the backfill window, for the reason quoted. No report was published. | Fix the reason given, then run `secwatch scan --backfill` again. |
| Log line `Dashboard not updated: …` | The results page could not be written. The scan itself is unaffected. | Fix the cause given, then `secwatch dashboard`. |
| Log line `Incident store not updated` | SQLite could not write `secwatch.db` (disk full, file locked or damaged). The scan itself succeeded. | Free space, or move the file aside. `secwatch incidents` rebuilds it from the reports; identifiers and verdicts in a damaged file are lost. |
| *scan failed* … `no Datadog read succeeded` | The draft claimed reviewed coverage, but the audit saw no successful Datadog read. | Treat it as a possible prompt injection or a broken connector. Run `secwatch doctor`. The window is retried. |
| *scan failed* … `exceeded …s and was stopped` | The agent timed out, and its process group was killed. | Check Datadog latency. The window is retried. |
| **Skipped**: *Not reviewed: …* | The checkpoint was older than `max_window_hours`, for example after the schedule was stopped or several scans failed. That interval was not reviewed and will not be. | Review that interval in Datadog by hand if it matters. To let scans catch up instead, raise `max_window_hours` or set it to `0`. |
| **Gate**: *Blocked N tool call(s)* | The agent attempted a blocked tool. The report is still valid. | Check the reviewed telemetry for prompt-injection content. A Datadog read tool that the agent named without its server prefix is not listed here: it is a naming slip that the CLI refuses, and it is counted as a failed read. |
| Main message with no thread reply | The report had no `## Plain summary` section, or the reply failed. The log says `Thread reply skipped` or `Thread summary not delivered`. | Nothing to fix for that scan. If replies are missing repeatedly, check the playbook section 9 table. |
| No message at all; the log shows `Slack delivery failed (not_in_channel)` or `(invalid_auth)` | The bot is not in the channel, or the token is wrong or revoked. The report is still published, and its summary waits in `undelivered/`. | `/invite` the bot to the channel, or replace `slack.token`. Then run `secwatch doctor`. The next scan posts the waiting summaries, marked as delayed. |
| *could not resume* | The latest report header is unreadable. | Fix or move that report. Never edit a header to skip time. |

## Common tasks

- **Check the gate:** `secwatch doctor`, or `secwatch doctor --agent claude`. The Claude check runs one short Claude session, which costs a fraction of a cent.
- **Switch agents:** run `secwatch schedule install --agent claude` (or without the option for Cursor). The next scan resumes from the same checkpoint. Do not run `claude mcp remove datadog` for the workspace: it also deletes the Datadog login.
- **Make scans faster:** set `model` to a `-fast` variant of the model you trust (`agent --list-models`), keep the effort level, and compare the gaps between `Published …` lines in the log. Raising `experiment_interval_hours` also shortens scans. The playbook already asks for parallel queries and 60-minute slices in quiet windows.
- **Approve a query refinement:** run `secwatch proposals`. For a `ready` candidate, read the Method state of the listed reports, then add the rule to `~/.config/secwatch/playbook/adaptive-rules.md`. Keep that directory in git so each change is reviewed and can be reverted.
- **Read Security Signals:** end the Datadog URL in `~/.cursor/mcp.json` with `?toolsets=core,security`, then run `secwatch doctor`. The count of allowed read tools rises, and the toolset's write tools show up as denied.
- **Allow another Datadog read tool:** add it to `gate.READ_TOOLS` in a new release and explain why it is read-only.
- **Rotate the Slack token:** overwrite `slack.token` with `umask 077`, then run `doctor`, which validates it with `auth.test`.
- **Investigate an incident:** `secwatch investigate REFERENCE --agent claude`. To let scans do it, set `investigate` to 1. For the cloud account's logs, set `cloud_logs` and keep an `aws` session valid for that profile: a session that asks for a code is treated as absent, so sign in before the hours you want covered. Give the profile a role that can only read logs and run queries if you can. Upgrade secwatch before adding either setting, because an older build rejects a configuration key it does not know.
- **Upgrade:** `pipx upgrade secwatch`, or `pipx install --force <checkout>` from a local checkout. Reports, config and the MCP login are outside the package, so they carry over.
- **Reset the first window:** delete `first-window-start.utc` only when no report exists yet.
