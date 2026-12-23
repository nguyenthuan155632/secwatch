# secwatch

Scheduled production security scan for any service observed in Datadog. Every hour an agent CLI (Cursor Agent by default, or Claude CLI with `--agent claude`) reviews one event-time window of production telemetry through **a single gate, the Datadog MCP read tools**. It writes a Markdown report and the runner posts a short Slack summary.

- Reports go to `~/.local/state/secwatch/reports/`. The header of the latest report is the coverage checkpoint.
- Checks cover edge and application traffic, identity and sessions, authorization and privilege, sensitive data and business actions, and cloud and workload activity.
- The runner uses only the Python standard library. It has no dependencies, no services to deploy, and no other telemetry path. Its only database is one local SQLite file that is built from the reports.
- Optionally, a fixed set of count queries runs before each scan. The runner compares the counts with each service's own history and hands the agent the places where the numbers moved, as leads to verify.
- Every finding is tracked as an incident with one identity across scans. `secwatch incidents` lists them, `secwatch resolve` shows the addresses, agent strings and account IDs behind one, and `secwatch triage` records your verdict.
- How the gate works and what it trusts: [architecture](docs/architecture.md).

## Layout

```
secwatch/
├── pyproject.toml             Package metadata; installs the `secwatch` command
├── bin/secwatch               Run from a source checkout without installing
├── src/secwatch/
│   ├── cli.py                 Command dispatch: scan (default) | doctor | login | proposals | schedule
│   ├── config.py              Operator config and secret loading (~/.config/secwatch)
│   ├── gate.py                The Datadog MCP gate and its two agent backends: preflight, permissions, audit
│   ├── scanner.py             One scan: checkpoint -> gate -> validate -> publish -> Slack
│   ├── report.py              Report contract, privacy gate, Slack preview
│   ├── notify.py              Slack delivery
│   ├── store.py               Incident store (SQLite): identity across reports, indicators, operator verdicts, counts
│   ├── serve.py               Local server for the dashboard with triage buttons (127.0.0.1 only)
│   ├── inquiry.py             Investigation of one incident: Datadog run, cloud queries, stored note
│   ├── cloud.py               Cloud logs for investigations: catalogue, read-only check, Athena and Logs Insights
│   ├── dashboard.py           Local results page: one static HTML file built from the store and the reports
│   ├── collect.py             Collection run: the query pack, sent through the gate and read back from the stream
│   ├── detect.py              Leads from the counts: baselines, new values, correlation rules
│   ├── evals.py               Regression cases: a past window and the facts a good report must state
│   ├── proposals.py           Read-only summary of adaptive experiments across reports
│   ├── services.py            Production service inventory for `--service`
│   ├── schedule.py            Installs, starts, stops or removes the launchd job
│   └── playbook/              Packaged defaults
│       ├── playbook.md        What the agent investigates and how it reports
│       ├── datadog-queries.md Field semantics and query notes (site file, overridable)
│       ├── adaptive-rules.md  Operator-approved query refinements (site file, overridable)
│       ├── run-instructions.md Per-run message sent to the agent
│       ├── triage-instructions.md Message for the triage run that suggests verdicts
│       ├── investigate-instructions.md Message for the investigation run
│       ├── runbook-leads.md   How the agent works through leads, read only when a run has them
│       ├── query-pack.json    Count queries of the collection run (site file, overridable; the agent never sees it)
│       └── rules.json         Correlation rules over the counts (site file, overridable; empty by default)
├── docs/
│   ├── architecture.md        Trust boundaries and the three gate layers
│   ├── operations.md          Files, schedule and failure runbook
│   └── acceptance-matrix.md   Scenarios and the tests that cover them
└── tests/
```

On the machine, secwatch keeps everything outside the package:

| Path | Contents |
| --- | --- |
| `~/.config/secwatch/` | `config.json`, `slack.token`, optional site playbook files in `playbook/`, and your eval cases in `evals/` |
| `~/.local/state/secwatch/` | `reports/` (mode `0700`), `secwatch.db` incident store (mode `0600`), `undelivered/` Slack summaries waiting for a retry, `run.lock`, first-run marker |
| `/Users/Shared/secwatch/workspace/` | Isolated agent workspace, reset every run |

## Requirements

| Need | Why |
| --- | --- |
| macOS | The schedule uses launchd. |
| [pipx](https://pipx.pypa.io) (`brew install pipx`) | Installs the `secwatch` command. Any Python 3.9 or later works; pipx picks one for you. |
| A Cursor account, or a Claude account | Cursor Agent CLI or Claude CLI runs the investigation. |
| A Datadog account that can read production logs | The only telemetry source. |
| A Slack bot token with the `chat:write` scope | The bot must be a member of the target channel. |

## Install

1. Install Cursor Agent CLI and sign in. It lands at `~/.local/bin/agent`.

   ```sh
   curl https://cursor.com/install -fsS | bash
   agent login
   ```

2. Add the Datadog MCP server to `~/.cursor/mcp.json`. Use the MCP URL for your Datadog site; this one is US1.

   ```json
   {
     "mcpServers": {
       "datadog": { "url": "https://mcp.datadoghq.com/v1/mcp?toolsets=core,security" }
     }
   }
   ```

   `toolsets=core,security` adds Datadog's Security Signals, security findings and threat-intelligence readers to the default log, trace and metric tools. secwatch allows only the read tools of either toolset. Without the parameter the scan still runs, on logs and traces alone.

   If the file already lists other servers, keep them. secwatch denies every server except `datadog` for its own runs.

3. Install secwatch.

   ```sh
   brew install pipx && pipx ensurepath    # then open a new terminal
   pipx install git+https://github.com/nguyenthuan155632/secwatch
   secwatch --help
   ```

   To run from a source checkout without installing, use `bin/secwatch` in place of `secwatch` in the commands below. `schedule install` needs the installed command.

### Using Claude CLI instead of Cursor

Add `--agent claude` to `scan`, `doctor`, `login` and `schedule install`. Without it they use Cursor.

1. Install [Claude CLI](https://code.claude.com/docs) and sign in by running `claude` once. secwatch expects it at `~/.local/bin/claude`; set `claude_path` if yours is elsewhere.
2. Skip the `~/.cursor/mcp.json` step. secwatch passes the Datadog MCP server to Claude itself, from `datadog_mcp_url` in the config.
3. In Setup below, run `secwatch login --agent claude`, `secwatch doctor --agent claude` and `secwatch schedule install --agent claude`.

Both agents write to the same reports directory, so the checkpoint is shared. A scan with one agent resumes where a scan with the other stopped. Each agent keeps its own Datadog MCP login.

## Setup

1. Prepare Slack. Create a Slack app with a bot user and the `chat:write` scope, install it to the workspace, and copy the bot token (`xoxb-…`). In the target channel, run `/invite @<bot name>`. Without the invite, posts fail with `not_in_channel`.

2. Write the operator config. The directory is `0700` and both files are `0600`.

   ```sh
   install -d -m 700 ~/.config/secwatch
   printf '{\n  "slack_channel": "#security-alerts"\n}\n' > ~/.config/secwatch/config.json
   chmod 600 ~/.config/secwatch/config.json
   # Copy the bot token to the clipboard first. The file holds one line.
   (umask 077; pbpaste > ~/.config/secwatch/slack.token)
   ```

3. Authenticate Datadog MCP for the isolated agent workspace. This is a one-time browser login. Cursor stores MCP auth per workspace path, so this login is separate from your normal Cursor login.

   ```sh
   secwatch login
   ```

4. Verify everything. `doctor` checks the Datadog gate and validates the Slack token with `auth.test`, which posts nothing.

   ```sh
   secwatch doctor
   ```

   Expect `datadog: ready` and `slack token: valid for bot …`.

5. Run a first scan by hand. It takes about 10–15 minutes and posts to the channel.

   ```sh
   secwatch
   ```

6. Install the hourly schedule.

   ```sh
   secwatch schedule install
   ```

To uninstall: `secwatch schedule remove`, `pipx uninstall secwatch`, then delete `~/.config/secwatch`, `~/.local/state/secwatch` and `/Users/Shared/secwatch` if you no longer need the reports.

## Commands

Commands work from any directory.

| Command | What it does | When to use it |
| --- | --- | --- |
| `secwatch` or `secwatch scan` | Runs one scan: reviews the window since the last checkpoint, publishes a report and posts to Slack. Exits quietly if another scan holds the lock. | Scheduled by launchd, or run by hand to scan now. |
| `secwatch doctor` | Shows whether the schedule is installed, whether launchd really has the job loaded, and the time and age of the latest full-scan report, with `PROBLEM` where one needs action. Then checks that Datadog MCP is `ready`, counts the allowed and denied tools and the denied MCP servers, validates the Slack token with `auth.test` (posts nothing), and shows the state directory and any playbook overrides. Changes nothing. | After setup, after a `requires_authentication` failure, after changing Cursor MCP servers, or when a command warns that the full scan is stale. |
| `secwatch login` | Opens the Datadog MCP browser login for the isolated workspace. | First setup, or when `doctor` reports `requires_authentication`. |
| `secwatch proposals [--days N]` | Lists adaptive query experiments from the last N days of reports (default 14) and which ones are ready to promote. Read-only. | Weekly, or when a report mentions a promising experiment. |
| `secwatch services [TEXT] [--refresh]` | Lists the production service names Datadog saw in the last 24 hours, with their log sources and volumes. `TEXT` matches anywhere in the name; a value with `*` must match the whole name. The list is saved, and `--refresh` asks Datadog again through an agent run. | To find the names for `--service`. |
| `secwatch scan --service PATTERN` | Runs one scan of the matching services only, for example `--service 'storefront*' --service image-worker`. A scoped scan keeps its own reports and checkpoint under `scopes/`, so it never moves the checkpoint of the full scan. Slack and the report name the scope. When the scheduled full scan is stale, it warns in the terminal, and its Slack message says when the last full scan ran. | To look closely at one system, for example after a release. |
| `secwatch incidents [--all]` | Lists open incidents, most severe first: reference, severity, verified or not, state, age, age of the last new evidence, number of reports and your verdict, with the first indicators of each on a line below. `--all` adds closed and expired ones. The first run reads every existing report into the store. Warns when the scheduled full scan is stale. | Daily, in place of reading each report's Watchlist. |
| `secwatch resolve REFERENCE` | Shows one incident: every indicator the scans recorded for it (addresses, ranges, agent strings, callback domains, account IDs), its history of changes, and your verdicts. `REFERENCE` may be any unique part of the name. | When you need the addresses to block or the accounts to reset. |
| `secwatch triage REFERENCE attack\|benign\|unsure [--note TEXT]` | Records your verdict. `benign` closes the incident and keeps it out of Slack until its severity rises. Every later scan shows the agent your recent verdicts, so a benign item is not reported again while the behaviour is the same. | After you have looked into an incident. |
| `secwatch gaps [--days N]` | Lists time between reports that no published report reviewed, for example hours skipped while the machine was off. When the latest report is more than two hours old, it also says since when nothing has been reviewed. | After the scanner was down. |
| `secwatch scan --backfill [--since DATE]` | Reviews the most recent gap of the last 7 days, up to `max_window_hours` at a time, as a report of its own. The most recent gap goes first, because an actor from today may still be active; inside a gap the oldest part goes first, so each run continues from the report before it. A run that reviewed nothing publishes no report and exits `1` with the agent's reason. `--since` takes a JST date or time, such as `2026-11-28` or `2026-11-28T14:30`, and sets how far back to go instead of 7 days. The checkpoint of the regular scan does not move. Run it again until it reports no gap left. | To close a gap while its logs are still retained. |
| `secwatch gaps --dismiss --before DATE` | Accepts every gap before that JST date or time as not reviewed, so `gaps`, the dashboard and `--backfill` stop listing it. Nothing is scanned, and no report claims the time was covered. `secwatch gaps --restore` lists all dismissed gaps again. | When old gaps are not worth a scan each, for example after days with the machine off. |
| `secwatch leads [--days N]` | Lists the leads the baselines and rules produced: kind, query or rule, time, observed and usual count, score and key. | To see what the collection run flags, before and after you turn it on for good. |
| `secwatch eval [CASE] [--report FILE]` | Runs your regression cases: the agent investigates each case's past window through the gate, and the runner checks the draft against the facts you listed. Publishes nothing and posts nothing. Exits `1` when a case fails. With `--report`, judges an existing report and runs no agent. | Before and after you change the playbook, the model or the site notes. |
| `secwatch schedule install [--interval S]` | Writes `~/Library/LaunchAgents/com.secwatch.scan.plist` and loads it. It runs `secwatch scan` every S seconds (default 3600, at least 600 and longer than the agent timeout) and logs to `~/Library/Logs/secwatch.log`. Running it again replaces the job. | After setup, or to change the interval. |
| `secwatch schedule stop` | Disables and unloads the job but keeps the plist. It stays stopped across logins and reboots. A scan in progress is terminated, and its window is retried later. | To pause scans. |
| `secwatch schedule start` | Enables and loads a stopped job. The next scan runs after one interval. | To resume after `stop`. |
| `secwatch schedule status` | Shows the interval, whether launchd has the job loaded and enabled, whether a scan is running, and the last exit code. Changes nothing. | To check the schedule. |
| `secwatch schedule remove` | Unloads and deletes the job. Reports and config stay. | To uninstall. |
| `secwatch show [REPORT]` | Prints a result in the terminal as Slack would get it: the summary message, then the plain summary. Below that it lists the stored indicators of the report's findings, which come from the local store. Without an argument it shows the latest report; `REPORT` is any part of a report name, such as `2026-11-28` or `2026-11-28T2206`. Add `--service` for a scoped scan. | To read results without Slack, or to reread an old one. |
| `secwatch dashboard [--open]` | Rebuilds the local results page and prints its path; `--open` opens it in the browser. The page is one HTML file in the state directory, rebuilt after every published scan. From the top: the verdict of the latest scan with its key numbers, counts of open incidents, gaps and leads, today's coverage as a timeline, open incidents with their indicators (medium and high first, low behind a tab), what the latest scan asks of other teams, incident changes, scans per day, unreviewed time, and every scan of the last 7 days with its full report. It loads nothing from the network and runs no script. It names the fonts Inter, Space Grotesk and JetBrains Mono and uses them when they are installed; otherwise the system fonts. | To read results in a browser. Bookmark the file; it is always current. |
| `secwatch dashboard --serve [--open]` | Serves the same page on this machine with buttons: **Attack**, **Benign** and **Unsure** on every incident, **Accept** on every suggested verdict, and one button to accept all benign suggestions. It runs until Ctrl-C. It listens on `127.0.0.1` only, its address holds a secret made at startup, and it refuses requests that name another host or come from another site. It records verdicts and does nothing else: no scan, no agent, no Datadog. | To triage in the browser. |
| `secwatch triage --suggest` | One agent run through the gate that suggests a verdict, with a one-line reason, for up to 25 open incidents that have neither a verdict nor a suggestion. A suggestion decides nothing: the incident stays open and loud until you accept it. Needs `--agent` like a scan. | When untriaged incidents pile up. |
| `secwatch triage --accept [attack\|benign\|unsure]` | Turns suggestions into verdicts: all of them, or only those of one kind. | To accept suggestions without the browser. |
| `secwatch investigate REFERENCE [--hours N] [--no-cloud]` | Follows one incident in depth, looking back `max_window_hours` (or `--hours N`, up to 168): an agent run through the gate that answers the questions the scans left open. When `cloud_logs` is set, the agent may also ask for queries on the cloud account's logs. The runner checks that each one can only read, runs it, and the agent runs again with the results. The note is stored with the incident and shown by `secwatch resolve` and the dashboard. `--no-cloud` uses Datadog only. Needs `--agent` like a scan. | When a finding ends in "unknown". With `investigate` set, scans do this themselves. |
| `--no-slack` | Option for `scan`, `doctor` and `schedule install`: nothing is posted to Slack, including failure alerts. Failures still exit `1` and go to the log. `schedule install` writes the choice into the job, and `schedule status` shows it. | While you are trying things out, or when Slack is not where you read results. |
| `--agent cursor\|claude` | Option for `scan`, `doctor`, `login` and `schedule install`: which agent CLI to use. The default is `cursor`. `schedule install` writes the choice into the job, and `schedule status` shows it. | To run with Claude CLI. |
| `secwatch --help` | Shows usage. | — |

Exit status is `0` on success. On failure the command prints one line to stderr and exits `1`; a failed scan also posts the reason to Slack.

## Reading results

- **Slack** gets one message per scan: the title (`complete`, `partially reviewed`, `unavailable` or `failed`), the Summary findings, any Coverage issue, where the next scan resumes, and the report path. The Summary carries only verified medium and high findings. When a complete scan has nothing but low or unverified findings, the message says so in one line with their count. A **Gate** section appears when the agent tried a blocked tool. Treat that as a possible prompt-injection signal. **New or escalating** lists every such verified finding, whatever its severity, with what happened, the next step and who is behind it. Raw addresses, account IDs and agent strings appear in Slack only with `"indicators": "slack"`: then each listed finding names a few of them, and addresses outside the indicators are still replaced. Otherwise use `secwatch resolve`.
- **Incident changes.** The runner tracks each finding across reports by its reference. When a verified medium or high incident opens, reopens, rises in severity or becomes verified, the message lists it under **Incident changes**. `"alert_severity": "low"` includes low ones. With `"slack_mode": "changes"` the runner posts only then, or when a scan is partial, unavailable, skipped time or hit the gate, and otherwise once every 24 hours as a sign of life.
- **Privacy.** A report never holds emails or credentials, and its text holds no raw IDs. When a draft contains one, the runner replaces it with `[removed]`, publishes the rest and says so under **Privacy**.
- **Indicators.** For every finding the agent lists the raw values you act on: attack-source addresses, ranges, the exact agent string, callback domains and account IDs. The runner takes them out of the draft, checks each line and keeps them in the local store. `secwatch resolve`, `incidents`, `show` and the dashboard display them. `indicators` in the config decides whether they also stay in the report file and in Slack. Emails and credentials are removed at every level.
- **Known items.** Every scan rechecks the indicators of earlier findings and reports each as `Seen`, `Not seen`, `Growing`, `Stopped` or `Unchanged` under `## Known items`. It covers incidents that are open, expired or that you called an attack, for `recheck_days` after their last evidence. A scoped scan also rechecks those of the full scan. A benign verdict ends the recheck.
- **Slack thread**: right after the main message is delivered, the runner replies in its thread with the report's `## Plain summary`. It is a short, readable note for non-specialists: a bold one-line verdict, numbered security issues with next steps, other (non-security) problems by service, one paragraph covering the areas that looked normal, blind spots, and what is still being watched. Playbook section 9 sets the style. If a report has no such section, or the reply fails, the scan still counts as successful and the log says why.
- **Reminders are time-boxed.** An unresolved medium or high item is repeated in Slack for 24 hours after its last new evidence. After that it stays only in the report's Watchlist, and it is dropped as `expired unresolved` after 7 days. Its indicators are still rechecked. A new event on the same subject reopens it.
- **Reports** in `~/.local/state/secwatch/reports/` are named by scan end time in JST, for example `2026-11-28T220609+0900.md`. Each contains Summary, Coverage, Findings, Known items, Watchlist, Outstanding coverage and Method state. Every finding starts with five lines: Who, What, Why it matters, Likely explanation and Next step. Next step is an action for a person; the agent changes nothing.
- **Log** of runner output, one `Published …` line per scan, goes to the file set in the launchd plist. The default is `~/Library/Logs/secwatch.log`.
- Each Slack failure message has a specific runbook entry in [operations](docs/operations.md#slack-messages-and-what-to-do).

## Improving queries (adaptive rules)

The agent may test one candidate query per run against the core query, on the same data. It records the result as a tracking line in Method state:

```
- experiment: edge-404-breadth | edge | win | 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z
```

Nothing changes automatically. Log content is attacker-influenced, so a person approves every rule:

1. Run `secwatch proposals`.

   ```
   ID                               AREA           WINS OTHER  STATUS
   edge-404-breadth                 edge              2     1  ready
   identity-split                   identity          1     0  needs-1-more-win
   noise-filter                     edge              1     1  rejected

   Ready to promote: edge-404-breadth
     win 2026-11-28T12:00:00Z/2026-11-28T12:30:00Z  2026-11-28T220609+0900.md
     win 2026-11-28T13:00:00Z/2026-11-28T13:30:00Z  2026-11-28T230000+0900.md

   Next: read the Method state of those reports, copy the rule into
   ~/.config/secwatch/playbook/adaptive-rules.md under Active rules, and commit it to your config repository.
   ```

   | Status | Meaning |
   | --- | --- |
   | `ready` | Wins in two non-overlapping windows. A replayed or overlapping window counts once. |
   | `needs-1-more-win` | One independent win so far. |
   | `rejected` | At least one `lost-coverage` result: the candidate hid suspicious evidence. Never promote it. |
   | `no-gain` | Only `no-gain` or `inconclusive` results. |
   | `active` | Already listed under Active rules in the adaptive rules file in use. |

2. Read the Method state of the reports listed for a `ready` candidate.
3. Add the rule under **Active rules** in `~/.config/secwatch/playbook/adaptive-rules.md`, using the rule format in that file, with the ID in backticks. The first time, start from the packaged copy:

   ```sh
   install -d -m 700 ~/.config/secwatch/playbook
   cp "$(python3 -c 'import secwatch, pathlib; print(pathlib.Path(secwatch.__file__).parent / "playbook")')/adaptive-rules.md" \
      ~/.config/secwatch/playbook/
   ```

4. To disable or roll back a rule, remove it from that file. The next scan uses the updated file.

Keep at most three active rules. The runner does not enforce this limit, so check it when you review a rule change. Query notes that are not rules, such as field meanings, belong in `~/.config/secwatch/playbook/datadog-queries.md`, which replaces the packaged copy in the same way. List checks under its **Standing checks** heading to get one line per check, ending in `OK` or `Flag`, in the Coverage section of every report.

Only these two site files can be overridden. `playbook.md` and `run-instructions.md` are the contract between the runner and the agent, so they change only with a new release. Keep `~/.config/secwatch/playbook/` in git (without `slack.token`) so every rule change is reviewed and can be reverted.

## Leads: counts, baselines and rules

Set `"collect": true` to add a collection run before each scan. The runner has no Datadog credentials, so the agent carries the queries: it is told to send a fixed list of `analyze_datadog_logs` calls, and the runner reads the raw results from the agent's stream. Only calls that match the plan exactly, and came back whole, are stored. What the agent says is not used.

The counts become leads in three ways:

| Kind | Meaning |
| --- | --- |
| `spike` | A key rose far above its own level at this hour of the week. Two tests must agree: a robust z-score of at least 6, and a rank among its history in the top 3%. |
| `sustained` | A key stayed above its usual upper range for a whole window, at twice its usual level or more, without a spike. |
| `novel` | A key that at least a week of history never held, for a query of kind `novel`. |
| `rule` | One of your correlation rules matched. |

A key needs three hours of history before it can produce a lead, and its baseline sharpens over four weeks. Until then scans simply run without leads, so you can turn collection on and watch `secwatch leads` for a while. Buckets that produced a lead are left out of later baselines. Leads are inputs for the agent, never findings, and a scan without leads still runs every core check.

The queries are in `query-pack.json`. To change them, copy the packaged file to `~/.config/secwatch/playbook/query-pack.json`. Each query counts log events in 5-minute buckets:

```json
{"id": "signin-by-outcome", "filter": "env:production service:accounts @evt.name:authentication",
 "keys": ["@evt.outcome", "@network.client.geoip.country.iso_code"],
 "extra_columns": [{"name": "@evt.outcome", "type": "varchar"},
                   {"name": "@network.client.geoip.country.iso_code", "type": "varchar"}],
 "kind": "level", "min": 20}
```

- `keys`: one to three columns to group by. Every column other than `service`, `status`, `host`, `env` and `version` also needs an `extra_columns` entry.
- `kind`: `level` for baselines, `novel` for new values. `min`: the smallest count worth a lead.
- Keep keys low in cardinality (tens to a few hundred values). A result too large to arrive whole is dropped, and `secwatch` logs how many calls stayed uncollected.

Correlation rules go in `~/.config/secwatch/playbook/rules.json`. They follow the shape of Sigma correlation rules and run over the collected counts:

```json
[
  {"id": "many-denied", "type": "event_count", "metric": "signin-by-outcome", "where": {"@evt.outcome": ["failure"]},
   "group_by": ["@network.client.geoip.country.iso_code"], "timespan_minutes": 30, "gte": 200, "generate": false},
  {"id": "then-accepted", "type": "event_count", "metric": "signin-by-outcome", "where": {"@evt.outcome": ["success"]},
   "group_by": ["@network.client.geoip.country.iso_code"], "timespan_minutes": 5, "gte": 1, "generate": false},
  {"id": "denied-then-accepted", "type": "temporal_ordered", "rules": ["many-denied", "then-accepted"], "timespan_minutes": 60}
]
```

| Type | Fires when |
| --- | --- |
| `event_count` | The events that pass `where`, summed per `group_by` over the time span, reach `gte`. |
| `value_count` | The number of different values of `distinct`, per `group_by` over the time span, reaches `gte`. |
| `temporal_ordered` | The first rule fires, and the second fires for the same group within the time span. |

`"generate": false` keeps a rule from producing leads itself, for rules that only feed a sequence.

## Regression cases (evals)

A case is a JSON file in `~/.config/secwatch/evals/`, named in lowercase letters, digits and hyphens. It names a past window and the facts a good report must state. Write one for every real incident, while its logs are still retained, and one for every benign pattern that once caused a false alarm.

```json
{
  "window_start_utc": "2026-11-20T02:00:00Z",
  "window_end_utc": "2026-11-20T03:00:00Z",
  "services": ["storefront*"],
  "expect": [{"finding": "coupon", "min_severity": "medium", "verified": true, "mentions": ["accepted", "4,?812"]}],
  "reject": [{"finding": "health-check", "max_severity": "low"}]
}
```

- `expect`: some finding whose heading or text matches the `finding` pattern must be at least `min_severity`, match `verified` when given, and contain every `mentions` pattern. Put values there that only a real query could reveal, such as an exact count, so a guess cannot pass.
- `reject`: no finding that matches may be above `max_severity`.
- Patterns are regular expressions, matched without regard to case. The check is done by the runner, not by a model.
- Each run costs one scan of that window. The draft is kept under `evals/` in the state directory. Once the window has left the log retention, keep judging saved drafts with `--report`.

## Configuration

`~/.config/secwatch/config.json`, or `config.jsonc` in the same directory (keep one, not both). Either may hold `//` and `/* */` comments and a comma before a closing bracket, so you can note why a value is what it is:

| Key | Required | Default | Notes |
| --- | --- | --- | --- |
| `slack_channel` | yes | — | For example `#security-alerts`. |
| `agent_timeout_minutes` | no | `40` | 5–59. Keep it below the schedule interval. |
| `agent` | no | `~/.local/bin/agent` | Path to Cursor Agent CLI. To choose between Cursor and Claude, use the `--agent` option, not this key. |
| `workspace` | no | `/Users/Shared/secwatch/workspace` | Must be outside `$HOME`. If you change it, run `login` again, because MCP auth is per path. |
| `state_dir` | no | `~/.local/state/secwatch` | Reports, run lock and first-run marker. Must be outside the workspace. To move it, move the existing `reports/` too, so the next scan resumes from the last checkpoint. |
| `model` | no | Cursor account default | Cursor only. A name from `agent --list-models`. Pin it for consistent scans. |
| `claude_path` | no | `~/.local/bin/claude` | Path to Claude CLI, used with `--agent claude`. |
| `claude_model` | no | Claude CLI default | Claude only. A model alias or full name, as `claude --model` accepts. |
| `datadog_mcp_url` | no | `https://mcp.datadoghq.com/v1/mcp?toolsets=core,security` | Claude only. The MCP URL for your Datadog site. If you change it, run `login --agent claude` again. |
| `settle_minutes` | no | `5` | 0–30. Each window ends this long before the clock, so late-indexed events are not skipped. |
| `max_window_hours` | no | `2` | 0–168. When the checkpoint is older than this, the scan reviews only the most recent hours and skips the rest. Slack and the report name the skipped interval, and `secwatch scan --backfill` reviews it later. `0` removes the limit. Must be longer than the schedule interval. |
| `collect` | no | `false` | `true` runs the query pack before each scan and gives the agent the resulting leads. See [Leads](#leads-counts-baselines-and-rules). |
| `collect_model` | no | the scan's model | Model for the collection run. It only relays fixed queries, so a small, fast model is enough. |
| `slack_mode` | no | `every-scan` | `every-scan` posts one message per scan. `changes` posts only when an incident changes or the scan needs attention, and at least once every 24 hours. With `investigate` set, a scan that opens or raises an incident posts after its investigations, with what they found. In `changes` mode it posts nothing when every such incident was investigated and came out below `investigate_severity`. |
| `investigate` | no | `0` | 0–3. After each scan, investigate up to this many incidents that the scan opened, reopened, raised or verified. Each one adds up to three agent runs, so keep it at 1 with an hourly schedule. |
| `investigate_severity` | no | `medium` | `medium` or `high`: the least severity a scan investigates by itself. `secwatch investigate` takes any incident. |
| `investigate_minutes` | no | `20` | 5–59. Time for each agent run of an investigation. |
| `investigate_hours` | no | `0` | 0–168. How far back an investigation looks. `0` follows `max_window_hours`. `--hours` overrides it for one run. |
| `history_days` | no | `7` | 1–90. How far back an investigation reads Datadog for the incident's own subjects, whatever `investigate_hours` says. Set it to the days of logs your Datadog plan keeps. Older history comes from `cloud_logs`. |
| `cloud_logs` | no | none | Which cloud logs an investigation may query: an object with `aws_profile`, `athena_databases` (a list) with their `athena_workgroup`, `log_groups` (a list of CloudWatch log group name prefixes), `cloudtrail` and `guardduty` (`true` to let it look up the account's own event history and threat findings, which are free API reads), `regions` (other regions those two may read, such as `us-east-1` for account-wide services), and optionally these limits: `max_scan_gb` (default 150, per query), `queries` (default 4, per round), `rounds` (default 2, 1–3: how often the agent may ask and run again), `rows` (default 120, 1–500: rows kept per query), `query_minutes` (default 5, 1–15: a query running longer is stopped), `max_tables` (default 40, per database) and `max_log_groups` (default 80, per prefix) for the catalogue, and `history_days` (default 30, 1–400: how far back a query about the incident's own subject may read, past what Datadog keeps). Use any subset: leave out both Athena keys to run no Athena query. The runner uses your own `aws` session and never prompts: without a valid session the investigation uses Datadog only. Athena and Logs Insights bill by the bytes scanned, so size `max_scan_gb` for the hours an investigation looks back. |
| `indicators` | no | `store` | Where the raw values behind a finding may go. `store`: the local store and what is shown from it on this machine. `report`: also an `## Indicators` section at the end of the published report file. `slack`: also Slack, where each new or escalating finding names up to three addresses (then `+N more`), its account IDs, agent string and callback domains, and the plain summary keeps those addresses. The conclusion of an investigation never carries addresses. Emails and credentials are removed at every level. |
| `alert_severity` | no | `medium` | `low` or `medium`: the least severity of a verified incident whose change is announced under **Incident changes**, and so triggers a post in `changes` mode. |
| `recheck_days` | no | `30` | 0–365. How many days after its last evidence an incident's indicators are looked for again in every scan. `0` turns the recheck off. |
| `experiment_interval_hours` | no | `24` | 0–168. The agent may run an adaptive experiment only when no report in that many hours recorded one. `0` allows one in every scan. |

Any other key is rejected. `~/.config/secwatch/slack.token` holds the Slack token on one line, mode `0600`.

### Annotated example

Every key with a note, grouped by what it controls. The values are the defaults unless the note says otherwise, and the names are made up. The four path keys (`agent`, `claude_path`, `workspace`, `state_dir`) are left out: see the table. Copy it to `~/.config/secwatch/config.jsonc` and keep what you need:

```jsonc
{
  // Slack
  "slack_channel": "#security-alerts",  // required
  "slack_mode": "changes",              // "every-scan" (default): one message per scan
                                        // "changes": only when an incident changes or the scan needs attention, and once every 24 hours

  "alert_severity": "medium",           // "low" or "medium". The least severity of a verified incident whose change is announced and,
                                        // with "changes", triggers a post.
  "indicators": "store",                // "store" (default): addresses, agent strings and account IDs stay in the local store
                                        // "report": also in the published report file. "slack": also in Slack.

  // Agent and model
  "model": "",                          // Cursor only. Empty means the account default.
  "claude_model": "",                   // Claude only. Empty means the CLI default.
  "datadog_mcp_url": "https://mcp.datadoghq.com/v1/mcp?toolsets=core,security",  // Claude only. Log in again after a change.
  "agent_timeout_minutes": 40,          // 5-59. The longest one scan may take. Keep it below the schedule interval.

  // The scan
  "max_window_hours": 2,                // 0-168. A scan looks back this far at most. Older time becomes a gap: see `secwatch gaps`.
  "settle_minutes": 5,                  // 0-30. A window ends this long before the clock, so late-indexed events are not skipped.
  "recheck_days": 30,                   // 0-365. Look for an incident's addresses, agent strings and IDs again for this many days. 0 turns it off.
  "collect": false,                     // true runs the query pack before each scan and gives the agent its leads.
  "collect_model": "",                  // Model for the collection run. Empty means the scan's model.
  "experiment_interval_hours": 24,      // 0-168. The agent may try one adaptive experiment in this many hours.

  // Investigations: after a scan, or `secwatch investigate REFERENCE`
  "investigate": 0,                     // 0-3. Incidents a scan investigates by itself. 0 turns it off.
  "investigate_severity": "medium",     // "medium" or "high". The least severity a scan investigates by itself.
  "investigate_minutes": 20,            // 5-59. Time for each agent run. One investigation has at most 1 + rounds runs.
  "investigate_hours": 0,               // 0-168. How far back an investigation looks. 0 follows max_window_hours.
  "history_days": 7,                    // 1-90. How far back it reads Datadog for the incident's own subjects: what Datadog keeps.

  // Cloud logs for investigations. Leave the whole object out to use Datadog only.
  "cloud_logs": {
    "aws_profile": "audit-readonly",    // required. An `aws` profile whose session is valid without a prompt.
    "cloudtrail": true,                 // the account's own event history. A free API read. Default false.
    "guardduty": true,                  // the account's threat findings. A free API read. Default false.
    "regions": ["us-east-1"],           // other regions those two may read. Account-wide services record there.
    "athena_workgroup": "audit",        // needed only with athena_databases
    "athena_databases": ["edge_logs"],  // databases the agent may query. Billed by bytes scanned.
    "log_groups": ["/app/"],            // log group name prefixes for Logs Insights. Billed by bytes scanned.
    "max_scan_gb": 150,                 // 1-5000. A query that scans more than this is stopped.
    "queries": 4,                       // 1-8. Queries per round, the free lookups included.
    "rounds": 2,                        // 1-3. Times the agent may ask and run again with the results.
    "rows": 120,                        // 1-500. Rows kept per query.
    "query_minutes": 5,                 // 1-15. A query that runs longer is stopped.
    "max_tables": 40,                   // 1-200. Tables listed for the agent per database.
    "max_log_groups": 80,               // 1-500. Log groups listed per prefix.
    "history_days": 30                  // 1-400. How far back a query about the incident's own subject may read.
  }
}
```

The cost of an investigation is bounded by `queries` × `rounds` × `max_scan_gb` for the billed sources, and by `investigate` × (1 + `rounds`) × `investigate_minutes` of agent time after each scan. A query about the incident's own subject may read `cloud_logs.history_days` back, so size `max_scan_gb` for that range on the sources you list.


To allow another Datadog read tool, add it to `READ_TOOLS` in `src/secwatch/gate.py`, explain why it is read-only, and release a new version. Tools not listed there are denied.

## Changing the schedule

The default runs a scan every hour. Each run reviews everything since the previous checkpoint, up to `max_window_hours` (default 2). Keep the interval shorter than that limit and changing it leaves no gap. When a gap does open, `secwatch gaps` lists it and `secwatch scan --backfill` reviews it. A longer interval saves tokens because every run pays a fixed cost (reading the playbook, building the inventory, writing the report), but findings reach Slack later.

When you change the interval, update these settings together:

| Setting | Where | Rule |
| --- | --- | --- |
| Interval | `secwatch schedule install --interval <seconds>` | Rewrites and reloads the launchd job. |
| Agent timeout | `agent_timeout_minutes` in `~/.config/secwatch/config.json` (5–59, default 40) | Keep it below the interval so a stuck agent is stopped before the next tick. About two-thirds of the interval works well. |
| First window | `FIRST_WINDOW` in `src/secwatch/scanner.py` | Lookback for the very first run only, when no report exists yet. Match it to the interval. |
| Playbook wording | "normally every hour" in the intro of `src/secwatch/playbook/playbook.md` | Wording only. It tells the agent the usual window length. |

Do not change the slice sizes in playbook section 5 (30 minutes, or 60 for a quiet slice with 5-minute buckets). They set query granularity, not the schedule. A longer interval simply means more slices per run.

Suggested values. For a shorter interval, lower `agent_timeout_minutes` first, because `schedule install` refuses an interval that is not longer than the agent timeout.

| Interval | `--interval` | `agent_timeout_minutes` | `FIRST_WINDOW` |
| --- | --- | --- | --- |
| 30 min | `1800` | `20` | `timedelta(minutes=30)` |
| 1 hour (default) | `3600` | `40` | `timedelta(hours=1)` |
| 2 hours | `7200`, with `max_window_hours` raised to at least 3 | `59`, the maximum. Watch the log for timeouts. | `timedelta(hours=2)` |

The timeout cap of 59 minutes is enforced in `src/secwatch/config.py`. For intervals longer than about 1.5 hours, raise that cap too, and expect long windows to take more agent time.

## Tests

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src /usr/bin/python3 -m unittest discover -s tests -t . -v
```

The tests use a fake Cursor Agent, a fake Claude CLI and a mocked Slack, so they make no network calls. [acceptance-matrix](docs/acceptance-matrix.md) maps each scenario to its test.
