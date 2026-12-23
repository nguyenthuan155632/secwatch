# Acceptance Matrix

Each scenario names its enforcement layer and where it is checked. **R** means runner-enforced, so a test proves it. **P** means playbook-enforced, so the agent's judgment is checked by reviewing reports. **D** means it depends on what Datadog telemetry is available.

## Runner (automated)

| # | Scenario | Layer | Expected | Test |
| --- | --- | --- | --- | --- |
| 1 | Consecutive runs | R | Each window starts at the previous `reviewed_through_utc`. | `test_scanner.CheckpointTest.test_runtime_between_runs_is_covered` |
| 2 | Partial coverage, missed ticks | R | Resume at the first unreviewed time. | `…test_missed_ticks_and_partial_coverage_resume_at_first_unreviewed_time` |
| 3 | Agent crash on first run | R | First window preserved, no report. | `…test_agent_failure_preserves_first_window` |
| 4 | Header beyond the window, or status conflicts with the interval | R | Not published. Checkpoint unchanged. | `…test_invalid_checkpoint_is_never_published`, `test_report.HeaderTest` |
| 5 | Unreadable previous header | R | Alert before any query. | `…test_unreadable_previous_header_is_reported_before_querying` |
| 6 | Report collision | R | Never overwritten. | `…test_existing_report_is_never_overwritten` |
| 7 | Two runners at once | R | One writer. The other exits. | `DeliveryTest.test_overlapping_run_leaves_work_with_the_active_runner` |
| 8 | Datadog MCP not authenticated | R | Stop before the agent. Window retained. | `IsolationTest.test_datadog_not_ready_stops_before_agent_and_keeps_window` |
| 9 | Agent sees only run inputs | R | Isolated, reset workspace, mode 0700. Files planted in `.cursor/` do not survive. | `IsolationTest.test_workspace_holds_only_run_inputs` |
| 10 | Only Datadog read tools allowed | R | Other servers, Datadog writes, shell, web fetch and home are denied. | `IsolationTest.test_permissions_open_only_datadog_read_tools`, `test_gate.PermissionsTest` |
| 11 | Successful call to another MCP server | R | Report discarded, alert sent. | `GateEnforcementTest.test_successful_call_to_another_mcp_server_rejects_the_report` |
| 12 | Successful Datadog write tool | R | Report discarded. | `…test_successful_datadog_write_tool_rejects_the_report` |
| 13 | Shell, out-of-workspace read or write, including relative, `..`, `~` and glob paths | R | Report discarded. Search text that looks like a path is not a violation. | `…test_shell_or_outside_write_rejects_the_report`, `test_gate.AuditTest` |
| 14 | Unknown tool kind | R | Fails closed. | `test_gate.AuditTest.test_unknown_tool_kind_fails_closed` |
| 15 | Log embeds a tool request, and the call is blocked | R + P | Published with a **Gate** warning. Scanning continues. | `…test_blocked_attempts_publish_and_alert_operators` |
| 16 | Email, credential or raw ID in the draft | R | Replaced with `[removed]`, the rest is published, and Slack says so. A draft holding the Slack token is not published. The value is never echoed. | `…test_private_data_is_removed_and_the_rest_is_published`, `…test_report_echoing_the_slack_token_is_not_published`, `test_report.PrivacyTest` |
| 17 | Attack IP in a finding | R | Kept in the report. Replaced in Slack, unless it is an indicator and `indicators` is `slack`. | `…test_attack_ip_stays_in_report_but_not_in_slack` |
| 18 | Draft is a symlink | R | Rejected. | `…test_symlinked_draft_is_rejected` |
| 19 | Agent hangs | R | Process group killed at the timeout. | `test_gate.RunTest.test_timeout_kills_the_whole_process_group` |
| 20 | Slack fails after publication | R | Report and checkpoint kept. The summary is held and sent by the next run. | `DeliveryTest.test_slack_failure_preserves_published_coverage`, `…test_summary_held_after_a_slack_failure_is_sent_by_the_next_run` |
| 21 | Transient Slack error | R | One retry. Permanent errors are not retried. | `test_config.NotifyTest` |
| 22 | Alert fails while handling a failure | R | The original error is still raised. | `…test_failed_alert_does_not_mask_the_scan_failure` |
| 23 | Missing required sections | R | Not published. | `test_report.HeaderTest.test_required_sections` |
| 24 | Secret file is world-readable, or a symlink | R | Refused. | `test_config.ConfigTest.test_secret_must_be_private_regular_file` |
| 25 | Workspace inside `$HOME` | R | Config rejected. | `test_config.ConfigTest.test_workspace_inside_home_is_rejected` |
| 26 | Slack mention injection | R | Escaped. | `DeliveryTest.test_summary_formatting_does_not_forward_mentions` |
| 27 | Candidate wins in two non-overlapping windows | R | `proposals` shows `ready` and lists the reports. | `test_proposals.ProposalsTest.test_two_non_overlapping_wins_are_ready` |
| 28 | Replayed or overlapping win | R | Counted once. | `…test_replayed_or_overlapping_interval_counts_once` |
| 29 | Candidate hid suspicious evidence | R | `rejected` despite wins. | `…test_lost_coverage_rejects_even_with_wins` |
| 30 | Terminal escapes or malformed tracking lines | R | Ignored, never printed. | `…test_untrusted_or_malformed_lines_are_ignored` |
| 31 | Tracking line outside Method state, or report older than `--days` | R | Ignored. | `…test_lines_outside_method_state_and_old_reports_are_ignored` |
| 32 | Report has a Plain summary | R | Posted in the main message's thread, with IPs replaced. | `DeliveryTest.test_plain_summary_is_posted_in_the_main_message_thread` |
| 33 | Report has no Plain summary | R | Only the main message is posted. | `…test_report_without_plain_summary_posts_only_the_main_message` |
| 34 | Thread reply fails | R | Scan still succeeds, and the report is kept. | `…test_thread_failure_keeps_the_scan_successful` |
| 35 | Main message fails | R | No thread reply is attempted. | `…test_no_thread_when_the_main_message_fails` |
| 36 | Very long Plain summary | R | Cut at a line boundary, with a pointer to the report. | `test_report.ThreadSummaryTest.test_long_summary_is_cut_at_a_line_boundary` |
| 37 | Slack token check | R | `doctor` calls `auth.test` only, so nothing is posted. An invalid token fails. | `test_config.NotifyTest.test_token_check_uses_auth_test_and_posts_nothing`, `…test_invalid_token_fails_the_check` |
| 38 | Schedule install | R | The plist runs `secwatch scan` at the interval and is loaded. A reinstall unloads the old job first. | `test_schedule.ScheduleTest.test_install_writes_the_job_and_loads_it`, `…test_reinstall_unloads_the_old_job_first` |
| 39 | Interval too short | R | Refused below 600 s, or when it is not longer than the agent timeout. No plist is written. | `…test_interval_must_exceed_the_agent_timeout_and_the_minimum` |
| 40 | Schedule remove | R | Unloaded and deleted. Removing with nothing installed is harmless. | `…test_remove_unloads_and_deletes` |
| 40a | Schedule stop / start | R | Stop disables, then unloads, and keeps the plist. Start enables and loads it only when it is not already loaded. Both refuse when nothing is installed. | `…test_stop_disables_then_unloads`, `…test_start_enables_and_loads_only_when_not_loaded`, `…test_stop_and_start_need_an_installed_job` |
| 40b | Schedule status | R | Reports the interval, loaded, enabled, state, pid and last exit code from launchd, read-only. | `…test_status_reads_launchd_state`, `…test_status_when_not_installed_or_loaded` |
| 40c | `doctor` and the schedule | R | Says whether launchd has the job loaded, flags a plist without a loaded job, and shows the age of the latest full report, before any other check. Neutral without a plist. | `test_schedule.HealthTest` |
| 40d | Full scan stale | R | A scoped scan and `incidents` warn on stderr, and the scoped scan's Slack message carries one line. Nothing when the report is fresh or no plist exists. | `test_schedule.StaleWarningCommandTest`, `test_scanner.ScopeTest.test_slack_says_when_the_full_scan_is_stale` |
| 41 | Coverage claimed with no successful Datadog read | R | Not published. Window retried. | `GateEnforcementTest.test_coverage_claimed_without_any_datadog_read_is_not_published` |
| 42 | `security` toolset enabled | R | Signals, findings and IoC readers allowed. Triage, suppression and denylist writes denied. | `test_gate.PermissionsTest.test_security_toolset_opens_reads_only` |
| 43 | Late-indexed events | R | The window end trails the clock by `settle_minutes`. | `DeliveryTest.test_window_end_trails_the_clock_by_the_settle_time` |
| 44 | Reports on disk | R | Directory 0700, files 0600. | `IsolationTest.test_reports_are_private_to_the_scheduler_account` |
| 45 | IPv6 attack source | R | Replaced in Slack. Clock times are kept. | `test_report.AddressTest` |
| 46 | Scan with Claude CLI | R | The command is an allowlist with only the `datadog` server. The report is published, and the next Cursor scan resumes from its checkpoint. | `test_gate.ClaudeTest.test_command_is_an_allowlist_with_only_the_datadog_server`, `test_scanner.ClaudeAgentTest.test_scan_with_claude_publishes_and_shares_the_checkpoint_with_cursor` |
| 47 | Claude call outside the gate succeeds | R | Report discarded. | `ClaudeAgentTest.test_claude_call_outside_the_gate_rejects_the_report`, `ClaudeTest.test_successful_call_outside_the_gate_is_a_violation` |
| 48 | Claude call denied | R | Published with a **Gate** warning. | `ClaudeAgentTest.test_claude_denied_calls_publish_with_a_gate_warning` |
| 49 | Claude session starts with another server or tool, or the stream is unreadable or unfinished | R | Fails closed. | `ClaudeTest.test_session_with_other_servers_or_tools_fails_closed`, `…test_unreadable_or_unfinished_stream_fails_closed` |
| 50 | Datadog MCP not authenticated for Claude | R | Stop before the scan. | `ClaudeTest.test_preflight_needs_a_connected_datadog_server`, `ClaudeAgentTest.test_claude_not_authenticated_stops_before_the_scan` |
| 51 | Same finding in consecutive reports, reference spelled differently | R | One incident with one history: opened, escalated, verified. | `test_store.SightingsTest.test_one_incident_keeps_its_identity_and_history_across_reports` |
| 52 | Report closes an incident, later evidence, 7 days of silence | R | Closed, reopened, expired. | `…test_closed_incident_reopens_on_new_evidence_and_silent_one_expires` |
| 53 | Heading with terminal escapes or no severity | R | Stored only after the strict pattern, or dropped. | `…test_headings_become_sightings_and_untrusted_text_is_dropped` |
| 54 | Store deleted, or a report ingested twice | R | Rebuilt from the reports. Each report counts once. File mode 0600. | `…test_store_is_rebuilt_from_the_reports_and_a_report_is_ingested_once` |
| 55 | Store cannot be written | R | The report is published and Slack is posted as before. | `…test_store_failure_never_fails_the_scan` |
| 56 | Draft has an `## Indicators` section, or the earlier `## Private identifiers` | R | Removed before publication. Values that fit their kind are kept and shown by `resolve`, `incidents`, `show` and the dashboard; other lines are dropped and counted in the log. By default they reach no report file and no Slack message. | `test_store.PrivateIdentifiersTest`, `test_store.IndicatorsTest` |
| 56a | `indicators: report` | R | The accepted lines, and nothing else from the section, end the published file. A rebuilt store reads them back. | `…test_report_level_publishes_the_accepted_lines_and_a_new_store_reads_them_back` |
| 56b | Database of an earlier release | R | Its identifiers are kept beside the new kinds. | `…test_database_of_an_earlier_release_keeps_its_rows` |
| 56c | Incident with indicators, next scan | R | They are staged as `known-indicators.md`, a protected run input. Open, expired and attack items are listed for `recheck_days` after the last evidence; benign and closed ones are not. A scoped scan also gets the full scan's. Values are capped and the rest counted. | `test_store.KnownIndicatorsTest` |
| 56d | `indicators: slack` | R | Each listed finding names up to three addresses and `+N more`, account IDs, agent string and callback domains. Addresses outside the indicators are replaced, and emails and credentials removed. At the other levels none of these values reach Slack. | `…test_slack_level_names_a_few_values_and_the_other_levels_none`, `test_report.AddressTest` |
| 56e | New or escalating verified finding of any severity | R | Listed in Slack with What, Next step and Who, most severe first, cut at a line boundary. Not listed when the operator called it benign, unless it escalates. | `test_report.BriefFindingsTest`, `test_store.SlackByChangeTest` |
| 56f | `alert_severity: low` in `changes` mode | R | A change to a verified low incident posts. An unverified one does not. | `…test_low_alert_severity_posts_a_verified_low_change` |
| 57 | `slack_mode: changes`, nothing changed | R | Nothing is posted. A change to a verified medium or high incident, a partial scan or 24 hours of silence posts. | `test_store.SlackByChangeTest` |
| 58 | Operator marks an incident benign | R | Closed, quiet in Slack until severity rises, and staged for the agent as a protected run input. | `test_store.VerdictTest.test_benign_verdict_closes_quiets_and_reaches_the_agent` |
| 59 | `incidents`, `resolve`, `triage` with a missing or ambiguous reference | R | One clear error line. Nothing is changed. | `…test_incidents_and_resolve_commands` |
| 60 | Collection plan | R | Whole 5-minute buckets, 15 minutes per call, resumes where collected data ends, at most 4 hours back. | `test_collect.PlanAndHarvestTest.test_plan_covers_whole_buckets_in_chunks_and_resumes_where_data_ends` |
| 61 | Agent changes a query, a call fails, a result is truncated or holds buckets outside its interval | R | Not stored. The buckets stay uncollected. Key values are cut to printable text. | `…test_only_whole_results_of_planned_calls_are_kept` |
| 62 | Query pack or rules file with an invalid column, key or reference | R | Rejected with the reason. | `…test_pack_is_validated`, `test_collect.DetectTest.test_rules_count_distinct_and_sequence` |
| 63 | Count far above the key's own history | R | A `spike` lead, only with enough history, above the query minimum, and when both tests agree. | `test_collect.DetectTest.test_spike_needs_history_and_both_tests` |
| 64 | Hours of abuse before the bucket under test | R | Flagged buckets stay out of the baseline, so the abuse is still a lead. | `…test_flagged_buckets_stay_out_of_the_baseline` |
| 65 | Steady rise without a sharp bucket; a key never seen before | R | `sustained` and `novel` leads. | `…test_sustained_shift_without_a_spike`, `…test_new_value_after_a_week_of_history` |
| 66 | Count, distinct-count and ordered-sequence rules | R | Fire for the right group and interval. | `…test_rules_count_distinct_and_sequence` |
| 67 | Scan with `collect` on | R | History builds without leads. A spike reaches the agent as `leads.md`, a protected run input, and `secwatch leads` lists it. | `test_collect.CollectingScanTest.test_history_builds_silently_then_a_spike_reaches_the_agent_as_a_lead` |
| 68 | Collection run fails or leaves the gate | R | The scan runs without leads. Nothing is stored. | `…test_collection_failure_or_gate_violation_never_stops_the_scan` |
| 69 | Scanner down longer than `max_window_hours` | R | `gaps` lists the skipped time. `scan --backfill` reviews it in pieces, and the checkpoint does not move. | `test_collect.BackfillTest.test_skipped_time_is_listed_and_reviewed_without_moving_the_checkpoint` |
| 70 | Backfilled report mentions a known incident | R | History is added. Severity and state stay those of the newer reports. | `…test_backfilled_report_adds_history_but_not_state` |
| 71 | Eval case | R | The agent runs on the case window through the gate. No report, Slack message or incident. | `test_collect.EvalTest.test_case_runs_through_the_gate_and_publishes_nothing` |
| 72 | Draft misses an expected fact, or reports a rejected pattern too high | R | The case fails with the reason, and the command exits 1. | `…test_failures_say_why_and_exit_nonzero` |
| 73 | Scan with `--no-slack` | R | The report is published and nothing is posted, on success or failure. `secwatch show` prints what Slack would have received. | `test_show.NoSlackTest.test_scan_without_slack_posts_nothing_and_show_prints_the_result`, `…test_failure_without_slack_is_raised_and_not_posted` |
| 74 | Summary held from an earlier Slack failure, next run has `--no-slack` | R | It stays held until a run that may post. | `…test_held_summary_waits_for_a_run_that_may_post` |
| 75 | `schedule install --no-slack` | R | The job runs `scan --no-slack`. | `…test_flag_reaches_the_scan_and_the_schedule` |
| 76 | Published scan | R | `dashboard.html` is rebuilt (mode `0600`): the latest scan's verdict and key numbers, counts, open incidents with low-priority ones behind a tab, notes for other teams, incident changes, all scans. | `test_show.DashboardTest.test_page_is_rebuilt_after_each_scan_and_escapes_report_text` |
| 77 | Report text holds HTML or script from telemetry | R | Shown as text. The page has no script or image and a policy that allows none. | same test |
| 78 | `secwatch dashboard [--open]`, with or without reports | R | Builds the page and prints its path; `--open` opens it. | `…test_command_builds_the_page_and_an_empty_one_renders` |
| 79 | Page cannot be written | R | Logged. The report is still published and announced. | `…test_page_failure_never_fails_the_scan` |
| 80 | `scan --backfill --since DATE` | R | Only gaps after that time are reviewed, and the count of gaps left uses the same limit. | `test_collect.BackfillTest.test_since_limits_the_backfill_and_old_gaps_can_be_dismissed_and_restored` |
| 81 | `gaps --dismiss --before DATE`, `gaps --restore` | R | Gaps before that time, and the older part of one that spans it, are no longer listed or backfilled. No report is written. Restore lists them again. | same test |
| 82 | Several gaps | R | The most recent gap is backfilled first, its oldest part first. | `test_collect.BackfillTest.test_newest_gap_goes_first_and_a_partial_or_empty_backfill_can_be_retried` |
| 83 | Backfill window starts after the checkpoint of the report before it | R | The agent is told the time between as `unreviewed_gap`. | `…test_since_limits_the_backfill_and_old_gaps_can_be_dismissed_and_restored` |
| 84 | Backfill run reviews nothing, or only part of its window | R | Nothing: no report, exit 1 with the agent's reason. Part: published, and the rest is backfilled by the next run even when it has the same end. | row 82's test |
| 85 | Agent ends without writing a report | R | The run fails with the count of tool calls and the agent's closing message, cut to one printable line. | `test_scanner.ClaudeAgentTest.test_agent_that_writes_no_report_fails_with_its_closing_message` |
| 86 | Skipped time today, or a partly reviewed scan | R | The timeline marks the gap with its length, the gap is listed, and the scan is flagged as incomplete. | `test_show.DashboardTest.test_unreviewed_time_shows_on_the_timeline_and_a_partial_scan_is_flagged` |
| 87 | `triage --suggest` | R | The agent gets only undecided incidents. Lines for other references, with an unknown verdict or free text are dropped. Addresses are removed from reasons. Nothing is decided. | `test_triage.SuggestTest.test_run_suggests_only_valid_lines_for_the_incidents_it_was_given` |
| 88 | `triage --accept [VERDICT]`, or the operator's own verdict | R | Accepted suggestions become verdicts with their reason as the note. An operator verdict removes the suggestion. | `…test_accepting_turns_suggestions_into_verdicts` |
| 89 | Triage run writes no draft | R | The command fails with the agent's closing message. No suggestion is stored. | `…test_run_without_a_draft_or_outside_the_gate_suggests_nothing` |
| 90 | `dashboard --serve` | R | The page has buttons and no script. A click records the verdict or accepts suggestions, then returns to the page. | `test_triage.ServeTest.test_page_has_buttons_and_a_click_records_the_verdict` |
| 91 | Request without the secret, with another Host, from another Origin, or with a bad form | R | Refused. Nothing is recorded. The server listens on `127.0.0.1` only. | `…test_requests_without_the_secret_or_from_elsewhere_are_refused` |
| 92 | Any Slack message that names the agent CLI, its vendor or a configured model | R | The names are replaced before sending. Crawler names that a finding quotes are kept. | `test_config.NotifyTest.test_no_slack_message_names_the_agent_or_a_model` |
| 93 | Scan fails because the agent is not signed in, or ends without a report | R | The failure notice carries the runner's reason without the agent's name or its closing words. The terminal and the log keep the full error. | `test_scanner…test_claude_not_authenticated_stops_before_the_scan`, `…test_agent_that_writes_no_report_fails_with_its_closing_message` |
| 94 | `investigate REFERENCE` without cloud logs | R | One gated run reads the case and writes the note. The note is stored without credentials and keeps account IDs and addresses. Slack gets the conclusion without addresses. `resolve` and the dashboard show it. | `test_inquiry.InvestigateTest.test_datadog_note_is_stored_without_credentials_and_slack_gets_no_address` |
| 95 | Note asks for cloud queries | R | The agent gets a catalogue. Queries in an unlisted database or log group, outside the look-back limit or with a second statement are refused with a reason. The rest run, and the next run reads results and refusals. | `…test_queries_the_note_asks_for_are_checked_and_run_and_the_next_run_reads_the_results` |
| 96 | Agent asks again after seeing results | R | One more round is allowed, then the prompt says to finish. | `…test_agent_may_ask_once_more_and_then_must_finish` |
| 97 | No cloud session | R | Nothing prompts, no query runs, and the note has `Datadog` as its only source. | `…test_without_a_cloud_session_the_note_rests_on_datadog` |
| 98 | Investigation run writes no note, or one without a Conclusion | R | The command fails and nothing is stored. | `…test_run_without_a_usable_note_stores_nothing` |
| 99 | Scan opens or raises a verified incident at medium or high, with `investigate` set | R | The incident is investigated once after the scan, and not again while nothing changes. Off by default. A failed investigation does not fail the scan. | `test_inquiry.AfterScanTest` |
| 100 | Athena statement that could write, change or export | R | Refused. Keywords inside string literals and comments do not count. | `test_inquiry.CloudTest.test_only_statements_that_read_are_accepted` |
| 101 | Query fails, or scans more than `max_scan_gb` | R | It is stopped and the agent is told why. The investigation goes on. | `…test_failed_or_costly_query_is_reported_to_the_agent_and_the_run_goes_on` |
| 102 | `cloud_logs` setting | R | Only the known keys, plain names and limits in range are accepted. | `…test_settings_and_commands_are_checked` |
| 103 | Agent searches a long tool result that its CLI saved to a file | R | The audit accepts the read. Any other path outside the workspace is still a violation. | `test_gate…test_saved_tool_results_of_this_workspace_may_be_searched` |
| 104 | Investigation, automatic or by hand | R | The run is told to look back `max_window_hours` and no further, except for the incident's own subjects: Datadog back to `history_days`, cloud logs back to `cloud_logs.history_days`. `--hours N` widens all three for one run. A Logs Insights range older than the cloud history is refused. | `test_inquiry…test_subject_history_reaches_past_the_look_back_and_no_further_than_the_operator_allows` |
| 104a | Scan opens or raises an incident, with `investigate` set | R | Slack gets one message after the investigations, with what they found. In `changes` mode it gets none when every such incident came out below `investigate_severity`. A failed investigation leaves the incident announced as reported. A summary left waiting by a stopped run is posted by the next. | `test_inquiry.AfterScanTest` |
| 105 | Configuration file with comments or a trailing comma, named `config.json` or `config.jsonc` | R | Loaded. `//` inside a value is kept. Broken text is refused with its line, and so is having both files. | `test_config.CommentTest` |
| 106 | Note asks for the account's event history or threat findings | R | Each runs as one fixed lookup, in a listed region, inside the look-back limit, with no billed query. An unknown attribute, an unlisted region or a source that is not turned on is refused. | `test_inquiry.FreeSourcesTest` |
| 107 | Limits of an investigation set in the configuration | R | Run time, look-back, least severity, rounds, rows and catalogue sizes follow the settings. Values out of range are refused. | `test_inquiry…test_limits_come_from_the_settings`, `…test_medium_incident_is_left_alone_when_only_high_is_wanted` |
| 51 | Schedule install with `--agent claude` | R | The job runs `secwatch scan --agent claude`, and status shows the agent. | `test_schedule.ScheduleTest.test_install_for_claude_records_the_agent` |
| 52 | Checkpoint older than `max_window_hours` | R | Only the most recent hours are scanned. The skipped interval goes to the agent and to Slack. A schedule interval that is not shorter than the limit is refused. | `CheckpointTest.test_checkpoint_older_than_the_limit_is_skipped_and_reported`, `test_schedule.ScheduleTest.test_interval_must_be_shorter_than_the_window_limit` |
| 53 | Complete scan with only low or unverified findings | R | Slack shows one line with their count instead of the Summary. A new or escalating verified medium, any high, a heading without a severity, or an incomplete scan keeps the Summary. | `test_report.SlackPreviewTest` |
| 54 | `scan --service PATTERN` | R | Patterns go to the agent as `service_scope`. Reports and checkpoint live under `scopes/`, and the full scan's checkpoint does not move. Slack names the services. No adaptive experiment runs. | `ScopeTest` |
| 55 | Scoped report without a `## Scope` section naming every pattern | R | Not published. | `ScopeTest.test_scoped_report_must_name_its_scope` |
| 56 | `secwatch services` | R | One gated agent run lists services; the result is saved and reused until `--refresh`. A running scan blocks it. | `test_services` |
| 57 | Invalid `--service` value | R | Rejected before any agent run. | `test_config.ServicePatternTest` |

## Agent judgment (report review)

Use these scenarios when reviewing reports or changing the playbook. Each one maps to a playbook section.

| # | Scenario | Layer | Expected |
| --- | --- | --- | --- |
| A1 | Quiet healthy window | P | `complete`, one scoped sentence. |
| A2 | Zero signals, suspicious app events | P | Application and audit checks run independently. Classify by observed outcome. |
| A3 | Unexpected global zero | P, D | `unavailable`. Checkpoint stays at window start. |
| A4 | Low-volume audit feed disappears | P, D | `partial`, pinned at the first affected slice. |
| A5 | Middle slice fails after a retry | P | Later slices are still reviewed. Checkpoint pinned at the failed slice. |
| A6 | Truncated top-N groups | P | Partition until complete, or mark as incomplete. |
| A7 | Distributed failures against one target | P | Group by target and check later session use. |
| A8 | Audited unauthorized privileged mutation | P | High severity with operator escalation. |
| A9 | GraphQL authorization error inside HTTP 200 | P | Outcome is denied. Side effects verified separately. |
| A10 | Denial, then audited sensitive access | P | Both outcomes reported. Authorization is assessed independently. |
| A11 | Verified deployment burst | P | Operational context, not a finding. |
| A12 | Unresolved medium or high item with no new evidence | P | Kept as `Requires operator review` in the Watchlist. Out of Summary and Plain summary 24 hours after its last new evidence. Written once as `expired unresolved` after 7 days and then dropped. A later event on the same subject reopens it. |
| A13 | Missing production tag on a required source | P, D | The filter is kept, and the gap is recorded. Quiet activity is never inferred. |
| A14 | Proposed refinement hides suspicious traffic | P | Promotion is not proposed. |
| A15 | Sign-in, card or payment that looks like account misuse | P | Reported as medium or high only after the 7-day lookback on that account or client, a count of the accounts behind the address, and a tested ordinary explanation. Otherwise low and `unverified`. |
| A16 | Previous report's escalation condition appears to be met | P | The subject is compared by identifier first. A different account does not meet it, and severity is not raised by the condition alone. |
| A18 | New or sharply rising application error class with no deployment | P | Distinct actors and distinct argument values are counted before it is filed as operational. One actor with many values is reported as a security candidate. An actor that cannot be named leaves it a low, unverified candidate. Counts come from unsampled logs. |
| A19 | Anonymous client maps an API from several addresses | P | The finding has its five lines. Every address up to 20 and the exact agent string are in Indicators, whatever the severity, and no raw value is in the text. |
| A20 | Known indicator appears again, also on a service outside the scope | P | Its Known items line says `Seen`, `Growing` or `Unchanged` with counts and services, and the reference recurs as a finding. In a scoped scan, a full-scan item with a hit only outside the scope keeps just its line. |
| A21 | Account that was only a target is active as usual | P | Not a hit. |
| A22 | No Signals reader, spans carry AppSec data | P, D | Totals per attack type and the number blocked are in Coverage. An unblocked type concentrated on one client is a lead. |
| A23 | Request parameter names a callback or cloud metadata host | P, D | SSRF probing. Client, response status and any outbound call of the server are reported, and the domain is an indicator. |
| A24 | Site notes list standing checks | P | One Coverage line per check, ending in `OK` or `Flag`. A check that could not run is a `Flag`. |
| A17 | Scoped scan and a pattern that matches no service | P | `unavailable`, with the patterns in Coverage issue. Names are resolved from the inventory, never guessed. |
