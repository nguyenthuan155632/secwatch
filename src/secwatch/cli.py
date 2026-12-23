"""Command line entry point.

secwatch [scan [--service PATTERN]... | doctor | login | proposals [--days N]
          | services [TEXT or PATTERN] [--refresh]
          | incidents [--all] | triage REFERENCE attack|benign|unsure [--note TEXT] | triage --suggest | triage --accept [attack|benign|unsure] | resolve REFERENCE | investigate REFERENCE [--hours N] [--no-cloud]
          | scan --backfill [--since DATE] | gaps [--days N] [--dismiss --before DATE | --restore] | leads [--days N] | eval [CASE] [--report FILE] | show [REPORT] | dashboard [--open] [--serve]
          | schedule install [--interval S] | schedule start | schedule stop | schedule status | schedule remove]
         [--agent cursor|claude] [--no-slack]
"""

import argparse
import dataclasses
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path

from secwatch import config as settings
from secwatch import gate, notify, proposals, scanner, schedule, serve, services, store
from secwatch.report import JST, UTC, UTC_FORMAT, jst_range


SCHEDULE_ACTIONS = ("install", "start", "stop", "status", "remove")
UNREVIEWED_TAIL = timedelta(hours=2)  # `gaps` names the time since the latest report once it is longer than this.


def doctor(config):
    # First, so a failing Datadog or Slack check below cannot hide a dead schedule.
    print("\n".join(schedule.describe(config, datetime.now(UTC))))
    agent = gate.backend(config)
    servers, tools = agent.preflight(config)
    team, user = notify.check(config.slack_token()) if config.slack else ("", "")
    print(f"agent: {agent.label} ({agent.binary(config)})")
    print(f"workspace: {config.workspace}")
    print(f"datadog: ready, {len(gate.READ_TOOLS & tools)} read tools allowed, "
          f"{len(tools - gate.READ_TOOLS)} other Datadog tools denied")
    print("\n".join(agent.summary(servers, tools, Path.home())))
    if config.slack:
        print(f"slack token: valid for bot `{user}` in workspace `{team}` (auth.test, nothing posted)")
        print(f"slack channel: {config.slack_channel} (invite the bot to it, or posts fail with not_in_channel)")
    else:
        print("slack: off for this command (--no-slack), token not checked")
    overrides = [name for name, path in scanner.playbook_files(config).items() if path.parent != scanner.PLAYBOOK]
    print(f"state: {config.state_dir}")
    print(f"playbook overrides: {', '.join(overrides) or 'none'}")


def login(config):
    gate.prepare_workspace(config.workspace)
    os.chdir(config.workspace)
    gate.backend(config).login(config)


def show_proposals(config, days):
    rules = scanner.playbook_files(config)["adaptive-rules.md"]
    rows = proposals.summarize(config.reports, rules, datetime.now(UTC), days)
    print(proposals.render(rows, days))


def show_incidents(config, everything):
    store.sync(config)
    rows, now = store.incidents(config, everything), datetime.now(UTC)
    known = store.indicators(config)
    if not rows:
        print("No incidents." if everything else "No open incidents (`--all` lists closed and expired ones).")
        return
    print(f"{'REFERENCE':<44} {'SEV':<6} {'CHECK':<10} {'STATE':<8} {'FIRST':>5} {'EVIDENCE':>8} {'SEEN':>4}  VERDICT")
    for reference, severity, verified, state, first, evidence, count, verdict in rows:
        print(f"{reference:<44} {severity:<6} {'verified' if verified else 'unverified':<10} {state:<8} "
              f"{store.age(first, now):>5} {store.age(evidence, now):>8} {count:>4}  {verdict or '-'}")
        if reference in known:
            print(f"    {store.brief(known[reference])}")
    print(f"\n{len(rows)} incident(s). FIRST and EVIDENCE are ages. Details: `secwatch resolve REFERENCE`.")


def triage(config, reference, verdict, note):
    store.sync(config)
    reference = store.triage(config, reference, verdict, note, datetime.now(UTC))
    print(f"Recorded `{verdict}` for {reference}." + (" The incident is closed, and stays quiet in Slack unless "
          "its severity rises." if verdict == "benign" else "") + " The next scan shows the verdict to the agent.")


def resolve(config, reference):
    store.sync(config)
    found = store.resolve(config, reference)
    severity, peak, verified, state, first, last, evidence, count = found["incident"]
    print(f"{found['reference']}: {severity} (peak {peak}), {'verified' if verified else 'unverified'}, {state}")
    print(f"first seen {first}, last seen {last}, last evidence {evidence}, in {count} report(s)")
    print("\nIndicators" + ("" if found["subjects"] else ": none recorded. Reports from before this was recorded have none."))
    for kind, value, first_report, last_report in found["subjects"]:
        print(f"  {kind:<24} {value}  ({first_report.removesuffix('.md')} to {last_report.removesuffix('.md')})")
    print("\nHistory")
    for at, change, detail, report in found["changes"]:
        print(f"  {at}  {change}" + (f" ({detail})" if detail else "") + f"  {report}")
    for at, verdict, note in found["labels"]:
        print(f"  {at}  verdict {verdict}" + (f": {note}" if note else ""))
    for at, suggested, sources, note in found["investigations"][-1:]:
        print(f"\nInvestigation of {at} (suggests {suggested}; sources: {sources})\n\n{note.strip()}")


def moment(text):
    """A date, or a date and time, in JST. Returns UTC."""
    for form in ("%Y-%m-%d", "%Y-%m-%dT%H:%M", "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(text, form).replace(tzinfo=JST).astimezone(UTC)
        except ValueError:
            pass
    raise argparse.ArgumentTypeError(f"`{text}` is not a JST date such as 2026-11-28 or 2026-11-28T14:30")


def show_gaps(config, days, dismiss=False, before=None, restore=False):
    store.sync(config)
    now = datetime.now(UTC)
    if restore:
        print(f"{store.restore(config)} dismissed interval(s) restored.\n")
    if dismiss:
        accepted = store.dismiss(config, before, now)
        for start, end in accepted:
            print(f"dismissed  {jst_range(start, end)}  ({int((end - start).total_seconds() // 60)} min)")
        print(f"{len(accepted)} interval(s) dismissed. They were not reviewed; `secwatch gaps --restore` lists them again.\n")
    gaps, hidden = store.gaps(config, now - timedelta(days=days)), len(store.dismissed(config))
    note = f" {hidden} dismissed interval(s) are not listed." if hidden else ""
    last = store.reached(config)
    # A gap lies between two reports. The time after the latest one is in none, so a stopped scanner would show as no gap.
    tail = (f"\nNothing has been reviewed since {last.astimezone(JST):%Y-%m-%d %H:%M} JST "
            f"({store.age(last.strftime(UTC_FORMAT), now)} ago). The next scan reviews the last "
            f"{config.max_window // 3600} h of that time; the rest then becomes a gap."
            if last and now - last > UNREVIEWED_TAIL else "")
    if not gaps:
        print(f"No unreviewed gap between reports in the last {days} days.{note}{tail}")
        return
    for start, end in gaps:
        print(f"{jst_range(start, end)}  ({int((end - start).total_seconds() // 60)} min)")
    print(f"\n{len(gaps)} gap(s).{note} `secwatch scan --backfill` reviews the most recent one of the last "
          f"{scanner.BACKFILL_DAYS} days first, up to `max_window_hours` at a time; `--since DATE` sets how far back.\n"
          "`secwatch gaps --dismiss --before DATE` accepts older ones as not reviewed." + tail)


def show_leads(config, days):
    now = datetime.now(UTC)
    rows = store.leads(config, int((now - timedelta(days=days)).timestamp()))
    if not rows:
        print(f"No leads in the last {days} days." + ("" if config.collect else
              " Collection is off: set \"collect\": true in the config to start building baselines."))
        return
    print(f"{'ID':<7} {'KIND':<10} {'QUERY OR RULE':<26} {'FROM (JST)':<17} {'MIN':>4} {'OBSERVED':>9} {'USUAL':>8} {'SCORE':>7}  KEY")
    for number, kind, source, key, first, last, observed, usual, score in rows:
        start = datetime.fromtimestamp(first, JST)
        print(f"L{number:<6} {kind:<10} {source:<26} {start:%m-%d %H:%M}       {(last - first) // 60 + 5:>4} "
              f"{observed:>9g} {usual:>8g} {score:>7g}  {' / '.join(json.loads(key))}")


def manage_schedule(config, action, interval):
    if action == "install":
        path, command = schedule.install(config, interval)
        print(f"Installed {path}: runs `{command} scan` with {gate.backend(config).label} every {interval} s"
              f"{'' if config.slack else ', without Slack'}, logs to {schedule.log_path()}")
    elif action == "start":
        started = schedule.start()
        print("Started: the next scan runs after one interval (`secwatch scan` to scan now)" if started
              else "Already running")
    elif action == "stop":
        path = schedule.stop()
        print(f"Stopped and disabled {path.name}; it stays stopped across logins until `secwatch schedule start`")
    elif action == "status":
        info = schedule.status()
        if not info["installed"]:
            print("Not installed (`secwatch schedule install`)")
            return
        print(f"plist: {info['plist']}, every {info['interval']} s, agent {info['agent']}"
              + ("" if info.get("slack", True) else ", Slack off (--no-slack)"))
        print(f"launchd: {'loaded' if info['loaded'] else 'not loaded'}, "
              f"{'enabled' if info['enabled'] else 'disabled (stopped)'}")
        if info["loaded"]:
            print(f"job: {info['state']}" + (f", pid {info['pid']}" if info["pid"] else "")
                  + f", last exit code {info['last_exit']}")
        print(f"log: {schedule.log_path()}")
    else:
        path = schedule.remove()
        print(f"Removed {path}" if path else "No schedule installed")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="secwatch", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", nargs="?", default="scan",
                        choices=("scan", "doctor", "login", "proposals", "services", "incidents", "triage", "investigate",
                                 "resolve", "gaps", "leads", "eval", "show", "dashboard", "schedule"),
                        help="scan (default) runs one scan; doctor checks the schedule, the Datadog gate and the Slack token; "
                             "login authenticates Datadog MCP for the isolated workspace; "
                             "proposals lists adaptive experiments and rules ready to promote; "
                             "services lists production service names, filtered by an optional text or pattern; "
                             "incidents lists what the scans found, one line per incident; "
                             "triage records your verdict on one; resolve shows its identifiers and history; "
                             "gaps lists time no scan reviewed; leads lists what the baselines and rules flagged; "
                             "eval runs your regression cases against the agent; "
                             "show prints the latest result in the terminal, as Slack would get it; "
                             "dashboard rebuilds the local results page; "
                             "schedule installs, starts, stops, shows or removes the launchd job")
    parser.add_argument("action", nargs="?",
                        help="schedule: install, start, stop, status or remove. services: text or pattern to match. "
                             "triage, resolve: the incident reference, or a unique part of it. eval: one case name. "
                             "show: part of a report name, such as 2026-11-28 or 2026-11-28T2206")
    parser.add_argument("--open", action="store_true", dest="open_page",
                        help="dashboard: open the page in the default browser")
    parser.add_argument("--serve", action="store_true",
                        help="dashboard: serve the page on this machine with buttons to triage incidents, until Ctrl-C")
    parser.add_argument("--suggest", action="store_true",
                        help="triage: let the agent suggest a verdict for open incidents nobody has decided")
    parser.add_argument("--accept", nargs="?", const="all", choices=("all", *store.VERDICTS), metavar="VERDICT",
                        help="triage: turn suggested verdicts into verdicts: all, or only `attack`, `benign` or `unsure`")
    parser.add_argument("--hours", type=int, metavar="N",
                        help="investigate: look back N hours, 1 to 168, instead of `max_window_hours`")
    parser.add_argument("--no-cloud", action="store_false", dest="cloud",
                        help="investigate: use Datadog only, even when `cloud_logs` is configured")
    parser.add_argument("--no-slack", action="store_false", dest="slack",
                        help="scan, investigate, doctor, schedule install: post nothing to Slack, not even failures. "
                             "Read results with `secwatch show`")
    parser.add_argument("--backfill", action="store_true",
                        help="scan: review the most recent gap an earlier scan left, without moving the checkpoint")
    parser.add_argument("--since", type=moment, metavar="DATE",
                        help="scan --backfill: backfill only gaps after this JST date or time (default: 7 days back)")
    parser.add_argument("--dismiss", action="store_true",
                        help="gaps: accept the gaps before --before as not reviewed, so they are no longer listed")
    parser.add_argument("--before", type=moment, metavar="DATE", help="gaps --dismiss: the JST date or time to dismiss up to")
    parser.add_argument("--restore", action="store_true", help="gaps: list every dismissed gap again")
    parser.add_argument("--report", metavar="FILE", help="eval: judge this report file and run no agent")
    parser.add_argument("verdict", nargs="?", choices=store.VERDICTS, help="triage: your verdict on the incident")
    parser.add_argument("--note", default="", help="triage: one line on why, shown to the agent in later scans")
    parser.add_argument("--all", action="store_true", dest="everything",
                        help="incidents: include closed and expired incidents")
    parser.add_argument("--service", action="append", default=[], metavar="PATTERN",
                        help="scan: review only matching services, for example `storefront*`. Repeat for more. "
                             "A scoped scan keeps its own reports and checkpoint")
    parser.add_argument("--refresh", action="store_true",
                        help="services: ask Datadog again instead of using the saved list")
    parser.add_argument("--days", type=int, default=14,
                        help="proposals, gaps, leads: how many days to look back (default 14)")
    parser.add_argument("--interval", type=int, default=schedule.DEFAULT_INTERVAL,
                        help="schedule install: seconds between scans (default 3600)")
    parser.add_argument("--agent", choices=sorted(gate.AGENTS), default="cursor",
                        help="scan, doctor, login, schedule install: which agent CLI to use (default cursor)")
    args = parser.parse_args(argv)
    if args.days < 1:
        parser.error("--days must be at least 1")
    if args.command == "schedule" and args.action not in SCHEDULE_ACTIONS:
        parser.error("use `schedule install|start|stop|status|remove`")
    if (args.suggest or args.accept) and args.command != "triage":
        parser.error("--suggest and --accept apply only to triage")
    if args.serve and args.command != "dashboard":
        parser.error("--serve applies only to dashboard")
    bulk = args.suggest or args.accept
    if bulk and (args.suggest and args.accept or args.verdict or args.note or args.action):
        parser.error("use `triage --suggest`, or `triage --accept [attack|benign|unsure]`")
    if args.hours is not None and (args.command != "investigate" or not 1 <= args.hours <= 168):
        parser.error("--hours applies only to investigate and must be between 1 and 168")
    if not args.cloud and args.command != "investigate":
        parser.error("--no-cloud applies only to investigate")
    if args.command in ("triage", "resolve", "investigate") and not args.action and not bulk:
        parser.error(f"`{args.command}` needs an incident reference (see `secwatch incidents`)")
    if (args.command == "triage" and not bulk) != (args.verdict is not None):
        parser.error("use `triage REFERENCE attack|benign|unsure`")
    if args.note and args.command != "triage":
        parser.error("--note applies only to triage")
    if args.everything and args.command != "incidents":
        parser.error("--all applies only to incidents")
    if args.backfill and (args.command != "scan" or args.service):
        parser.error("--backfill applies only to a scan of everything")
    if args.since and not args.backfill:
        parser.error("--since applies only to scan --backfill")
    if (args.dismiss or args.restore) and args.command != "gaps":
        parser.error("--dismiss and --restore apply only to gaps")
    if args.dismiss != bool(args.before):
        parser.error("--dismiss and --before DATE go together")
    if args.report and args.command != "eval":
        parser.error("--report applies only to eval")
    if args.open_page and args.command != "dashboard":
        parser.error("--open applies only to dashboard")
    if not args.slack and args.command not in ("scan", "investigate", "doctor", "schedule"):
        parser.error("--no-slack applies only to scan, investigate, doctor and schedule install")
    if args.command not in ("schedule", "services", "triage", "resolve", "investigate", "eval", "show") and args.action is not None:
        parser.error(f"`{args.command}` takes no argument `{args.action}`")
    if args.service and args.command not in ("scan", "show", "dashboard"):
        parser.error("--service applies only to scan, show and dashboard")
    if args.refresh and args.command != "services":
        parser.error("--refresh applies only to services")
    try:
        config = dataclasses.replace(settings.load(), agent_kind=args.agent, slack=args.slack, backfill_since=args.since,
                                     services=settings.service_patterns(args.service))
        if args.command == "incidents" or args.command == "scan" and args.service:
            warning = schedule.stale_warning(config, datetime.now(UTC))
            if warning:
                print(warning, file=sys.stderr)
        if args.command == "proposals":
            show_proposals(config, args.days)
        elif args.command == "services":
            services.show(config, args.action, args.refresh)
        elif args.command == "schedule":
            manage_schedule(config, args.action, args.interval)
        elif args.command == "dashboard" and args.serve:
            serve.run(config, args.open_page)
        elif args.command == "dashboard":
            page = scanner.build_dashboard(config)
            print(page)
            if args.open_page:
                subprocess.run(["open", str(page)], check=True)
        elif args.command == "show":
            scanner.show(config, args.action)
        elif args.command == "gaps":
            show_gaps(config, args.days, args.dismiss, args.before, args.restore)
        elif args.command == "leads":
            show_leads(config, args.days)
        elif args.command == "eval":
            if scanner.run_evals(config, args.action, args.report):
                sys.exit(1)
        elif args.command == "scan":
            scanner.run(config, args.backfill)
        elif args.command == "investigate":
            scanner.run(config, investigating=args.action, cloud=args.cloud, hours=args.hours)
        elif args.command == "incidents":
            show_incidents(config, args.everything)
        elif args.command == "triage" and args.suggest:
            scanner.run(config, suggesting=True)
        elif args.command == "triage" and args.accept:
            accepted = store.accept(config, datetime.now(UTC), verdict=None if args.accept == "all" else args.accept)
            for reference, verdict, reason in accepted:
                print(f"{verdict:<7} {reference}")
            print(f"{len(accepted)} suggestion(s) accepted." + ("" if accepted else " Run `secwatch triage --suggest` to get some."))
        elif args.command == "triage":
            triage(config, args.action, args.verdict, args.note)
        elif args.command == "resolve":
            resolve(config, args.action)
        else:
            {"doctor": doctor, "login": login}[args.command](config)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError, sqlite3.Error) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
