"""Command line entry point.

secwatch [scan [--service PATTERN]... | doctor | login | proposals [--days N]
          | services [TEXT or PATTERN] [--refresh]
          | schedule install [--interval S] | schedule start | schedule stop | schedule status | schedule remove]
         [--agent cursor|claude]
"""

import argparse
import dataclasses
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path

from secwatch import config as settings
from secwatch import gate, notify, proposals, scanner, schedule, services
from secwatch.report import UTC


SCHEDULE_ACTIONS = ("install", "start", "stop", "status", "remove")


def doctor(config):
    agent = gate.backend(config)
    servers, tools = agent.preflight(config)
    team, user = notify.check(config.slack_token())
    print(f"agent: {agent.label} ({agent.binary(config)})")
    print(f"workspace: {config.workspace}")
    print(f"datadog: ready, {len(gate.READ_TOOLS & tools)} read tools allowed, "
          f"{len(tools - gate.READ_TOOLS)} other Datadog tools denied")
    print("\n".join(agent.summary(servers, tools, Path.home())))
    print(f"slack token: valid for bot `{user}` in workspace `{team}` (auth.test, nothing posted)")
    print(f"slack channel: {config.slack_channel} (invite the bot to it, or posts fail with not_in_channel)")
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


def manage_schedule(config, action, interval):
    if action == "install":
        path, command = schedule.install(config, interval)
        print(f"Installed {path}: runs `{command} scan` with {gate.backend(config).label} every {interval} s, "
              f"logs to {schedule.log_path()}")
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
        print(f"plist: {info['plist']}, every {info['interval']} s, agent {info['agent']}")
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
                        choices=("scan", "doctor", "login", "proposals", "services", "schedule"),
                        help="scan (default) runs one scan; doctor checks the Datadog gate and the Slack token; "
                             "login authenticates Datadog MCP for the isolated workspace; "
                             "proposals lists adaptive experiments and rules ready to promote; "
                             "services lists production service names, filtered by an optional text or pattern; "
                             "schedule installs, starts, stops, shows or removes the launchd job")
    parser.add_argument("action", nargs="?",
                        help="schedule: install, start, stop, status or remove. services: text or pattern to match")
    parser.add_argument("--service", action="append", default=[], metavar="PATTERN",
                        help="scan: review only matching services, for example `storefront*`. Repeat for more. "
                             "A scoped scan keeps its own reports and checkpoint")
    parser.add_argument("--refresh", action="store_true",
                        help="services: ask Datadog again instead of using the saved list")
    parser.add_argument("--days", type=int, default=14, help="proposals: how many days of reports to read")
    parser.add_argument("--interval", type=int, default=schedule.DEFAULT_INTERVAL,
                        help="schedule install: seconds between scans (default 3600)")
    parser.add_argument("--agent", choices=sorted(gate.AGENTS), default="cursor",
                        help="scan, doctor, login, schedule install: which agent CLI to use (default cursor)")
    args = parser.parse_args(argv)
    if args.days < 1:
        parser.error("--days must be at least 1")
    if args.command == "schedule" and args.action not in SCHEDULE_ACTIONS:
        parser.error("use `schedule install|start|stop|status|remove`")
    if args.command not in ("schedule", "services") and args.action is not None:
        parser.error(f"`{args.command}` takes no argument `{args.action}`")
    if args.service and args.command != "scan":
        parser.error("--service applies only to scan")
    if args.refresh and args.command != "services":
        parser.error("--refresh applies only to services")
    try:
        config = dataclasses.replace(settings.load(), agent_kind=args.agent,
                                     services=settings.service_patterns(args.service))
        if args.command == "proposals":
            show_proposals(config, args.days)
        elif args.command == "services":
            services.show(config, args.action, args.refresh)
        elif args.command == "schedule":
            manage_schedule(config, args.action, args.interval)
        else:
            {"scan": scanner.run, "doctor": doctor, "login": login}[args.command](config)
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
