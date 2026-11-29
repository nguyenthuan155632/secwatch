"""Command line entry point: `secwatch [scan | doctor | login | proposals [--days N]]`."""

import argparse
import os
import sys
from datetime import datetime
from pathlib import Path

from secwatch import config as settings
from secwatch import gate, proposals, scanner
from secwatch.report import UTC


def doctor(config):
    servers, tools = gate.preflight(config)
    rules = gate.permissions(servers, tools, Path.home())
    config.slack_token()
    print(f"workspace: {config.workspace}")
    print(f"datadog: ready, {len(gate.READ_TOOLS & tools)} read tools allowed, "
          f"{len(tools - gate.READ_TOOLS)} other Datadog tools denied")
    print(f"other MCP servers denied: {', '.join(sorted(servers - {gate.DATADOG})) or 'none'}")
    print(f"permission rules: {len(rules['allow'])} allow, {len(rules['deny'])} deny")
    print("slack token: readable, mode 0600")
    overrides = [name for name, path in scanner.playbook_files(config).items() if path.parent != scanner.PLAYBOOK]
    print(f"state: {config.state_dir}")
    print(f"playbook overrides: {', '.join(overrides) or 'none'}")


def login(config):
    gate.prepare_workspace(config.workspace)
    os.chdir(config.workspace)
    os.execv(str(config.agent), [str(config.agent), "mcp", "login", gate.DATADOG])


def show_proposals(config, days):
    rules = scanner.playbook_files(config)["adaptive-rules.md"]
    rows = proposals.summarize(config.reports, rules, datetime.now(UTC), days)
    print(proposals.render(rows, days))


def main(argv=None):
    parser = argparse.ArgumentParser(prog="secwatch", description=__doc__)
    parser.add_argument("command", nargs="?", default="scan", choices=("scan", "doctor", "login", "proposals"),
                        help="scan (default) runs one scheduled scan; doctor checks the Datadog gate; "
                             "login authenticates Datadog MCP for the isolated workspace; "
                             "proposals lists adaptive experiments and rules ready to promote")
    parser.add_argument("--days", type=int, default=14, help="proposals: how many days of reports to read")
    args = parser.parse_args(argv)
    if args.days < 1:
        parser.error("--days must be at least 1")
    try:
        config = settings.load()
        if args.command == "proposals":
            show_proposals(config, args.days)
        else:
            {"scan": scanner.run, "doctor": doctor, "login": login}[args.command](config)
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
