"""A local page for reading results without Slack: one static HTML file, rebuilt after every scan.

It shows what needs attention first (open incidents, their recent changes, leads, unreviewed time)
and then each recent report the way Slack would get it, with the full text one click away.

The page is a file on this machine, private to the scheduler account like the reports. It loads
nothing from the network and runs no script. Report text can echo attacker-controlled telemetry,
so every value is escaped and a content security policy forbids scripts, images and requests.
"""

import json
import re
from datetime import datetime, timedelta
from html import escape

from secwatch import store
from secwatch.report import JST, REPORT_NAME, UTC, jst_range, parse_utc, read_header, slack_summary, thread_summary

FULL_REPORTS = 24  # Reports shown with their full text. Older ones in the window show the summary only.
CSS = """
:root{--bg:#f4f6f5;--card:#fff;--ink:#17211f;--muted:#5b6966;--line:#d2dbd8;--accent:#0b6e63;
--high:#b3261e;--medium:#a05f10;--low:#5b6966;font:15px/1.55 -apple-system,"Segoe UI",system-ui,sans-serif}
@media (prefers-color-scheme:dark){:root{--bg:#0f1514;--card:#182120;--ink:#e5ecea;--muted:#9baba8;--line:#34423f;
--accent:#55c7b8;--high:#f2b8b5;--medium:#e3a85c;--low:#9baba8;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);padding:28px 20px 60px}
main{max-width:1080px;margin:0 auto;display:flex;flex-direction:column;gap:28px}
h1{font-size:24px;margin:0}h2{font-size:17px;margin:0 0 10px}p{margin:0}.muted{color:var(--muted)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile,.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:7px 14px 7px 0;border-bottom:1px solid var(--line);vertical-align:top;white-space:nowrap}
th{color:var(--muted);font-weight:600;font-size:12px}td.wrap{white-space:normal}
td.num{font-variant-numeric:tabular-nums;text-align:right}
.chip{display:inline-block;border:1px solid currentColor;border-radius:999px;padding:0 8px;font-size:12px;font-weight:600}
.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
code{font:13px ui-monospace,Menlo,monospace}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:10px 16px}
details+details{margin-top:8px}summary{cursor:pointer;font-weight:600}
summary span{font-weight:400;color:var(--muted);margin-left:8px}
.text{white-space:pre-wrap;overflow-wrap:anywhere;margin-top:10px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px/1.5 ui-monospace,Menlo,monospace;margin:10px 0 0}
details details,.card details{background:none;margin-top:10px}
"""


def rich(text):
    """Slack-style text as HTML. Escaped first, then bold, italic and code are marked up."""
    text = escape(text)
    text = re.sub(r"`([^`\n]+)`", r"<code>\1</code>", text)
    text = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<strong>\1</strong>", text)
    return re.sub(r"(?<![\w_])_([^_\n]+)_(?![\w_])", r"<em>\1</em>", text)


def _table(headers, rows, empty):
    if not rows:
        return f'<p class="muted">{escape(empty)}</p>'
    head = "".join(f"<th>{escape(name)}</th>" for name in headers)
    return f'<div class="scroll"><table><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'


def _chip(severity):
    return f'<span class="chip {escape(severity)}">{escape(severity)}</span>'


def _jst(seconds):
    return datetime.fromtimestamp(seconds, JST).strftime("%m-%d %H:%M")


def render(config, now, days=7):
    """The whole page as one HTML string."""
    since = now - timedelta(days=days)
    store.sync(config)
    incidents = store.incidents(config)
    changes = store.changes(config, since)
    leads = store.leads(config, int(since.timestamp()))
    gaps = store.gaps(config, since)
    reports = sorted((path for path in config.reports.glob("*.md") if REPORT_NAME.fullmatch(path.name)),
                     key=lambda path: path.name, reverse=True)

    sections, latest, shown = [], None, 0
    for path in reports:
        try:
            text = path.read_text(encoding="utf-8")
            start, end, through, status = read_header(text)
        except (OSError, ValueError):
            continue
        if end < since:
            break
        latest = latest or (end, status)
        body = text.split("\n---\n", 1)[1].strip()
        summary = slack_summary(body, start, end, through, status, path.name, config.services).split("\n\n", 1)
        plain = thread_summary(body)
        shown += 1
        full = (f"<details><summary>Full report</summary><pre>{escape(text)}</pre></details>"
                if shown <= FULL_REPORTS else "")
        sections.append(
            f"<details{' open' if shown == 1 else ''}><summary>{escape(jst_range(start, end))}"
            f"<span>{escape(status or 'legacy')}</span></summary>"
            f'<div class="text">{rich(summary[1] if len(summary) > 1 else "")}</div>'
            + (f'<div class="text">{rich(plain)}</div>' if plain else "") + full + "</details>")

    columns = ("Reference", "Severity", "Check", "First seen", "Last evidence", "Reports", "Verdict")
    rows = {True: [], False: []}  # Low-priority incidents are many and rarely urgent, so they start folded.
    for reference, severity, verified, state, first, evidence, count, verdict in incidents:
        rows[severity == "low"].append(
            f"<tr><td><code>{escape(reference)}</code></td><td>{_chip(severity)}</td>"
            f"<td>{'verified' if verified else 'unverified'}</td><td>{escape(store.age(first, now))}</td>"
            f"<td>{escape(store.age(evidence, now))}</td><td class=\"num\">{count}</td><td>{escape(verdict or '-')}</td></tr>")
    incident_tables = _table(columns, rows[False], "No open medium or high incident.") + (
        f"<details><summary>{len(rows[True])} low-priority</summary>{_table(columns, rows[True], '')}</details>"
        if rows[True] else "")
    change_rows = [
        f"<tr><td>{escape(parse_utc(at).astimezone(JST).strftime('%m-%d %H:%M'))}</td><td><code>{escape(reference)}</code></td>"
        f"<td>{escape(change)}</td><td>{escape(detail)}</td></tr>" for at, reference, change, detail in changes]
    lead_rows = [
        f"<tr><td>L{number}</td><td>{escape(kind)}</td><td><code>{escape(source)}</code></td><td>{_jst(first)}</td>"
        f"<td class=\"num\">{observed:g}</td><td class=\"num\">{usual:g}</td><td class=\"num\">{score:g}</td>"
        f"<td class=\"wrap\">{escape(' / '.join(json.loads(key)))}</td></tr>"
        for number, kind, source, key, first, last, observed, usual, score in leads[:50]]
    gap_rows = [f"<tr><td>{escape(jst_range(start, end))}</td><td class=\"num\">{int((end - start).total_seconds() // 60)}</td></tr>"
                for start, end in gaps]
    loud = sum(1 for row in incidents if row[1] in ("medium", "high") and row[2])
    last_scan = (f"{store.age(latest[0].strftime('%Y-%m-%dT%H:%M:%SZ'), now)} ago, {latest[1] or 'legacy'}"
                 if latest else "none yet")
    scope = f" · services {', '.join(config.services)}" if config.services else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>secwatch</title><style>{CSS}</style></head><body><main>
<header><h1>secwatch</h1><p class="muted">Built {escape(now.astimezone(JST).strftime('%Y-%m-%d %H:%M'))} JST · last {days} days{escape(scope)} · times in JST</p></header>
<div class="tiles">
<div class="tile"><b>{loud}</b>verified medium or high, open</div>
<div class="tile"><b>{len(incidents)}</b>open incidents</div>
<div class="tile"><b>{len(leads)}</b>leads</div>
<div class="tile"><b>{len(gaps)}</b>unreviewed gaps</div>
<div class="tile"><b style="font-size:17px;line-height:39px">{escape(last_scan)}</b>last scan</div>
</div>
<section><h2>Latest scan</h2>{sections[0] if sections else '<p class="muted">No report in this period.</p>'}</section>
<section class="card"><h2>Open incidents</h2>{incident_tables}
<p class="muted" style="margin-top:10px">Identifiers and history: <code>secwatch resolve REFERENCE</code>. Your verdict: <code>secwatch triage REFERENCE attack|benign|unsure</code>.</p></section>
<section class="card"><h2>Incident changes</h2>{_table(("When", "Reference", "Change", "Detail"), change_rows, "No incident changed.")}</section>
<section class="card"><h2>Leads</h2>{_table(("Id", "Kind", "Query or rule", "From", "Observed", "Usual", "Score", "Key"), lead_rows, "No leads. They appear once collection is on and has a few hours of history.")}</section>
<section class="card"><h2>Unreviewed time</h2>{_table(("Interval", "Minutes"), gap_rows, "No gap.")}
{'<p class="muted" style="margin-top:10px">Review the most recent one with <code>secwatch scan --backfill</code>. Accept old ones as not reviewed with <code>secwatch gaps --dismiss --before DATE</code>.</p>' if gaps else ''}</section>
<section><h2>Earlier scans</h2>{''.join(sections[1:]) or '<p class="muted">None in this period.</p>'}</section>
</main></body></html>
"""


def path(config):
    return config.scope_dir / "dashboard.html"


def now():
    return datetime.now(UTC)
