"""A local page for reading results without Slack: one static HTML file, rebuilt after every scan.

The top says how the latest scan went. Below it: the counts that need attention, today's coverage,
the open incidents, what the latest scan asks of other teams, and every scan of the period with its
full report.

The page is a file on this machine, private to the scheduler account like the reports. It loads
nothing from the network and runs no script: the incident tabs and the folded reports are plain
HTML and CSS. Report text can echo attacker-controlled telemetry, so every value is escaped and a
content security policy forbids scripts, images, fonts and requests.
"""

import json
import re
from collections import Counter
from datetime import datetime, timedelta
from html import escape

from secwatch import store
from secwatch.report import JST, REPORT_NAME, UTC, parse_utc, read_header, slack_summary, thread_summary

FULL_REPORTS = 24  # Reports shown with their full text. Older ones in the period show the summary only.
DAY = 86400
CSS = """
body{margin:0;background:#0A0E13;color:#E6ECF2;font-family:Inter,system-ui,-apple-system,"Segoe UI",sans-serif;
font-size:14px;line-height:1.5;color-scheme:dark}
*{box-sizing:border-box}
a{color:#5EEAD4;text-decoration:none}a:hover{color:#99F6E4}
code{font-family:'JetBrains Mono',ui-monospace,Menlo,monospace;font-size:12.5px}
h1,h2,.display{font-family:'Space Grotesk',Inter,system-ui,sans-serif}
h2{margin:0;font-size:16px;font-weight:600}h2.big{font-size:18px}
.page{min-height:100vh;padding:28px 32px 64px}
.wrap{max-width:1360px;margin:0 auto;display:flex;flex-direction:column;gap:20px}
.row{display:flex;flex-wrap:wrap;gap:20px}.col{display:flex;flex-direction:column;gap:20px;min-width:0}
.card{background:#10161D;border:1px solid #1E2731;border-radius:16px;min-width:0}
.pad{padding:22px 24px}
.sub{font-size:12.5px;color:#8D9AAB}.soft{color:#AEB9C6}
.eyebrow{font-size:11px;font-weight:600;letter-spacing:.08em;text-transform:uppercase;color:#8D9AAB}
.between{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:12px}
.brand{display:flex;align-items:center;gap:14px}
.logo{width:40px;height:40px;border-radius:12px;background:#5EEAD4;display:flex;align-items:center;justify-content:center;color:#06201C}
.name{font-weight:700;font-size:20px;letter-spacing:-.01em;display:block}
.status{display:flex;align-items:center;gap:10px;height:40px;padding:0 14px;border-radius:10px;background:#10161D;
border:1px solid #1E2731;font-size:13px}
.live{width:8px;height:8px;border-radius:50%;background:#5EEAD4;box-shadow:0 0 0 4px rgba(94,234,212,.15)}
.live.warn{background:#F2B24C;box-shadow:0 0 0 4px rgba(242,178,76,.15)}
.hero{flex:999 1 560px;padding:28px 32px;display:flex;flex-direction:column;gap:20px}
.hero h1{margin:0;font-weight:600;font-size:40px;line-height:1.1;letter-spacing:-.02em;max-width:720px}
.hero p{margin:0;font-size:15px;max-width:680px}
.badge{display:inline-flex;align-items:center;gap:6px;height:26px;padding:0 10px;border-radius:999px;font-size:12px;font-weight:600;
background:rgba(94,234,212,.12);color:#5EEAD4}
.badge.warn{background:rgba(242,178,76,.13);color:#F2B24C}.badge.bad{background:rgba(255,122,122,.14);color:#FF8A8A}
.facts{display:flex;flex-wrap:wrap;gap:12px;margin-top:4px}
.fact{flex:1 1 150px;padding:14px 16px;border-radius:12px;background:#0C1117;border:1px solid #1A222C}
.fact b{display:block;font-family:'Space Grotesk',Inter,sans-serif;font-size:24px;font-weight:600;margin-top:4px}
.kpis{flex:1 1 420px;min-width:0;display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px}
.kpi{padding:22px;display:flex;flex-direction:column;justify-content:space-between;gap:14px}
.kpi b{display:block;font-family:'Space Grotesk',Inter,sans-serif;font-size:48px;font-weight:600;line-height:1}
.kpi .sub{margin-top:8px}
.meter{display:flex;gap:3px;height:6px}.meter span{border-radius:3px;min-width:6px}
.amber{color:#F2B24C}.dim{color:#5B6878}
.legend{display:flex;flex-wrap:wrap;gap:18px;font-size:12.5px;color:#AEB9C6}
.legend span{display:inline-flex;align-items:center;gap:8px}.legend i{width:14px;height:10px;border-radius:3px;display:block}
.track{display:flex;height:36px;border-radius:8px;overflow:hidden;background:#151C24;gap:2px}
.seg{height:100%;display:block}.seg.ok{background:#5EEAD4}.seg.none{background:transparent}
.seg.gap{background:repeating-linear-gradient(135deg,rgba(242,178,76,.55) 0 4px,rgba(242,178,76,.18) 4px 8px)}
.gaplabel{position:absolute;top:0;font-size:11.5px;color:#F2B24C;font-variant-numeric:tabular-nums;white-space:nowrap}
.now{position:absolute;top:16px;bottom:18px;width:2px;background:#E6ECF2;border-radius:1px}
.hours{display:flex;justify-content:space-between;margin-top:8px;font-size:11.5px;color:#8D9AAB;font-family:'JetBrains Mono',ui-monospace,monospace}
.chip{display:inline-flex;align-items:center;height:22px;padding:0 9px;border-radius:999px;font-size:12px;font-weight:600;
background:rgba(141,154,171,.13);color:#AEB9C6}
.chip.high{background:rgba(255,122,122,.14);color:#FF8A8A}.chip.medium{background:rgba(242,178,76,.13);color:#F2B24C}
.dot{width:8px;height:8px;border-radius:50%;flex:none;background:#5B6878}
.dot.high{background:#FF7A7A;box-shadow:0 0 0 4px rgba(255,122,122,.15)}.dot.medium{background:#F2B24C}
.chk{display:inline-flex;align-items:center;gap:5px;font-size:12.5px;color:#8D9AAB}.chk.ok{color:#5EEAD4;font-weight:500}
.refcell{display:flex;align-items:center;gap:12px}.refcell code{color:#E6ECF2;font-size:12px}
.repcell{display:flex;align-items:center;justify-content:flex-end;gap:10px}
.repbar{width:56px;height:4px;border-radius:2px;background:#1E2731;overflow:hidden;display:block}
.repbar span{display:block;height:100%;background:#5EEAD4;border-radius:2px}
.scroll{overflow-x:auto}
.t{width:100%;border-collapse:separate;border-spacing:0;font-size:13.5px}
.t th{text-align:left;font-size:11px;font-weight:600;letter-spacing:.06em;text-transform:uppercase;color:#8D9AAB;padding:12px;
border-bottom:1px solid #1E2731;white-space:nowrap}
.t td{padding:12px;border-bottom:1px solid #18202A;white-space:nowrap;vertical-align:middle}
.t td.num,.t th.num{text-align:right;font-variant-numeric:tabular-nums}.t td.wrap{white-space:normal}
.t tbody tr:last-child td{border-bottom:none}.t tbody tr:hover td{background:#131B23}
.t th:first-child,.t td:first-child{padding-left:24px}
.tabr{position:absolute;opacity:0;pointer-events:none}
.tabs{display:flex;gap:6px;padding:4px;border-radius:10px;background:#0C1117;border:1px solid #1A222C;font-size:12.5px}
.tabs label{padding:6px 12px;border-radius:7px;color:#8D9AAB;cursor:pointer}
#tab-main:checked~.head label[for=tab-main],#tab-low:checked~.head label[for=tab-low]{background:#1C2530;color:#E6ECF2;font-weight:600}
#tab-main:focus-visible~.head label[for=tab-main],#tab-low:focus-visible~.head label[for=tab-low]{outline:2px solid #5EEAD4}
.pane{display:none}#tab-main:checked~.pane.main,#tab-low:checked~.pane.low{display:block}
.foot{margin:0;padding:14px 24px 12px;border-top:1px solid #18202A;font-size:12.5px;color:#8D9AAB}.foot code,.sub code{color:#C4CED9}
.empty{padding:8px 24px 20px;color:#8D9AAB;font-size:13px}
.issue{display:flex;gap:12px;padding:14px 0;border-bottom:1px solid #18202A}.issue:last-child{border-bottom:none}
.issue-ic{width:32px;height:32px;border-radius:9px;background:#18202A;display:flex;align-items:center;justify-content:center;flex:none;color:#F2B24C}
.issue b{font-weight:600;font-size:13.5px;display:block}.issue span{font-size:12.5px;color:#8D9AAB;display:block;margin-top:2px}
.notes{margin:0;padding-left:18px;font-size:13px;color:#AEB9C6;display:flex;flex-direction:column;gap:6px}
.prose{margin:0;font-size:13px;color:#AEB9C6}.prose+.prose{margin-top:10px}.prose strong{color:#E6ECF2;font-weight:600}
.feed,.scans{list-style:none;margin:0;padding:0}
.feed li{display:flex;align-items:flex-start;gap:12px;padding:10px 0;border-bottom:1px solid #18202A}.feed li:last-child{border-bottom:none}
.feed time{font-family:'JetBrains Mono',ui-monospace,monospace;font-size:12px;color:#8D9AAB;width:44px;flex:none;padding-top:1px}
.feed i{width:7px;height:7px;border-radius:50%;margin-top:6px;flex:none;background:#5B6878}
.feed i.medium{background:#F2B24C}.feed i.high{background:#FF7A7A}
.feed div{flex:1;display:flex;flex-direction:column;gap:2px;min-width:0}
.feed code{color:#E6ECF2;font-size:12px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bars{display:flex;align-items:flex-end;gap:10px;height:160px}
.vbar{flex:1;display:flex;flex-direction:column;align-items:center;justify-content:flex-end;gap:6px;height:100%}
.vbar i{width:100%;max-width:26px;border-radius:6px 6px 2px 2px;background:#22303D;display:block}
.vbar span{font-size:11.5px;color:#8D9AAB;font-variant-numeric:tabular-nums;white-space:nowrap}
.vbar.today i{background:#5EEAD4}.vbar.today span:first-child{color:#5EEAD4;font-weight:600}
.hbar{display:flex;align-items:center;gap:12px;font-size:13px}
.hbar span:first-child{width:84px;color:#C4CED9;flex:none;overflow:hidden;text-overflow:ellipsis}
.hbar em{flex:1;height:8px;background:#18202A;border-radius:4px;overflow:hidden;display:block}
.hbar em i{display:block;height:100%;background:#7C8CA0;border-radius:4px}.hbar em i.muted{background:#3A4756}
.hbar span:last-child{width:28px;text-align:right;font-variant-numeric:tabular-nums;flex:none}
.gaprow{display:flex;align-items:center;gap:12px;padding:12px 14px;border-radius:10px;background:#0C1117;border:1px solid #1A222C;
font-size:13px;font-variant-numeric:tabular-nums}
.gaprow b{font-family:'Space Grotesk',Inter,sans-serif;font-weight:600;color:#C4CED9;margin-left:auto}
.gaprow.first{background:rgba(242,178,76,.08);border-color:rgba(242,178,76,.22)}.gaprow.first b{color:#F2B24C}
.scans li{display:flex;align-items:center;gap:12px;padding:9px 0;border-bottom:1px solid #18202A;font-size:13px;font-variant-numeric:tabular-nums}
.scans li:last-child{border-bottom:none}.scans li span:first-child{color:#8D9AAB;width:44px}.scans li span:nth-child(2){flex:1}
.pill{font-size:11.5px;font-weight:600;padding:3px 9px;border-radius:999px;background:rgba(94,234,212,.1);color:#5EEAD4}
.pill.warn{background:rgba(242,178,76,.13);color:#F2B24C}
details.scan{border-bottom:1px solid #18202A;padding:0 24px}details.scan:last-child{border-bottom:none}
details.scan>summary{display:flex;align-items:center;gap:12px;padding:12px 0;cursor:pointer;font-size:13.5px;
font-variant-numeric:tabular-nums;list-style:none}
details.scan>summary::-webkit-details-marker{display:none}
details.scan>summary::before{content:"+";color:#8D9AAB;width:12px;font-family:'JetBrains Mono',ui-monospace,monospace}
details.scan[open]>summary::before{content:"-"}
details.scan>summary span:first-of-type{flex:1}
.text{white-space:pre-wrap;overflow-wrap:anywhere;font-size:13.5px;color:#C4CED9;padding:4px 0 16px 24px;max-width:900px}
.text strong{color:#E6ECF2}
details.full{margin:0 0 16px 24px}details.full summary{cursor:pointer;font-size:12.5px;color:#5EEAD4}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:12.5px/1.55 'JetBrains Mono',ui-monospace,Menlo,monospace;color:#AEB9C6;
margin:12px 0 0;padding:16px;border-radius:10px;background:#0C1117;border:1px solid #1A222C}
:target{scroll-margin-top:20px}
.sug{font-size:12.5px;color:#F2B24C;border-bottom:1px dotted #F2B24C;cursor:help}
tr.why td{padding:0 12px 12px 44px;font-size:12.5px;color:#8D9AAB;white-space:normal;border-bottom:1px solid #18202A}
.t tr:has(+tr.why) td{border-bottom:none}
tr.why summary{cursor:pointer;overflow-wrap:anywhere}tr.why code{overflow-wrap:anywhere}
.act{display:flex;gap:6px;margin:0}.sidecards>.card{flex:1 1 340px}
.act button{height:26px;padding:0 10px;border-radius:7px;border:1px solid #26313D;background:#141B23;color:#C4CED9;
font:600 12px Inter,system-ui,sans-serif;cursor:pointer}
.act button:hover{border-color:#5EEAD4;color:#E6ECF2}.act button.on{background:#1C2530;color:#E6ECF2;border-color:#3A4756}
.act button.go{background:#5EEAD4;border-color:#5EEAD4;color:#06201C}
.banner{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;margin:0 24px 16px;padding:12px 14px;
border-radius:10px;background:rgba(242,178,76,.08);border:1px solid rgba(242,178,76,.22);font-size:13px}
"""
SHIELD = ('<svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
          'stroke-linejoin="round" aria-hidden="true"><path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3z"></path>'
          '<circle cx="12" cy="11.5" r="2.5"></circle></svg>')
CHECK = ('<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" '
         'stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"></path></svg>')
ALERT = ('<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" '
         'stroke-linejoin="round" aria-hidden="true"><path d="M12 4 3 19h18L12 4z"></path><path d="M12 10v4"></path>'
         '<path d="M12 17h.01"></path></svg>')


def inline(text):
    """One line of report Markdown as HTML. Escaped first, then code, bold and italic are marked up."""
    text = escape(text)
    text = re.sub(r"`([^`\n]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*\n]+)\*\*", r"<strong>\1</strong>", text)
    return re.sub(r"(?<![\w_])_([^_\n]+)_(?![\w_])", r"<em>\1</em>", text)


def rich(text):
    """Slack-style text as HTML. Escaped first, then bold, italic and code are marked up."""
    text = escape(text)
    text = re.sub(r"`([^`\n]+)`", r"<code>\1</code>", text)
    text = re.sub(r"(?<![\w*])\*([^*\n]+)\*(?![\w*])", r"<strong>\1</strong>", text)
    return re.sub(r"(?<![\w_])_([^_\n]+)_(?![\w_])", r"<em>\1</em>", text)


def plain_summary(body):
    """The Plain summary as (headline, note line, {section title: lines}). Empty values when the report has none."""
    section = re.search(r"^## Plain summary[ \t]*\n(.*?)(?=^## |\Z)", body, re.M | re.S)
    head, parts, current = [], {}, None
    for line in (line.strip() for line in (section[1] if section else "").splitlines()):
        title = re.fullmatch(r"\*\*([^*]+)\*\*", line)
        if title and head:
            current = parts.setdefault(title[1].strip(" :"), [])
        elif line:
            (head if current is None else current).append(line)
    headline = re.sub(r"^\*\*(.*)\*\*$", r"\1", head[0]) if head else ""
    note = next((line.strip("_") for line in head[1:] if line.startswith("_")), "")
    return headline, note, parts


def _part(parts, start):
    return next((lines for title, lines in parts.items() if title.lower().startswith(start)), [])


def _bullets(lines):
    return [line[2:] for line in lines if line.startswith("- ")] or ([" ".join(lines)] if lines else [])


def _facts(lines):
    """Split the "everything else" paragraph at its area labels: `Logins: 337 accepted.` becomes one tile."""
    text = " ".join(lines)
    pieces = re.split(r"(?:^|(?<=[.!?])\s+)([A-Z][A-Za-z]+(?: [a-z]+){0,2}):\s+", text)
    return [(pieces[index], pieces[index + 1].strip()) for index in range(1, len(pieces) - 1, 2)], text


def _caption(text):
    """The first sentence of a tile's text, without the number the tile already shows large."""
    sentence = re.split(r"(?<=[.!?])\s", text, maxsplit=1)[0]
    return re.sub(r"^\d[\d,.]*\s+", "", sentence)


def _clock(moment, now):
    moment = moment.astimezone(JST)
    return moment.strftime("%H:%M") if moment.date() == now.astimezone(JST).date() else moment.strftime("%m/%d %H:%M")


def _span(start, end, now):
    same = start.astimezone(JST).date() == end.astimezone(JST).date()
    return f"{_clock(start, now)} – {end.astimezone(JST):%H:%M}" if same else f"{_clock(start, now)} – {_clock(end, now)}"


def _minutes(start, end):
    return int((end - start).total_seconds() // 60)


def _table(headers, rows):
    head = "".join(f'<th scope="col"{" class=num" if name in NUMERIC else ""}>{escape(name)}</th>' for name in headers)
    return f'<div class="scroll"><table class="t"><thead><tr>{head}</tr></thead><tbody>{"".join(rows)}</tbody></table></div>'


NUMERIC = {"First seen", "Last evidence", "Reports", "Observed", "Usual", "Score"}


def _verdict(reference, verdict, suggested, actions):
    """The verdict cell: the operator's verdict, or a suggestion with its reason, and the buttons when served."""
    suggestion = suggested.get(reference) if not verdict else None
    cell = (f'<span class="sub">{escape(verdict.capitalize())}</span>' if verdict else
            f'<span class="sug" title="{escape(suggestion[1])}">{escape(suggestion[0].capitalize())}?</span>' if suggestion
            else '<span class="sub">Untriaged</span>')
    if not actions:
        return f"<td>{cell}</td>"
    buttons = "".join(f'<button name="verdict" value="{name}"{" class=on" if name == verdict else ""}>{name.capitalize()}</button>'
                      for name in store.VERDICTS)
    accept = (f'<button class="go" formaction="{actions}/accept" title="{escape(suggestion[1])}">Accept</button>'
              if suggestion else "")
    return (f'<td>{cell}</td><td><form class="act" method="post" action="{actions}/triage">'
            f'<input type="hidden" name="reference" value="{escape(reference)}">{accept}{buttons}</form></td>')


def _incident_rows(incidents, now, suggested, actions, looked=None, known=None):
    most, looked, known = max((row[6] for row in incidents), default=1), looked or {}, known or {}
    return [
        f'<tr><td><div class="refcell"><span class="dot {escape(severity)}"></span><code>{escape(reference)}</code></div></td>'
        f'<td><span class="chip {escape(severity)}">{escape(severity.capitalize())}</span></td>'
        f'<td><span class="chk{" ok" if verified else ""}">{CHECK + "Verified" if verified else "Unverified"}</span></td>'
        f'<td class="num">{escape(store.age(first, now))}</td><td class="num">{escape(store.age(evidence, now))}</td>'
        f'<td class="num"><div class="repcell"><span class="repbar"><span style="width:{max(4, round(100 * count / most))}%">'
        f'</span></span><span>{count}</span></div></td>'
        f'{_verdict(reference, verdict, suggested, actions)}</tr>'
        + (f'<tr class="why"><td colspan="{8 if actions else 7}">{escape(suggested[reference][1])}</td></tr>'
           if reference in suggested and not verdict else "")
        + (f'<tr class="why"><td colspan="{8 if actions else 7}"><a href="#inv-{escape(reference)}">Investigated '
           f'{escape(store.age(looked[reference][0], now))} ago</a> · suggests {escape(looked[reference][1])} · '
           f'{escape(looked[reference][2])}</td></tr>' if reference in looked else "")
        + (f'<tr class="why"><td colspan="{8 if actions else 7}"><details><summary>{escape(store.brief(known[reference]))}</summary>'
           + "".join(f"<div>{escape(kind)} <code>{escape(value)}</code></div>" for kind, value in known[reference])
           + "</details></td></tr>" if reference in known else "")
        for reference, severity, verified, state, first, evidence, count, verdict in incidents]


def _coverage(scans, gaps, now):
    """Today's timeline in JST: reviewed time, unreviewed gaps and the time still ahead."""
    day = now.astimezone(JST).replace(hour=0, minute=0, second=0, microsecond=0)
    def clip(start, end):
        start, end = max(start, day), min(end, now)
        return (start, end) if end > start else None
    marks = sorted([(*span, "ok") for span in (clip(start, through) for _, start, _, through, _ in scans) if span]
                   + [(*span, "gap") for span in (clip(start, end) for start, end in gaps) if span])
    segments, labels, reached, reviewed = [], [], day, 0
    widest = max((_minutes(start, end) for start, end, kind in marks if kind == "gap"), default=0)
    for start, end, kind in marks:
        start = max(start, reached)
        if end <= start:
            continue
        if start > reached:
            segments.append(("none", (start - reached).total_seconds()))
        segments.append((kind, (end - start).total_seconds()))
        if kind == "ok":
            reviewed += (end - start).total_seconds()
        else:
            minutes = _minutes(start, end)
            labels.append(((start - day).total_seconds() / DAY * 100,
                           f"{minutes}m" + (f" · {_span(start, end, now)}" if minutes == widest and minutes >= 120 else "")))
        reached = end
    bar = "".join(f'<span class="seg {kind}" style="width:{seconds / DAY * 100:.2f}%"></span>' for kind, seconds in segments)
    elapsed = max(1, (now - day).total_seconds())
    count = sum(1 for _, _, end, _, _ in scans if end.astimezone(JST).date() == day.date())
    return (f'<section class="card" style="padding:24px 28px;display:flex;flex-direction:column;gap:18px">'
            f'<div class="between" style="align-items:flex-end"><div><h2 class="big">Scan coverage today</h2>'
            f'<p class="sub" style="margin:4px 0 0;font-size:13px">{day:%A, %b} {day.day} · {count} scan{"" if count == 1 else "s"} · '
            f'{round(100 * reviewed / elapsed)}% of the day reviewed so far</p></div>'
            '<div class="legend"><span><i style="background:#5EEAD4"></i>Reviewed</span>'
            '<span><i class="seg gap"></i>Unreviewed gap</span>'
            '<span><i style="width:2px;height:12px;background:#E6ECF2"></i>Now</span></div></div>'
            '<div style="position:relative;padding-top:22px">'
            + "".join(f'<div class="gaplabel" style="left:{min(left, 86):.1f}%">{escape(text)}</div>' for left, text in labels)
            + f'<div class="track">{bar}<span class="seg none" style="flex:1"></span></div>'
            f'<div class="now" style="left:{elapsed / DAY * 100:.2f}%"></div>'
            '<div class="hours"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>24:00</span></div>'
            '</div></section>')


def render(config, now, days=7, actions=""):
    """The whole page as one HTML string. With `actions`, the URL prefix of the local server, it has triage buttons."""
    since = now - timedelta(days=days)
    store.sync(config)
    incidents = store.incidents(config)
    suggested = store.suggestions(config)
    known = store.indicators(config)
    allowed, muted = known if config.indicators == "slack" else None, store.muted(config)
    notes = store.investigations(config)
    looked = {reference: (at, severity, conclusion) for reference, at, severity, _, conclusion, _ in notes}
    note_entries = [
        f'<details class="scan" id="inv-{escape(reference)}"><summary><span><code>{escape(reference)}</code></span>'
        f'<span class="pill">Suggests {escape(severity)}</span></summary><div class="text">'
        f'{escape(store.age(at, now))} ago · sources: {escape(sources)}{chr(10) * 2}{inline(conclusion)}</div>'
        f'<details class="full"><summary>Full note</summary><pre>{escape(note)}</pre></details></details>'
        for reference, at, severity, sources, conclusion, note in notes]
    changes = store.changes(config, since, 14)
    leads = store.leads(config, int(since.timestamp()))
    gaps = store.gaps(config, since)
    scans = []  # (path, start, end, through, status), newest first.
    for path in sorted((path for path in config.reports.glob("*.md") if REPORT_NAME.fullmatch(path.name)),
                       key=lambda path: path.name, reverse=True):
        try:
            start, end, through, status = read_header(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if end < since - timedelta(days=1):
            break
        scans.append((path, start, end, through, status))
    scans.sort(key=lambda scan: scan[2], reverse=True)

    # Latest scan: the verdict a reader needs first.
    latest = scans[0] if scans else None
    hero, side = '<h1>No scan yet.</h1><p class="soft">Run <code>secwatch scan</code>, then open this page again.</p>', ""
    if latest:
        path, start, end, through, status = latest
        body = path.read_text(encoding="utf-8").split("\n---\n", 1)[1]
        headline, note, parts = plain_summary(body)
        loud = [reference for reference, phase, severity, verified, remark in store.sightings(body)
                if severity in ("medium", "high") and verified and not remark]
        badge = (("bad", "Scan unavailable") if status == "unavailable" else ("warn", "Scan incomplete") if status == "partial"
                 else ("warn", f"{len(loud)} verified finding{'' if len(loud) == 1 else 's'} with new evidence") if loud
                 else ("", CHECK + "All clear"))
        first, _, rest = headline.partition(". ")
        if len(first) > 70 and ", " in first:  # A long opening sentence: its first clause is the headline.
            first, _, clause = first.partition(", ")
            clause = re.sub(r"^(and|but|while) ", "", clause)
            rest = clause[:1].upper() + clause[1:] + (". " + rest if rest else "")
        note = re.sub(rf"^{now.astimezone(JST):%Y-%m-%d} ", "", note)
        facts, everything = _facts(_part(parts, "everything else"))
        hero = (f'<div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px"><span class="badge {badge[0]}">{badge[1]}</span>'
                f'<span class="eyebrow">Latest scan · {escape(note or _span(start, end, now))}</span></div>'
                f'<h1>{inline(first.rstrip(".") + ".") if headline else escape("Scan " + (status or "published") + ".")}</h1>'
                + (f'<p class="soft">{inline(rest)}</p>' if rest else "")
                + ('<div class="facts">' + "".join(
                    f'<div class="fact"><div class="eyebrow">{escape(label)}</div>'
                    + (f'<b>{escape(number[0])}</b>' if (number := re.search(r"\d[\d,.]*\d|\d", text)) else "")
                    + f'<div class="sub">{inline(_caption(text))}</div></div>' for label, text in facts[:6]) + "</div>" if facts
                   else f'<p class="soft" style="font-size:13.5px">{inline(everything)}</p>' if everything else "")
                + '<p class="sub" style="margin:0"><a href="#scans">Read the full report</a></p>')
        issues = [re.split(r" — |: ", item, maxsplit=1) for item in _bullets(_part(parts, "other issues"))]
        watching, blind = _part(parts, "still watching"), _bullets(_part(parts, "blind spots"))
        side = "".join(card for card in (
            '<div class="card pad"><h2>Needs an owner</h2><p class="sub" style="margin:4px 0 6px">Operational issues, not security</p>'
            + "".join(f'<div class="issue"><span class="issue-ic">{ALERT}</span><div>'
                      + (f"<b>{inline(item[0])}</b><span>{inline(item[1])}</span>" if len(item) > 1
                         else f'<span style="margin:0">{inline(item[0])}</span>') + "</div></div>" for item in issues)
            + "</div>" if issues else "",
            '<div class="card pad"><h2 style="margin-bottom:12px">Still watching</h2>'
            + "".join(f'<p class="prose">{inline(line[2:] if line.startswith("- ") else line)}</p>' for line in watching)
            + "</div>" if watching else "",
            '<div class="card pad"><h2 style="margin-bottom:10px">Blind spots</h2><ul class="notes">'
            + "".join(f"<li>{inline(item)}</li>" for item in blind) + "</ul></div>" if blind else ""))

    # Counts.
    grave = [row for row in incidents if row[1] != "low"]
    minor = [row for row in incidents if row[1] == "low"]
    verified = sum(1 for row in grave if row[2])
    high = sum(1 for row in grave if row[1] == "high")
    gap_minutes = [_minutes(start, end) for start, end in gaps]
    kpis = (
        f'<div class="card kpi"><div class="eyebrow">Verified med / high</div><div><b class="{"amber" if verified else "dim"}">{verified}</b>'
        f'<div class="sub">open · of {len(grave)} medium or high</div></div><div class="meter">'
        + (f'<span style="flex:{verified};background:#F2B24C"></span>' if verified else "")
        + f'<span style="flex:{max(1, len(grave) - verified)};background:#26313D"></span></div></div>'
        f'<div class="card kpi"><div class="eyebrow">Open incidents</div><div><b>{len(incidents)}</b>'
        f'<div class="sub">{high} high · {len(grave) - high} medium · {len(minor)} low</div></div><div class="meter">'
        + (f'<span style="flex:{high};background:#FF7A7A"></span>' if high else "")
        + (f'<span style="flex:{len(grave) - high};background:#F2B24C"></span>' if len(grave) > high else "")
        + f'<span style="flex:{max(1, len(minor))};background:#3A4756"></span></div></div>'
        f'<div class="card kpi"><div class="eyebrow">Unreviewed gaps</div><div><b class="{"" if gaps else "dim"}">{len(gaps)}</b>'
        f'<div class="sub">{f"{sum(gap_minutes)} min not yet scanned" if gaps else "Nothing skipped"}</div></div><div class="meter">'
        + ("".join(f'<span style="flex:{minutes};background:#F2B24C;opacity:{1 if minutes == max(gap_minutes) else .55}"></span>'
                   for minutes in gap_minutes) or '<span style="flex:1;background:#1A222C"></span>') + "</div></div>"
        f'<div class="card kpi"><div class="eyebrow">Leads</div><div><b class="{"" if leads else "dim"}">{len(leads)}</b>'
        f'<div class="sub">{"From counts against their history" if leads else "Collection is building history" if config.collect else "Collection is off"}'
        '</div></div><div class="meter"><span style="flex:1;background:#1A222C"></span></div></div>')

    # Open incidents, medium and high first; the low ones behind a tab.
    columns = ("Reference", "Severity", "Check", "First seen", "Last evidence", "Reports", "Verdict") + (("Decide",) if actions else ())
    waiting = Counter(verdict for reference, (verdict, _) in suggested.items()
                      if any(row[0] == reference and not row[7] for row in incidents))
    banner = (f'<div class="banner"><span><strong>{sum(waiting.values())} suggested verdict{"" if sum(waiting.values()) == 1 else "s"}</strong> '
              f'waiting · {waiting["attack"]} attack · {waiting["benign"]} benign · {waiting["unsure"]} unsure</span>'
              + (f'<form class="act" method="post" action="{actions}/accept">'
                 + (f'<button class="go" name="verdict" value="benign">Accept all {waiting["benign"]} benign</button>'
                    if waiting["benign"] else "") + '<button class="go">Accept all</button></form>' if actions
                 else '<span class="sub">Accept with <code>secwatch triage --accept</code> or on <code>secwatch dashboard --serve</code></span>')
              + "</div>") if waiting else ""
    incident_card = (
        f'<div class="card" id="incidents" style="flex:999 1 {"100%" if actions else "720px"};padding:24px 0 0;position:relative">'
        '<input class="tabr" type="radio" name="severity" id="tab-main" checked>'
        '<input class="tabr" type="radio" name="severity" id="tab-low">'
        '<div class="head between" style="align-items:center;padding:0 24px 16px"><div><h2 class="big">Open incidents</h2>'
        f'<p class="sub" style="margin:4px 0 0;font-size:13px">{len(grave)} medium or high · {len(minor)} low-priority</p></div>'
        f'<div class="tabs"><label for="tab-main">Med / High · {len(grave)}</label><label for="tab-low">Low · {len(minor)}</label></div></div>'
        + banner +
        f'<div class="pane main">{_table(columns, _incident_rows(grave, now, suggested, actions, looked, known)) if grave else "<p class=empty>No open medium or high incident.</p>"}</div>'
        f'<div class="pane low">{_table(columns, _incident_rows(minor, now, suggested, actions, looked, known)) if minor else "<p class=empty>No open low-priority incident.</p>"}</div>'
        '<p class="foot">Triage with <code>secwatch triage REFERENCE attack|benign|unsure</code> · '
        'history and indicators with <code>secwatch resolve REFERENCE</code></p></div>')

    # Third row: what changed, how often it scanned, where the low-priority items sit, what is left to review.
    feed = "".join(
        f'<li><time>{escape(_clock(parse_utc(at), now)[-5:] if parse_utc(at).astimezone(JST).date() == now.astimezone(JST).date() else parse_utc(at).astimezone(JST).strftime("%m/%d"))}</time>'
        f'<i class="{"high" if "high" in detail.split() else "medium" if "medium" in detail.split() else ""}"></i>'
        f'<div><code>{escape(reference)}</code><span class="sub">{escape(change.capitalize())}{" · " + escape(detail) if detail else ""}</span></div></li>'
        for at, reference, change, detail in changes)
    today = now.astimezone(JST).date()
    per_day = Counter(end.astimezone(JST).date() for _, _, end, _, _ in scans)
    dates = [today - timedelta(days=back) for back in range(days, -1, -1)]
    tallest = max((per_day[date] for date in dates), default=0) or 1
    bars = "".join(
        f'<div class="vbar{" today" if date == today else ""}"><span>{per_day[date]}</span>'
        f'<i style="height:{max(5, round(112 * per_day[date] / tallest)) if per_day[date] else 2}px"></i>'
        f'<span>{date:%b} {date.day}</span></div>' for date in dates)
    in_period = [scan for scan in scans if scan[2].astimezone(JST).date() >= dates[0]]
    partial = sum(1 for scan in in_period if scan[4] not in ("complete", None))
    areas = Counter(row[0].split("-", 1)[0] for row in minor)
    top = areas.most_common(5)
    other = len(minor) - sum(count for _, count in top)
    widest = max([count for _, count in top] + [1])
    area_rows = "".join(f'<div class="hbar"><span>{escape(name)}</span><em><i style="width:{round(100 * count / widest)}%"></i></em>'
                        f'<span>{count}</span></div>' for name, count in top) + (
        f'<div class="hbar"><span>other</span><em><i class="muted" style="width:{min(100, round(100 * other / widest))}%"></i></em>'
        f'<span>{other}</span></div>' if other else "")
    gap_rows = "".join(f'<div class="gaprow{" first" if index == 0 else ""}">{escape(_span(start, end, now))}'
                       f'<b>{_minutes(start, end)} min</b></div>' for index, (start, end) in enumerate(reversed(gaps[-6:])))
    earlier = "".join(
        f'<li><span>{end.astimezone(JST):%m/%d}</span><span>{start.astimezone(JST):%H:%M} – {end.astimezone(JST):%H:%M}</span>'
        f'<span class="pill{"" if status in ("complete", None) else " warn"}">{escape((status or "legacy").capitalize())}</span></li>'
        for _, start, end, _, status in scans[1:8])

    # Every scan of the period, with what Slack would get and the full report.
    listed = [scan for scan in scans if scan[2] >= since]
    entries = []
    for index, (path, start, end, through, status) in enumerate(listed):
        text = path.read_text(encoding="utf-8")
        body = text.split("\n---\n", 1)[1].strip()
        summary = slack_summary(body, start, end, through, status, path.name, config.services, allowed, muted).split("\n\n", 1)
        reply = thread_summary(body, allowed)
        entries.append(
            f'<details class="scan"{" open" if index == 0 else ""}><summary><span>{escape(_clock(start, now))} – '
            f'{end.astimezone(JST):%H:%M} JST</span><span class="pill{"" if status in ("complete", None) else " warn"}">'
            f'{escape((status or "legacy").capitalize())}</span></summary>'
            f'<div class="text">{rich(summary[1] if len(summary) > 1 else "")}{chr(10) * 2 + rich(reply) if reply else ""}</div>'
            + (f'<details class="full"><summary>Full report</summary><pre>{escape(text)}</pre></details>'
               if index < FULL_REPORTS else "") + "</details>")
    lead_rows = [
        f'<tr><td>L{number}</td><td>{escape(kind)}</td><td><code>{escape(source)}</code></td>'
        f'<td>{datetime.fromtimestamp(first, JST):%m/%d %H:%M}</td><td class="num">{observed:g}</td><td class="num">{usual:g}</td>'
        f'<td class="num">{score:g}</td><td class="wrap">{escape(" / ".join(json.loads(key)))}</td></tr>'
        for number, kind, source, key, first, last, observed, usual, score in leads[:50]]

    age = f"{store.age(latest[2].strftime('%Y-%m-%dT%H:%M:%SZ'), now)} ago" if latest else "never"
    state = (latest[4] or "legacy") if latest else "no report"
    scope = f" · services {', '.join(config.services)}" if config.services else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'{"; form-action 'self'" if actions else ""}">
<title>secwatch</title><style>{CSS}</style></head><body><div class="page"><div class="wrap">
<header class="between" style="align-items:center;padding-bottom:8px">
<div class="brand"><div class="logo">{SHIELD}</div><div><span class="name display">secwatch</span>
<span class="sub">Security overview · last {days} days{escape(scope)} · times in JST</span></div></div>
<div style="display:flex;flex-wrap:wrap;align-items:center;gap:12px">
<div class="status"><span class="live{'' if state == 'complete' else ' warn'}"></span><span>Last scan <strong>{escape(age)}</strong></span>
<span class="sub" style="font-size:13px">· {escape(state)}</span></div>
<span class="sub">Built {now.astimezone(JST):%b} {now.astimezone(JST).day}, {now.astimezone(JST):%H:%M}</span></div>
</header>
<section class="row"><div class="card hero">{hero}</div><div class="kpis">{kpis}</div></section>
{_coverage(scans, gaps, now)}
<section class="row" style="align-items:flex-start">{incident_card}
{f'<div class="{"row sidecards" if actions else "col"}" style="flex:1 1 340px">{side}</div>' if side else ''}</section>
{f'<section class="card" id="investigations"><h2 class="big">Investigations</h2><p class="sub" style="margin:4px 0 16px;font-size:13px">One incident followed in depth, after the scan that raised it. The latest note of each incident.</p>{"".join(note_entries)}</section>' if note_entries else ''}
{f'<section class="card" style="padding:24px 0 8px"><div style="padding:0 24px 12px"><h2 class="big">Leads</h2><p class="sub" style="margin:4px 0 0;font-size:13px">Where the counts moved against their own history. A lead is a place to look, not a finding.</p></div>{_table(("Id", "Kind", "Query or rule", "From", "Observed", "Usual", "Score", "Key"), lead_rows)}</section>' if lead_rows else ''}
<section class="row" style="align-items:stretch">
<div class="card pad" style="flex:1 1 380px"><div class="between" style="margin-bottom:6px"><h2>Incident changes</h2>
<span class="sub">Last {days} days</span></div>{f'<ul class="feed">{feed}</ul>' if feed else '<p class="sub">No incident changed.</p>'}</div>
<div class="col" style="flex:1 1 380px">
<div class="card pad"><div class="between" style="margin-bottom:18px"><h2>Scans per day</h2>
<span class="sub">{len(in_period)} in {len(dates)} days{f' · {partial} not complete' if partial else ''}</span></div><div class="bars">{bars}</div></div>
<div class="card pad" style="display:flex;flex-direction:column;gap:12px"><div class="between" style="margin-bottom:4px">
<h2>Low-priority by area</h2><span class="sub">{len(minor)} open · by first word of the reference</span></div>
{area_rows or '<p class="sub">None open.</p>'}</div></div>
<div class="col" style="flex:1 1 380px">
<div class="card pad" style="display:flex;flex-direction:column;gap:12px"><h2>Unreviewed time</h2>
{gap_rows or '<p class="sub">No gap.</p>'}
{'<p class="sub" style="margin:2px 0 0">Review the latest with <code>secwatch scan --backfill</code>, or accept older ones with <code>secwatch gaps --dismiss --before DATE</code>.</p>' if gaps else ''}</div>
<div class="card pad"><div class="between" style="margin-bottom:6px"><h2>Earlier scans</h2>
{f'<a class="sub" style="color:#5EEAD4" href="#scans">View all {len(listed)}</a>' if listed else ''}</div>
{f'<ul class="scans">{earlier}</ul>' if earlier else '<p class="sub">None in this period.</p>'}</div></div>
</section>
<section class="card" id="scans" style="padding:24px 0 8px"><div style="padding:0 24px 12px"><h2 class="big">All scans</h2>
<p class="sub" style="margin:4px 0 0;font-size:13px">Each scan as Slack would get it, with the full report for the latest {FULL_REPORTS}.</p></div>
{''.join(entries) or '<p class="empty">No report in this period.</p>'}</section>
</div></div></body></html>
"""


def path(config):
    return config.scope_dir / "dashboard.html"


def now():
    return datetime.now(UTC)
