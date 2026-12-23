"""Report contract: coverage header, required sections, privacy gate and Slack preview.

The YAML header of the latest published report is the only coverage checkpoint.
"""

import ipaddress
import re
from datetime import datetime, timedelta, timezone

UTC = timezone.utc
JST = timezone(timedelta(hours=9))
UTC_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
REPORT_NAME = re.compile(r"\d{4}-\d{2}-\d{2}T\d{4}(?:\d{2})?\+0900\.md")
HEADER = re.compile(
    r"\A---\nwindow_start_utc: (\S+)\nwindow_end_utc: (\S+)\nreviewed_through_utc: (\S+)\n"
    r"(?:scan_status: (complete|partial|unavailable)\n)?---\n"
)
REQUIRED_SECTIONS = ("Summary", "Coverage", "Findings")
# Values the playbook forbids in any persisted artifact. Matching is deliberately specific so that
# prose such as "password reset events" or "token: unavailable" is not rejected.
PRIVATE_DATA = (
    ("an email address", re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)*\.[a-z]{2,}\b", re.I)),
    ("a credential token", re.compile(r"\b(?:xox[abposr]-|gh[pousr]_|github_pat_|sk-|AKIA)[A-Za-z0-9_-]{8,}")),
    ("a credential token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("a private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("a bearer credential", re.compile(r"\bbearer\s+[A-Za-z0-9._~+/-]{16,}", re.I)),
    ("a credential value", re.compile(
        r"\b(?:password|passwd|secret|api[_ -]?key|access[_ -]?token|token|cookie|session[_ -]?id)"
        r"\s*[:=]\s*[\"']?(?=[^\s\"']*\d)[^\s\"']{12,}", re.I)),
    ("a raw user or account ID", re.compile(r"\b(?:user|account|customer)[_ -]?id\s*[:=]\s*[\"']?\d{3,}", re.I)),
)
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
IPV6_CANDIDATE = re.compile(r"(?<![\w:.])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])", re.I)
THREAD_LIMIT = 3900  # Slack's recommended maximum for message text is 4,000 characters.
PREVIEW_LIMIT = 1500  # Per section of the main message, which also carries the title, window and path.
IP_PLACEHOLDER = "[IP in report]"
REDACTED = "[removed]"
# The one section that may hold raw identifiers and addresses. The runner takes it out of every draft and
# decides where its lines go. `Private identifiers` is its earlier name.
INDICATOR_SECTION = re.compile(r"^## (?:Indicators|Private identifiers)[ \t]*\n.*?(?=^## |\Z)", re.M | re.S)
INDICATOR_LINE = re.compile(r"- `?([A-Za-z0-9][A-Za-z0-9 -]{2,79}?)`? \| ([a-z][a-z0-9_-]{1,39}) \| (.+)")
ACCOUNT_VALUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}")  # Every kind other than the four network kinds.
DOMAIN_VALUE = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")
NETWORK_KINDS = ("ip", "cidr", "user-agent", "domain")
AGENT_LIMIT = 1000  # Characters. A longer agent string is dropped, because a cut one would match nothing.
MAX_INDICATORS = 50  # Per finding and kind.


def parse_utc(value):
    return datetime.strptime(value, UTC_FORMAT).replace(tzinfo=UTC)


def read_header(report):
    match = HEADER.match(report)
    if not match:
        raise ValueError("Missing UTC coverage fields at the start of the report")
    start, end, through = map(parse_utc, match.groups()[:3])
    if not start <= through <= end or start >= end:
        raise ValueError("Invalid report coverage interval")
    status = match[4]
    if (status == "unavailable" and through != start) or (status == "complete" and through != end):
        raise ValueError("Scan status conflicts with the reviewed interval")
    return start, end, through, status


def privacy_issue(text, secrets=()):
    """Return a description of the first forbidden value in text, or None. Never echoes the value."""
    if any(secret and secret in text for secret in secrets):
        return "a runner secret"
    for description, pattern in PRIVATE_DATA:
        if pattern.search(text):
            return description
    return None


def indicator(kind, value):
    """The value in its one stored form, or None when it does not have the shape its kind requires.

    An agent string comes from the client, so it may hold anything printable. An email or a credential
    in it is replaced like anywhere else. Any other kind that holds one is dropped.
    """
    value = value.strip()
    if len(value) > 2 and value[0] == value[-1] == "`":
        value = value[1:-1].strip()
    if kind == "user-agent":
        return redact(value)[0] if value.isprintable() and 0 < len(value) <= AGENT_LIMIT else None
    try:
        if kind == "ip":
            return str(ipaddress.ip_address(value))
        if kind == "cidr":
            return str(ipaddress.ip_network(value, strict=False))
    except ValueError:
        return None
    if kind == "domain":
        value = value.lower().rstrip(".")
        return value if DOMAIN_VALUE.fullmatch(value) else None
    return value if ACCOUNT_VALUE.fullmatch(value) and not privacy_issue(value) else None


def split_indicators(report):
    """Take the `## Indicators` section out of a draft. Return (public report, indicators, dropped lines).

    Indicators are (reference, kind, value) in the order of the draft, without duplicates. Only lines in
    the strict form are kept, and the whole section is removed whatever it holds.
    """
    found, dropped, counts = {}, 0, {}
    for section in INDICATOR_SECTION.findall(report):
        for line in section.split("\n")[1:]:
            match = INDICATOR_LINE.fullmatch(line.strip())
            value = indicator(match[2], match[3]) if match else None
            entry = (match[1], match[2], value) if value else None
            if entry in found:
                continue
            if entry is None or counts.get(entry[:2], 0) >= MAX_INDICATORS:
                dropped += line.strip().startswith("- ")
                continue
            counts[entry[:2]] = counts.get(entry[:2], 0) + 1
            found[entry] = True
    return INDICATOR_SECTION.sub("", report).rstrip("\n") + "\n", list(found), dropped


def indicators_section(found):
    """The section rebuilt from its accepted lines, for a published report. Nothing else from the draft is in it."""
    return "\n## Indicators\n\n" + "".join(f"- {reference} | {kind} | {value}\n" for reference, kind, value in found)


def redact(report, secrets=()):
    """Replace forbidden values with a placeholder. Return (report, description of each kind removed).

    One stray address or ID should not cost the whole window. A runner secret is different: it can
    only come from outside the telemetry, so `validate` still refuses such a report.
    """
    if any(secret and secret in report for secret in secrets):
        return report, []
    removed = []
    for description, pattern in PRIVATE_DATA:
        report, count = pattern.subn(REDACTED, report)
        if count:
            removed.append(f"{count} × {description.split(' ', 1)[1]}")
    return report, removed


def validate(report, start, end, secrets=(), services=()):
    """Validate a draft for the assigned window. Return (body, reviewed_through, status).

    A service-scoped report must carry a `## Scope` section that names every assigned pattern, so a
    reader can never take it for a scan of everything.
    """
    reported_start, reported_end, through, status = read_header(report)
    if (reported_start, reported_end) != (start, end):
        raise ValueError("The report window differs from the assigned window")
    body = report.split("\n---\n", 1)[1].strip()
    if not body:
        raise ValueError("The report has no investigation results")
    required = REQUIRED_SECTIONS if status == "complete" else (*REQUIRED_SECTIONS, "Coverage issue")
    required = (*required, "Scope") if services else required
    missing = [name for name in required if not re.search(rf"^## {re.escape(name)}[ \t]*$", body, re.M)]
    if missing:
        raise ValueError(f"The report is missing required sections: {', '.join(missing)}")
    scope = re.search(r"^## Scope[ \t]*\n(.*?)(?=^## |\Z)", body, re.M | re.S)
    if services and not all(f"`{pattern}`" in scope[1] for pattern in services):
        raise ValueError("The Scope section does not name every assigned service pattern")
    issue = privacy_issue(report, secrets)
    if issue:
        raise ValueError(f"The report contains {issue} and was not published")
    return body, through, status


def _ipv6(match):
    """Replace a real IPv6 address. Clock times such as 21:30:00 have the same shape and are kept."""
    try:
        ipaddress.IPv6Address(match[0])
    except ValueError:
        return match[0]
    return IP_PLACEHOLDER


def without_ips(text):
    return IPV6_CANDIDATE.sub(_ipv6, IPV4.sub(IP_PLACEHOLDER, text))


def clip(text, limit):
    """Cut at a line boundary when possible, so a long section cannot push the rest out of the message."""
    if len(text) <= limit:
        return text
    head = text[:limit]
    return (head.rsplit("\n", 1)[0] if "\n" in head else head) + "\n…(see the report for the rest)"


def jst_range(start, end):
    start, end = start.astimezone(JST), end.astimezone(JST)
    end_format = "%H:%M:%S" if start.date() == end.date() else "%Y-%m-%d %H:%M:%S"
    return f"{start:%Y-%m-%d %H:%M:%S} - {end.strftime(end_format)} JST"


def section_preview(body, heading):
    """First paragraph, or first contiguous bullet list, of a section in Slack mrkdwn."""
    section = re.search(rf"^## {heading}[ \t]*\n(.*?)(?=^#|\Z)", body, re.M | re.S)
    if not section:
        return ""
    paragraph = section[1].strip().split("\n\n", 1)[0]
    paragraph = re.sub(r"\*\*([^*\n]+)\*\*", r"*\1*", paragraph)
    lines = paragraph.splitlines()
    if lines and all(line.startswith("- ") for line in lines):
        return clip("\n".join(f"• {line[2:]}" for line in lines), PREVIEW_LIMIT)
    return clip(" ".join(lines), PREVIEW_LIMIT)


def finding_headings(body):
    """Classify the `###` headings of `## Findings` as (alerting, quiet).

    Alerting: every high, and a medium that is new or escalating. A heading marked unverified is quiet.
    A heading that states no severity is alerting, so a report in another format is never silenced.
    """
    section = re.search(r"^## Findings[ \t]*\n(.*?)(?=^## |\Z)", body, re.M | re.S)
    alerting, quiet = [], []
    for heading in re.findall(r"^### (.+)$", section[1] if section else "", re.M):
        label = re.sub(r"\(.*?\)", "", re.split(r"\s[—–-]\s", heading)[-1])  # a note in brackets is not the status
        words = set(re.findall(r"[a-z]+", label.lower()))
        severity = words & {"low", "medium", "high"}
        loud = (not severity or "high" in words or ("medium" in words and words & {"new", "escalating"}))
        (alerting if loud and "unverified" not in words else quiet).append(heading)
    return alerting, quiet


def scope_line(services):
    return "Services: " + ", ".join(f"`{pattern}`" for pattern in services)


def slack_summary(body, start, end, through, status, path, services=()):
    """Slack preview. Attack-source IPs stay in the detailed report only."""
    summary = section_preview(body, "Summary")
    limitation = section_preview(body, "Coverage issue")
    sections = []
    if status == "unavailable" or (status is None and through == start):
        title = "Production security scan unavailable"
        coverage = limitation or "Security findings could not be assessed for this window."
        sections.append(f"*Coverage*\n{coverage}")
    elif through < end or status == "partial":
        title = "Production security scan partially reviewed"
        if summary:
            sections.append(f"*Findings*\n{summary}")
        if limitation:
            sections.append(f"*Coverage*\n{limitation}")
    else:
        title = "Production security scan complete"
        alerting, quiet = finding_headings(body)
        if quiet and not alerting:
            summary = (f"No new verified medium or high finding. {len(quiet)} lower-priority or unverified "
                       f"item{'s are' if len(quiet) > 1 else ' is'} in the report.")
        sections.append(f"*Findings*\n{summary or 'See the report for findings.'}")
    if through == start:
        sections.append("*Next scan*\nRetries this entire window.")
    elif through < end:
        sections.append(f"*Next scan*\nResumes at {through.astimezone(JST):%Y-%m-%d %H:%M:%S} JST.")
    sections.append(f"*Report*\n`{path}`")
    header = f"*{title}*\n_{jst_range(start, end)}_" + (f"\n{scope_line(services)}" if services else "")
    return without_ips("\n\n".join([header, *sections]))


def thread_summary(body):
    """The `## Plain summary` section as a Slack thread reply, or "" when the report has none."""
    section = re.search(r"^## Plain summary[ \t]*\n(.*?)(?=^## |\Z)", body, re.M | re.S)
    text = section[1].strip() if section else ""
    if not text:
        return ""
    text = re.sub(r"\*\*([^*\n]+)\*\*", r"*\1*", text)
    text = re.sub(r"^- ", "• ", text, flags=re.M)
    return without_ips(f"_Plain-English summary_\n\n{clip(text, THREAD_LIMIT)}")
