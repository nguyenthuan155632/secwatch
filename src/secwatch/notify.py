"""Slack delivery. The runner is the only Slack sender; the agent never sees the token."""

import json
import re
import time
from html import escape
from urllib.parse import urlencode
from urllib.request import Request, urlopen

API = "https://slack.com/api/"
TRANSIENT = {"ratelimited", "internal_error", "service_unavailable", "request_timeout", "fatal_error"}


def _call(method, token, fields, attempts, backoff, action):
    """Call one Slack Web API method, retrying a single time on a transport or transient Slack failure."""
    request = Request(API + method, data=urlencode(fields).encode(), headers={"Authorization": f"Bearer {token}"})
    for attempt in range(1, attempts + 1):
        try:
            with urlopen(request, timeout=20) as response:
                result = json.load(response)
        except OSError as error:
            if attempt == attempts:
                raise RuntimeError(f"Slack {action} failed ({type(error).__name__})") from None
        else:
            if result.get("ok") is True:
                return result
            reason = result.get("error", "unknown error")
            if reason not in TRANSIENT or attempt == attempts:
                raise RuntimeError(f"Slack {action} failed ({reason})")
        time.sleep(backoff)


# Hard rule: nothing posted to Slack says which agent CLI or model runs the scan. `post` is the only
# sender, and it rewrites every message, whoever built it. The names of crawlers that a finding may
# quote, which continue with a letter, digit or hyphen, are left alone.
COMMAND = re.compile(r"`?\bsecwatch (?:login|doctor|scan|schedule install)\b[^`\n]*--agent[ =]\w+`?")
TOOLING = re.compile(r"--agent[ =]\w+|\b(?:Claude|Cursor|Anthropic)(?: (?:CLI|Code|Agent))?(?![\w-])|\bcursor-agent\b")


def neutral(message, hide=()):
    """The message without the name of the agent CLI, its vendor or a model in `hide`."""
    message = TOOLING.sub("the scanner", COMMAND.sub("the scanner's own command", message))
    for word in sorted({word for word in hide if len(word) > 2}, key=len, reverse=True):
        message = re.sub(rf"(?<![\w-]){re.escape(word)}(?![\w-])", "the model", message, flags=re.I)
    return message


def post(token, channel, message, thread_ts=None, attempts=2, backoff=5, hide=()):
    """Post a message and return its `ts`, so a follow-up can be posted in its thread."""
    fields = {
        "channel": channel, "text": escape(neutral(message, hide), quote=False),
        "unfurl_links": "false", "unfurl_media": "false",
    }
    if thread_ts:
        fields["thread_ts"] = thread_ts
    return _call("chat.postMessage", token, fields, attempts, backoff, "delivery").get("ts")


def check(token, attempts=2, backoff=5):
    """Verify the token with auth.test, which posts nothing. Return (workspace name, bot user name)."""
    result = _call("auth.test", token, {}, attempts, backoff, "token check")
    return result.get("team", "?"), result.get("user", "?")
