"""Slack delivery. The runner is the only Slack sender; the agent never sees the token."""

import json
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


def post(token, channel, message, thread_ts=None, attempts=2, backoff=5):
    """Post a message and return its `ts`, so a follow-up can be posted in its thread."""
    fields = {
        "channel": channel, "text": escape(message, quote=False),
        "unfurl_links": "false", "unfurl_media": "false",
    }
    if thread_ts:
        fields["thread_ts"] = thread_ts
    return _call("chat.postMessage", token, fields, attempts, backoff, "delivery").get("ts")


def check(token, attempts=2, backoff=5):
    """Verify the token with auth.test, which posts nothing. Return (workspace name, bot user name)."""
    result = _call("auth.test", token, {}, attempts, backoff, "token check")
    return result.get("team", "?"), result.get("user", "?")
