"""Slack delivery. The runner is the only Slack sender; the agent never sees the token."""

import json
import time
from html import escape
from urllib.parse import urlencode
from urllib.request import Request, urlopen

ENDPOINT = "https://slack.com/api/chat.postMessage"
TRANSIENT = {"ratelimited", "internal_error", "service_unavailable", "request_timeout", "fatal_error"}


def post(token, channel, message, thread_ts=None, attempts=2, backoff=5):
    """Post once, retrying a single time on a transport or transient Slack failure.

    Return the message `ts` so a follow-up can be posted in its thread.
    """
    fields = {
        "channel": channel, "text": escape(message, quote=False),
        "unfurl_links": "false", "unfurl_media": "false",
    }
    if thread_ts:
        fields["thread_ts"] = thread_ts
    request = Request(
        ENDPOINT,
        data=urlencode(fields).encode(),
        headers={"Authorization": f"Bearer {token}"},
    )
    for attempt in range(1, attempts + 1):
        try:
            with urlopen(request, timeout=20) as response:
                result = json.load(response)
        except OSError as error:
            if attempt == attempts:
                raise RuntimeError(f"Slack delivery failed ({type(error).__name__})") from None
        else:
            if result.get("ok") is True:
                return result.get("ts")
            reason = result.get("error", "unknown error")
            if reason not in TRANSIENT or attempt == attempts:
                raise RuntimeError(f"Slack delivery failed ({reason})")
        time.sleep(backoff)
