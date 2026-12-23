"""The dashboard with buttons: a small server on this machine for deciding incidents in the browser.

The static page cannot write anything. This server serves the same page with forms and records
what the operator clicks: a verdict for one incident, or the acceptance of suggested verdicts.
It does nothing else: it runs no scan, calls no agent and never talks to Datadog.

The page names attack sources and weaknesses, and a verdict can silence an incident, so:
- it listens on 127.0.0.1 only;
- every URL starts with a secret made at startup, so another local user or process cannot guess it;
- the Host header must name this server, which stops a rebinding web page from reaching it;
- a POST from another origin is refused, which stops a web page from clicking for the operator;
- there is still no script on the page: the buttons are plain HTML forms.
"""

import secrets
import sqlite3
import subprocess
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from secwatch import dashboard, store

LIMIT = 8192  # Bytes of a form post. A verdict and a note are far smaller.


def handler(config, token):
    class Handler(BaseHTTPRequestHandler):
        server_version, sys_version = "secwatch", ""

        def log_message(self, *args):
            pass

        def _send(self, status, body="", location=None):
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            # Not `no-referrer`: under it a browser sends `Origin: null` with a form post, and the origin check
            # below would refuse the operator's own click. `same-origin` keeps the secret out of other sites.
            self.send_header("Referrer-Policy", "same-origin")
            self.send_header("X-Frame-Options", "DENY")
            if location:
                self.send_header("Location", location)
            self.end_headers()
            self.wfile.write(data)

        def _local(self):
            names = {f"{name}:{self.server.server_port}" for name in ("127.0.0.1", "localhost")}
            origin = self.headers.get("Origin")
            return self.headers.get("Host") in names and (origin is None or origin in {f"http://{name}" for name in names})

        def _route(self):
            prefix = f"/{token}/"
            if not self._local() or not self.path.startswith(prefix):
                self._send(404, "Not found")
                return None
            return self.path[len(prefix):].split("#")[0]

        def do_GET(self):
            route = self._route()
            if route == "":
                self._send(200, dashboard.render(config, dashboard.now(), actions=f"/{token}"))
            elif route is not None:
                self._send(404, "Not found")

        def do_POST(self):
            route = self._route()
            if route is None:
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if not 0 < length <= LIMIT:
                    raise ValueError("The form is empty or too large")
                form = {key: values[0] for key, values in parse_qs(self.rfile.read(length).decode("utf-8")).items()}
                now = dashboard.now()
                if route == "triage":
                    store.triage(config, form["reference"], form["verdict"], form.get("note", ""), now)
                elif route == "accept":
                    store.accept(config, now, form.get("reference"), form.get("verdict"))
                else:
                    self._send(404, "Not found")
                    return
            except (KeyError, ValueError, UnicodeDecodeError, sqlite3.Error) as error:
                self._send(400, f"<p>{escape(str(error))}</p><p><a href=\"/{token}/\">Back</a></p>")
                return
            self._send(303, location=f"/{token}/#incidents")

    return Handler


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        pass  # A browser that closes a connection early is not worth a traceback in the terminal.


def start(config, port=0):
    """Bind the server. Return (server, URL)."""
    token = secrets.token_urlsafe(24)
    server = Server(("127.0.0.1", port), handler(config, token))
    return server, f"http://127.0.0.1:{server.server_port}/{token}/"


def run(config, open_page=False):
    store.sync(config)
    server, url = start(config)
    print(f"Dashboard with triage buttons: {url}\nOnly this machine can open it, and only with this address. Stop with Ctrl-C.",
          flush=True)  # A log file must show the address at once: the server never exits to flush it.
    if open_page:
        subprocess.run(["open", url], check=False)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped")
    finally:
        server.server_close()
