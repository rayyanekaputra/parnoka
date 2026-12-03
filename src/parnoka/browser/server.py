"""one-shot localhost server: serves the check page, receives one POST of results.

same pattern as `gh auth login`: bind 127.0.0.1 on a random port, open the browser,
wait for the callback. a random token in the url stops other local pages posting.
"""

import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files

MAX_BODY = 1_000_000


def page(config: dict) -> bytes:
    html = files("parnoka.browser.web").joinpath("index.html").read_text(encoding="utf-8")
    # json is safe inside <script> once '<' is escaped (no </script> breakout)
    blob = json.dumps(config).replace("<", "\\u003c")
    return html.replace("/*PARNOKA_CONFIG*/null", blob).encode()


class CheckServer:
    def __init__(self, config: dict):
        self.token = secrets.token_urlsafe(16)
        self.result: dict | None = None
        self.done = threading.Event()
        self._body = page({**config, "token": self.token})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.httpd.daemon_threads = True

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_port}/?t={self.token}"

    def _handler(self):
        srv = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # keep the terminal clean
                pass

            def _send(self, code: int, body: bytes = b"", ctype: str = "text/plain") -> None:
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == f"/?t={srv.token}":
                    self._send(200, srv._body, "text/html; charset=utf-8")
                else:
                    self._send(404)

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                if self.path != f"/result?t={srv.token}" or not 0 < length <= MAX_BODY:
                    return self._send(403)
                try:
                    srv.result = json.loads(self.rfile.read(length))
                except ValueError:
                    return self._send(400)
                self._send(204)
                srv.done.set()

        return Handler

    def __enter__(self):
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()
