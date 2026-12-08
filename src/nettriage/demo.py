"""Offline demo: local servers that reproduce typical failures, so output is reproducible."""

from __future__ import annotations

import socket
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer

from .model import Target


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 (http.server API)
        code = 503 if self.path.startswith("/health") else 200
        body = b"service unavailable" if code == 503 else b"ok"
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # silence request logging
        pass


BROKEN_HOST = "partner-portal.example.test"


def demo_resolver(host, *args, **kwargs):
    """Simulates a DNS outage for one hostname so the demo is identical on every network."""
    if host == BROKEN_HOST:
        raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    return socket.getaddrinfo(host, *args, **kwargs)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@contextmanager
def demo_targets():
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield [
            Target("Web front end (healthy)", "127.0.0.1", port, f"http://127.0.0.1:{port}/"),
            Target("Orders API (503)", "127.0.0.1", port, f"http://127.0.0.1:{port}/health"),
            Target("Legacy service (port closed)", "127.0.0.1", free_port()),
            Target("Partner portal (DNS broken)", BROKEN_HOST, 443),
        ]
    finally:
        server.shutdown()
        server.server_close()
