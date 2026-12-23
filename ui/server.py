"""The status monitor over HTTP: read-only, and only for this machine.

It binds to 127.0.0.1 and nothing else. The `Host` header is checked too, or a web page could reach
it from the user's browser under a name that it points at 127.0.0.1.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from socketserver import TCPServer
from typing import Any
from urllib.parse import urlsplit

from core.workspace_facts import WorkspaceFacts, project_file, read_facts
from ui.monitor import render_html
from ui.status import host_ram, ledger_rows, request_rows, status_of

LOOPBACK = "127.0.0.1"
DEFAULT_PORT = 8765
FRESH_S = 3.0  # requests within this time share one reading of the workspace
SOCKET_TIMEOUT_S = 10.0
_HEADERS = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}


class BindRefused(ValueError):
    """The monitor was asked to listen where other machines could reach it."""


def check_host(host: str) -> str:
    if host != LOOPBACK:
        raise BindRefused(f"the monitor listens only on {LOOPBACK}, not on {host!r}")
    return host


class Snapshots:
    """The workspace as last read; many requests at once read it one time."""

    def __init__(self, workspace: Path, fresh_s: float = FRESH_S) -> None:
        self.workspace, self.fresh_s = workspace, fresh_s
        self._lock = threading.Lock()
        self._facts: WorkspaceFacts | None = None
        self._read_at = 0.0

    def facts(self) -> WorkspaceFacts:
        with self._lock:
            if self._facts is None or time.monotonic() - self._read_at >= self.fresh_s:
                self._facts = read_facts(self.workspace)
                self._read_at = time.monotonic()
            return self._facts


def _json(value: Any) -> tuple[str, bytes]:
    return "application/json; charset=utf-8", json.dumps(value, indent=2).encode("utf-8")


def _page(facts: WorkspaceFacts) -> tuple[str, bytes]:
    page = render_html(status_of(facts, host_ram()))
    return "text/html; charset=utf-8", page.encode("utf-8", "backslashreplace")


def _ledger(facts: WorkspaceFacts) -> tuple[str, bytes]:
    return _json({"project": facts.name, "functions": ledger_rows(facts)})


ROUTES: dict[str, Callable[[WorkspaceFacts], tuple[str, bytes]]] = {
    "/": _page,
    "/api/status": lambda facts: _json(status_of(facts, host_ram()).to_json()),
    "/api/ledger": _ledger,
    "/api/wave": _ledger,
    "/api/requests": lambda facts: _json({
        "project": facts.name, "requests": [row.to_json() for row in request_rows(facts)],
    }),
}  # fmt: skip


class MonitorHandler(BaseHTTPRequestHandler):
    server: MonitorServer
    timeout = SOCKET_TIMEOUT_S
    server_version, sys_version = "dp-monitor", ""

    def do_GET(self) -> None:
        if not self._is_local_name():
            return self._fail(HTTPStatus.FORBIDDEN, "unknown Host")
        path = urlsplit(self.path).path
        if path == "/healthz":  # says that the server runs, whatever state the workspace is in
            return self._send(HTTPStatus.OK, *_json({"ok": True}))
        route = ROUTES.get(path)
        if route is None:
            return self._fail(HTTPStatus.NOT_FOUND, "no such page")
        try:
            kind, body = route(self.server.snapshots.facts())
        except Exception as error:  # a request must not end the monitor
            print(f"monitor: {path}: {type(error).__name__}: {error}", file=sys.stderr)
            return self._fail(HTTPStatus.INTERNAL_SERVER_ERROR, "the workspace can't be read")
        self._send(HTTPStatus.OK, kind, body)

    do_HEAD = do_GET

    def _refuse_method(self) -> None:
        self.close_connection = True  # its body stays unread
        self._fail(HTTPStatus.METHOD_NOT_ALLOWED, "read-only", {"Allow": "GET, HEAD"})

    do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = _refuse_method

    def _is_local_name(self) -> bool:
        port = self.server.server_address[1]
        names = {f"{name}:{port}" for name in (LOOPBACK, "localhost")}
        if port == 80:
            names |= {LOOPBACK, "localhost"}
        return self.headers.get("Host", "").casefold() in names

    def _fail(self, status: HTTPStatus, message: str, headers: dict[str, str] | None = None) -> None:
        self._send(status, *_json({"error": message}), headers)

    def _send(
        self, status: HTTPStatus, kind: str, body: bytes, headers: dict[str, str] | None = None
    ) -> None:
        self.send_response(status)
        sized = {"Content-Type": kind, "Content-Length": str(len(body))}
        for name, value in (_HEADERS | sized | (headers or {})).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        pass  # a page that renews itself would fill the terminal


class MonitorServer(ThreadingHTTPServer):
    daemon_threads = True  # an open connection does not hold up the end
    # On Windows this option would let a second program take over the port.
    allow_reuse_address = os.name != "nt"

    def __init__(
        self, workspace: str | os.PathLike[str], port: int = DEFAULT_PORT, *, host: str = LOOPBACK,
        fresh_s: float = FRESH_S,
    ) -> None:  # fmt: skip
        check_host(host)
        self.snapshots = Snapshots(project_file(workspace), fresh_s)
        super().__init__((host, port), MonitorHandler)

    def server_bind(self) -> None:
        if os.name == "nt":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        TCPServer.server_bind(self)  # HTTPServer's own would ask the DNS for this host's name
        self.server_name, self.server_port = self.server_address[:2]

    def handle_error(self, request: Any, client_address: Any) -> None:
        if not isinstance(sys.exception(), (ConnectionError, TimeoutError)):  # the client went away
            super().handle_error(request, client_address)

    @property
    def url(self) -> str:
        return f"http://{LOOPBACK}:{self.server_address[1]}/"


@contextmanager
def running(server: MonitorServer) -> Iterator[MonitorServer]:
    """Serve on a thread for the `with` block; then stop, close the port and join the thread."""
    thread = threading.Thread(target=server.serve_forever, args=(0.1,), name="dp-monitor")
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        thread.join()
        server.server_close()
