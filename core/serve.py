"""`dp.py serve`: show how a workspace stands, on a local page or once in the terminal.

The page is read-only and is served on 127.0.0.1 alone. `--once` prints the same snapshot and ends.

Exit codes: 0 it ended as asked, 1 the project reaches a clean-room repository, 2 the project or
the port can't be used.
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

from core.cleanroom import CleanRoomViolation

POLL_S = 0.25  # on Windows, a wait without an end can't be interrupted
_STOP_SIGNALS = ("SIGTERM", "SIGBREAK")


def add_serve_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("serve", help="show a workspace's status on a local page")
    parser.add_argument("--project", help="the workspace's project.json, or its folder")
    parser.add_argument("--port", type=int, help="port on 127.0.0.1; 0 takes any that is free")
    parser.add_argument("--host", default="127.0.0.1", help="only 127.0.0.1 is accepted")
    parser.add_argument("--seconds", type=float, help="stop by itself after this time")
    parser.add_argument("--once", action="store_true", help="print the status and end")
    parser.add_argument("--json", action="store_true", help="with --once, print it as JSON")
    return parser


def run_serve(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not args.project:
        parser.error("give --project")
    if args.json and not args.once:
        parser.error("--json needs --once; a running monitor has /api/status")
    if args.port is not None and not 0 <= args.port <= 65535:
        parser.error("--port must be within 0..65535")
    if args.seconds is not None and not args.seconds > 0:
        parser.error("--seconds must be more than 0")
    try:
        if args.once:
            return _print_once(args.project, args.json)
        return serve(args.project, args.port, host=args.host, seconds=args.seconds)
    except CleanRoomViolation as error:
        print(f"serve: clean room: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"serve: {error}", file=sys.stderr)
        return 2


def _print_once(project: str | os.PathLike[str], as_json: bool) -> int:
    from ui.monitor import render_json, render_terminal
    from ui.status import collect_status

    _validate(project)
    status = collect_status(project)
    text = render_json(status) if as_json else render_terminal(status)
    encoding = sys.stdout.encoding or "utf-8"
    print(text.encode(encoding, "backslashreplace").decode(encoding))
    return 0


def _validate(project: str | os.PathLike[str]) -> None:
    """Raise for a project that is damaged, missing or reaches a clean-room repository."""
    from core.schema import load_project
    from core.workspace_facts import project_file

    load_project(project_file(project))


def serve(
    project: str | os.PathLike[str], port: int | None = None, *, host: str = "127.0.0.1",
    seconds: float | None = None, stop: threading.Event | None = None,
) -> int:  # fmt: skip
    """Serve until Ctrl+C, a stop signal, `stop`, or the end of `seconds`."""
    from ui.server import DEFAULT_PORT, MonitorServer, check_host, running

    check_host(host)
    _validate(project)
    stop = stop or threading.Event()
    end = None if seconds is None else time.monotonic() + seconds
    server = MonitorServer(project, DEFAULT_PORT if port is None else port, host=host)
    with _stop_signals(stop), running(server):
        print(f"monitor at {server.url} (Ctrl+C ends it)", flush=True)
        try:
            while not stop.wait(POLL_S) and (end is None or time.monotonic() < end):
                pass
        except KeyboardInterrupt:
            pass
    print("monitor stopped")
    return 0


@contextmanager
def _stop_signals(stop: threading.Event) -> Iterator[None]:
    """A signal to end the process ends the server in order. Only the main thread may ask for it."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    known = [getattr(signal, name) for name in _STOP_SIGNALS if hasattr(signal, name)]
    before = {number: signal.signal(number, lambda *_: stop.set()) for number in known}
    try:
        yield
    finally:
        for number, handler in before.items():
            signal.signal(number, handler)
