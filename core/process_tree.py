"""End a program that was started here with all that it started, also what outlived it.

A script such as Ghidra's is a chain of processes, `cmd.exe` and then Java. When the first one
dies, nothing leads from it to the others any more: they are known by what was noted while it
ran, and by the folder of their own that their command lines name.
"""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import psutil

KILL_LIMIT_S = 15.0
_CLOCK_SLACK_S = 2.0
_GONE = (psutil.NoSuchProcess, psutil.AccessDenied, OSError)


class ProcessTree:
    """`folder` belongs to this one start alone: whoever names it on its command line is part of
    the tree."""

    def __init__(self, process: subprocess.Popen, folder: Path) -> None:
        self.process, self._mark = process, os.path.normcase(folder)
        self._since = time.time() - _CLOCK_SLACK_S
        self._known: dict[int, psutil.Process] = {}
        self.note()

    def note(self) -> None:
        """Remember who runs below the first process, and below those known before."""
        for pid in [self.process.pid, *self._known]:
            above = self._known.get(pid)
            try:  # `children` refuses a PID that has another owner by now
                if above is None and self.process.poll() is not None:
                    continue
                for child in (above or psutil.Process(pid)).children(recursive=True):
                    self._known.setdefault(child.pid, child)
            except _GONE:
                continue

    def _named(self) -> list[psutil.Process]:
        """Those that name the folder. Only processes younger than the tree are asked."""
        found = []
        for other in psutil.process_iter():
            try:
                if other.pid == os.getpid() or other.create_time() < self._since:
                    continue
                if self._mark in os.path.normcase(" ".join(other.cmdline())):
                    found.append(other)
            except _GONE:
                continue
        return found

    def running(self) -> list[psutil.Process]:
        self.note()
        for other in self._named():
            self._known.setdefault(other.pid, other)
        self.note()
        return [p for p in self._known.values() if p.is_running() and p.pid != self.process.pid]

    def kill(self) -> list[int]:
        """End all of it and wait for that; returns the PIDs that are still there."""
        deadline = time.monotonic() + KILL_LIMIT_S
        while True:
            left = self.running()  # looks again: one of them may just have started another
            if self.process.poll() is None:
                self.process.kill()
            for other in left:
                try:
                    other.kill()
                except _GONE:
                    pass
            psutil.wait_procs(left, timeout=max(deadline - time.monotonic(), 0.1))
            try:
                self.process.wait(timeout=max(deadline - time.monotonic(), 0.1))
            except subprocess.TimeoutExpired:
                return [self.process.pid, *(p.pid for p in left if p.is_running())]
            if not left or time.monotonic() >= deadline:
                return [p.pid for p in left if p.is_running()]
