"""End a program that was started here with all that it started, also what outlived it.

A script such as Ghidra's is a chain of processes, `cmd.exe` and then Java. When the first one
dies, nothing leads from it to the others any more: they are known by what was noted while it
ran, and by the folder of their own that their command lines name.

On Windows the first process is also put in a job that ends with its last handle, so the tree does
not outlive this process even if that is killed. For isolated launches the Windows process stays suspended
until it belongs to the job, and POSIX uses a new session. Only legacy, uncontained callers need
the search above.
"""
from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import psutil

KILL_LIMIT_S = 15.0
SUSPENDED = 0x4 if sys.platform == "win32" else 0  # a creation flag
_CLOCK_SLACK_S = 2.0
_GONE = (psutil.NoSuchProcess, psutil.AccessDenied, OSError)
_KILL_ON_JOB_CLOSE = 0x2000
_EXTENDED_LIMITS = 9  # JobObjectExtendedLimitInformation
_JOB_ACCESS = 0x0101  # PROCESS_SET_QUOTA | PROCESS_TERMINATE


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
        ("flags", ctypes.c_uint32), ("min_working_set", ctypes.c_size_t),
        ("max_working_set", ctypes.c_size_t), ("active_processes", ctypes.c_uint32),
        ("affinity", ctypes.c_size_t), ("priority", ctypes.c_uint32),
        ("scheduling", ctypes.c_uint32),
    ]  # fmt: skip


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("basic", _BasicLimits), ("io_counters", ctypes.c_uint64 * 6),
        ("memory", ctypes.c_size_t * 4),
    ]  # fmt: skip


def _kernel32() -> ctypes.CDLL:
    dll, handle = ctypes.WinDLL("kernel32", use_last_error=True), ctypes.c_void_p
    dll.CreateJobObjectW.argtypes, dll.CreateJobObjectW.restype = (handle, ctypes.c_wchar_p), handle
    dll.SetInformationJobObject.argtypes = (handle, ctypes.c_int, handle, ctypes.c_uint32)
    dll.OpenProcess.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32)
    dll.OpenProcess.restype = handle
    dll.AssignProcessToJobObject.argtypes = (handle, handle)
    dll.CloseHandle.argtypes = (handle,)
    return dll


def _job_for(pid: int) -> int | None:
    """A job that holds the process and ends with its handle, or None: another job, that of an SSH
    session or a build server, may forbid it."""
    if sys.platform != "win32":
        return None
    try:
        dll = _kernel32()
        job = dll.CreateJobObjectW(None, None)
        if not job:
            return None
        limits = _ExtendedLimits()
        limits.basic.flags = _KILL_ON_JOB_CLOSE
        size, process = ctypes.sizeof(limits), None
        if dll.SetInformationJobObject(job, _EXTENDED_LIMITS, ctypes.byref(limits), size):
            process = dll.OpenProcess(_JOB_ACCESS, False, pid)
        is_held = bool(process and dll.AssignProcessToJobObject(job, process))
        if process:
            dll.CloseHandle(process)
        if is_held:
            return job
        dll.CloseHandle(job)
    except (OSError, AttributeError):
        pass
    return None


class ProcessTree:
    """`folder` belongs to this one start alone: whoever names it on its command line is part of
    the tree."""

    def __init__(self, process: subprocess.Popen, folder: Path, *, isolated: bool = False) -> None:
        self.process, self._mark = process, os.path.normcase(folder)
        self._since = time.time() - _CLOCK_SLACK_S
        self._known: dict[int, psutil.Process] = {}
        self._job = _job_for(process.pid)
        self._isolated = isolated
        if not isolated:
            self.note()

    def resume(self) -> None:
        """Let a process run that was started with `SUSPENDED`. Raises OSError if it cannot be."""
        if self._isolated and self._job is None:
            raise OSError(f"cannot contain suspended process {self.process.pid} in a Windows job")
        try:
            psutil.Process(self.process.pid).resume()
        except psutil.Error as error:
            raise OSError(f"cannot resume {self.process.pid}: {error}") from error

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

    def close(self) -> None:
        """End remaining members of a Windows job or a private POSIX process group."""
        if self._isolated and os.name != "nt":
            self._isolated = False
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        job, self._job = self._job, None
        if job is not None:
            _kernel32().CloseHandle(job)

    def kill(self) -> list[int]:
        """End all of it and wait for that; returns the PIDs that are still there."""
        try:
            if self._isolated:
                # Close the whole job/session even if the leader exits during the timeout.
                self.close()
                if self.process.poll() is None:
                    self.process.kill()  # also covers a suspended launch refused its job
                try:
                    self.process.wait(timeout=KILL_LIMIT_S)
                except subprocess.TimeoutExpired:
                    return [self.process.pid]
                return []
            return self._end_all()
        finally:
            self.close()

    def _end_all(self) -> list[int]:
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
            self.close()  # after the search, which needs the parents to find the children
            psutil.wait_procs(left, timeout=max(deadline - time.monotonic(), 0.1))
            try:
                self.process.wait(timeout=max(deadline - time.monotonic(), 0.1))
            except subprocess.TimeoutExpired:
                return [self.process.pid, *(p.pid for p in left if p.is_running())]
            if not left or time.monotonic() >= deadline:
                return [p.pid for p in left if p.is_running()]
