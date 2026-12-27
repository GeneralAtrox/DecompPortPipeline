"""Copy-on-write clones of a running program, through Windows' process snapshot API.

A clone is taken in one step, so all of its memory is from one moment, and the program runs on while
the clone is read. The program is only read: nothing is written to it, and nothing is loaded into it.
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import time
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes as wt
from pathlib import Path

from capture import processes as win
from capture.processes import KERNEL, CaptureError, Memory, Module, Process

_CREATE_PROCESS, _QUERY = 0x80, 0x400
_ACCESS = win.VM_READ | win.QUERY_LIMITED | _QUERY | _CREATE_PROCESS
_VA_CLONE, _QUERY_VA_CLONE = 1, 1
_WRITABLE = 0x04 | 0x08 | 0x40 | 0x80
_GONE_SECONDS = 10.0
# Another program, such as a launcher, can hold an ended clone open. It is empty by then.
_ENDED_GONE_SECONDS = 1.0
_READ_STEP, _READERS = 1 << 22, 8
_GIB = 1 << 30
_SPARE_COMMIT, _SPARE_RAM = 8 * _GIB, 4 * _GIB

_H, _PTR = wt.HANDLE, ctypes.c_void_p
win.declare("PssCaptureSnapshot", wt.DWORD, _H, wt.DWORD, wt.DWORD, _PTR)
win.declare("PssQuerySnapshot", wt.DWORD, _H, wt.DWORD, _PTR, wt.DWORD)
win.declare("PssFreeSnapshot", wt.DWORD, _H, _H)
win.declare("GetCurrentProcess", _H)
win.declare("GetProcessId", wt.DWORD, _H)
win.declare("TerminateProcess", wt.BOOL, _H, wt.UINT)
win.declare("WaitForSingleObject", wt.DWORD, _H, wt.DWORD)
win.declare("GlobalMemoryStatusEx", wt.BOOL, _PTR)
win.declare("K32GetProcessMemoryInfo", wt.BOOL, _H, _PTR, wt.DWORD)


class _SystemMemory(ctypes.Structure):
    _fields_ = [("length", wt.DWORD), ("load", wt.DWORD)] + [
        (name, ctypes.c_uint64)
        for name in ("ram", "free_ram", "commit", "free_commit", "virtual", "free_virtual", "free_extended")
    ]


class _ProcessMemory(ctypes.Structure):
    _fields_ = [("length", wt.DWORD), ("faults", wt.DWORD)] + [
        (name, ctypes.c_size_t)
        for name in ("peak_set", "set", "peak_paged", "paged", "peak_nonpaged", "nonpaged", "pagefile",
                     "peak_pagefile", "private")
    ]  # fmt: skip


def _require_room(handle: int) -> None:
    """While Windows makes a clone it can need twice the program's private memory, for a moment."""
    system, program = _SystemMemory(length=ctypes.sizeof(_SystemMemory)), _ProcessMemory()
    program.length = ctypes.sizeof(program)
    if not (KERNEL.GlobalMemoryStatusEx(ctypes.byref(system))
            and KERNEL.K32GetProcessMemoryInfo(handle, ctypes.byref(program), program.length)):  # fmt: skip
        raise win.windows_error("cannot tell how much memory is free")
    need = 2 * program.private + _SPARE_COMMIT
    if system.free_commit < need:
        raise CaptureError(f"a clone needs {need / _GIB:.1f} GB of free commit, "
                           f"and {system.free_commit / _GIB:.1f} GB is free")  # fmt: skip
    if system.free_ram < _SPARE_RAM:
        raise CaptureError(f"only {system.free_ram / _GIB:.1f} GB of memory is free, "
                           f"and {_SPARE_RAM / _GIB:.0f} GB must be")  # fmt: skip


class Clone(Memory):
    """The memory of the program at one moment."""

    def __init__(self, target: Target) -> None:
        super().__init__(0)
        self._target, self._snapshot, self._pid, self._created = target, _H(), 0, 0
        started = time.perf_counter()
        code = KERNEL.PssCaptureSnapshot(target.handle, _VA_CLONE, 0, ctypes.byref(self._snapshot))
        self.taken_at = time.perf_counter()
        self.seconds = self.taken_at - started
        if code:
            raise win.windows_error("cannot clone the program", code)
        target.active = self
        try:
            handle = _H()
            code = KERNEL.PssQuerySnapshot(self._snapshot, _QUERY_VA_CLONE, ctypes.byref(handle), ctypes.sizeof(handle))
            if code or not handle.value:
                raise win.windows_error("the snapshot has no memory", code or 6)
            self.handle = handle.value
            self._pid, self._created = KERNEL.GetProcessId(self.handle), win.creation_time(self.handle) or 0
            if not self._pid or not self._created:
                raise CaptureError("cannot identify the clone")
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> Clone:
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def read_writable(self) -> list[tuple[int, bytearray]]:
        """(base, bytes) of the program's own data, heaps and stacks. Files and sections mapped into it
        are left out: a clone shares those with the live program, so they are not from its moment."""
        memory = [(r.base, bytearray(r.size)) for r in self.regions()
                  if r.kind in (win.IMAGE, win.PRIVATE) and r.protect & _WRITABLE]  # fmt: skip
        parts = [(base + at, memoryview(data)[at : at + _READ_STEP])
                 for base, data in memory for at in range(0, len(data), _READ_STEP)]  # fmt: skip
        with ThreadPoolExecutor(_READERS) as readers:
            list(readers.map(lambda part: self.read_into(*part), parts))
        return memory

    def close(self) -> None:
        """Returns once the clone is gone. After a failure, closing again goes on from where it stopped."""
        if self._target.active is not self:
            return
        ended = False
        if self._snapshot.value:
            ended = self._end()
            if code := KERNEL.PssFreeSnapshot(KERNEL.GetCurrentProcess(), self._snapshot):
                raise win.windows_error("cannot release the clone", code)
            self._snapshot, self.handle = _H(), None
        deadline = time.monotonic() + (_ENDED_GONE_SECONDS if ended else _GONE_SECONDS)
        while self._pid and win.is_listed(self._pid, self._created):
            if time.monotonic() >= deadline:
                if ended:
                    break
                raise CaptureError("a clone is still in memory after its release: another program holds it open")
            time.sleep(0.01)
        self._target.active = None

    def _end(self) -> bool:
        """End the clone itself: freeing the snapshot only closes a handle, and a clone that another
        program holds open would keep its memory."""
        if not self.handle or self._pid in (0, self._target.pid):
            return False
        return (KERNEL.GetProcessId(self.handle) == self._pid and bool(KERNEL.TerminateProcess(self.handle, 0))
                and KERNEL.WaitForSingleObject(self.handle, int(_GONE_SECONDS * 1000)) == 0)  # fmt: skip


class Target:
    """The one running copy of `exe`, a 32-bit program."""

    def __init__(self, exe: Path) -> None:
        self.sha256 = hashlib.sha256(exe.read_bytes()).hexdigest()
        if not win.is_32bit(exe):
            raise CaptureError(f"{exe.name} is not a 32-bit program")
        self.active: Clone | None = None
        self._process = _only(exe.name)
        self.pid = self._process.pid
        self.handle = KERNEL.OpenProcess(_ACCESS, False, self.pid)
        if not self.handle:
            raise win.windows_error(f"cannot open {exe.name}")
        try:
            self._module = self._checked_module()
        except BaseException:
            self.close()
            raise

    def __enter__(self) -> Target:
        return self

    def __exit__(self, *_) -> None:
        self.close()

    def close(self) -> None:
        try:
            if self.active is not None:
                self.active.close()
        finally:
            if self.handle:
                KERNEL.CloseHandle(self.handle)
                self.handle = None

    def is_running(self) -> bool:
        return bool(self.handle) and win.is_running(self.handle)

    def main_module(self) -> Module:
        return self._module

    def _checked_module(self) -> Module:
        if win.creation_time(self.handle) != self._process.created:
            raise CaptureError("the program was restarted")
        path = win.image_path(self.handle)
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != self.sha256:
            raise CaptureError(f"the running program is a different build: {path}")
        return self._find_module()

    def _find_module(self) -> Module:
        modules = win.modules_of(self.pid)
        win.refuse_protected(modules)
        own = [m for m in modules if m.name.casefold() == self._process.name.casefold()]
        same = {(os.path.normcase(os.path.abspath(m.path)), m.base, m.size): m for m in own}
        if len(same) != 1:
            raise CaptureError(f"{self._process.name} is loaded {len(same)} times in its own process")
        return own[0]

    def clone(self) -> Clone:
        """Close it before taking the next one."""
        if self.active is not None:
            raise CaptureError("the last clone is not closed yet")
        if not self.handle or _only(self._process.name) != self._process:
            raise CaptureError("the program was restarted")
        if self._find_module() != self._module:
            raise CaptureError("the program was loaded again")
        _require_room(self.handle)
        return Clone(self)


def _only(name: str) -> Process:
    found = win.named(name)
    if len(found) == 1:
        return found[0]
    pids = {p.pid for p in found}
    clones = [p for p in found if p.threads == 0 and p.parent in pids]
    if clones and len(found) - len(clones) == 1:
        raise CaptureError(f"a clone of {name} is still being released; try again in a moment")
    raise CaptureError(f"{len(found)} copies of {name} are running; exactly one must be")
