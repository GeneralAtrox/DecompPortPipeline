"""Running processes and their modules, and one read-only handle to a process."""
from __future__ import annotations

import ctypes
import struct
import sys
import time
from ctypes import wintypes as wt
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterator

if sys.platform != "win32":
    raise ImportError("capture needs Windows")

KERNEL = ctypes.WinDLL("kernel32", use_last_error=True)

VM_READ, QUERY_LIMITED, _QUERY = 0x10, 0x1000, 0x400
IMAGE, PRIVATE = 0x1000000, 0x20000
_COMMIT, _NO_ACCESS, _GUARD = 0x1000, 0x01, 0x100
_LIST_PROCESSES, _LIST_MODULES = 0x2, 0x8 | 0x10
_NO_HANDLE = ctypes.c_void_p(-1).value
_MAX_PATH, _LONG_PATH = 260, 32768
_MAX_READ = 1 << 24
_STILL_ACTIVE = 259
_X86 = 0x14C
# Anti-cheat programs: nothing is read while one is running.
_PROTECTED = frozenset({"easyanticheat.exe", "easyanticheat_eos.exe", "beservice.exe", "bedaisy.sys",
                        "vgc.exe", "vgk.sys", "equ8.exe", "xhunter1.sys"})  # fmt: skip
_ACCESS_DENIED, _BAD_LENGTH, _PARTIAL_COPY = 5, 24, 299
_LIST_TRIES, _LIST_PAUSE = 10, 0.1


class CaptureError(RuntimeError):
    """The process cannot be cloned or read."""


class _ProcessEntry(ctypes.Structure):
    _fields_ = [
        ("length", wt.DWORD), ("usage", wt.DWORD), ("pid", wt.DWORD), ("heap", ctypes.c_size_t),
        ("module", wt.DWORD), ("threads", wt.DWORD), ("parent", wt.DWORD), ("priority", wt.LONG),
        ("flags", wt.DWORD), ("name", wt.WCHAR * _MAX_PATH),
    ]  # fmt: skip


class _ModuleEntry(ctypes.Structure):
    _fields_ = [
        ("length", wt.DWORD), ("id", wt.DWORD), ("pid", wt.DWORD), ("usage", wt.DWORD),
        ("process_usage", wt.DWORD), ("base", ctypes.c_void_p), ("size", wt.DWORD),
        ("handle", wt.HMODULE), ("name", wt.WCHAR * 256), ("path", wt.WCHAR * _MAX_PATH),
    ]  # fmt: skip


class _RegionInfo(ctypes.Structure):
    _fields_ = [
        ("base", ctypes.c_uint64), ("allocation", ctypes.c_uint64),
        ("allocation_protect", wt.DWORD), ("partition", wt.WORD), ("size", ctypes.c_uint64),
        ("state", wt.DWORD), ("protect", wt.DWORD), ("kind", wt.DWORD),
    ]  # fmt: skip


def declare(name: str, result, *arguments) -> None:
    function = getattr(KERNEL, name)
    function.restype, function.argtypes = result, arguments


_H, _PTR, _SIZE = wt.HANDLE, ctypes.c_void_p, ctypes.c_size_t
declare("OpenProcess", _H, wt.DWORD, wt.BOOL, wt.DWORD)
declare("CloseHandle", wt.BOOL, _H)
declare("CreateToolhelp32Snapshot", _H, wt.DWORD, wt.DWORD)
declare("Process32FirstW", wt.BOOL, _H, _PTR)
declare("Process32NextW", wt.BOOL, _H, _PTR)
declare("Module32FirstW", wt.BOOL, _H, _PTR)
declare("Module32NextW", wt.BOOL, _H, _PTR)
declare("QueryFullProcessImageNameW", wt.BOOL, _H, wt.DWORD, wt.LPWSTR, _PTR)
declare("K32GetModuleFileNameExW", wt.DWORD, _H, _PTR, wt.LPWSTR, wt.DWORD)
declare("GetProcessTimes", wt.BOOL, _H, _PTR, _PTR, _PTR, _PTR)
declare("GetExitCodeProcess", wt.BOOL, _H, _PTR)
declare("VirtualQueryEx", _SIZE, _H, _PTR, _PTR, _SIZE)
declare("ReadProcessMemory", wt.BOOL, _H, _PTR, _PTR, _SIZE, _PTR)


def windows_error(what: str, code: int | None = None) -> CaptureError:
    return CaptureError(f"{what}: {ctypes.WinError(ctypes.get_last_error() if code is None else code)}")


@dataclass(frozen=True)
class Process:
    """`created` with `pid` names one process for good: Windows gives a used pid out again."""

    pid: int
    name: str
    created: int
    parent: int = field(compare=False)
    threads: int = field(compare=False)


@dataclass(frozen=True)
class Module:
    name: str
    path: str
    base: int
    size: int


@dataclass(frozen=True)
class Region:
    base: int
    size: int
    kind: int
    protect: int


def creation_time(handle: int) -> int | None:
    created, exited, kernel, user = (wt.FILETIME() for _ in range(4))
    if not KERNEL.GetProcessTimes(handle, *map(ctypes.byref, (created, exited, kernel, user))):
        return None
    return created.dwHighDateTime << 32 | created.dwLowDateTime


def _entries() -> Iterator[_ProcessEntry]:
    listing = KERNEL.CreateToolhelp32Snapshot(_LIST_PROCESSES, 0)
    if listing == _NO_HANDLE:
        raise windows_error("cannot list the processes")
    try:
        entry = _ProcessEntry(length=ctypes.sizeof(_ProcessEntry))
        more = KERNEL.Process32FirstW(listing, ctypes.byref(entry))
        while more:
            yield entry
            more = KERNEL.Process32NextW(listing, ctypes.byref(entry))
    finally:
        KERNEL.CloseHandle(listing)


def _created(pid: int) -> int:
    """0 for a process that may not be opened. It is still listed, so that it still counts."""
    handle = KERNEL.OpenProcess(QUERY_LIMITED, False, pid)
    if not handle:
        return 0
    try:
        return creation_time(handle) or 0
    finally:
        KERNEL.CloseHandle(handle)


def named(name: str) -> list[Process]:
    return [Process(e.pid, e.name, _created(e.pid), e.parent, e.threads)
            for e in _entries() if e.name.casefold() == name.casefold()]  # fmt: skip


def is_listed(pid: int, created: int) -> bool:
    return any(e.pid == pid for e in _entries()) and _created(pid) == created


def refuse_protected(modules: list[Module]) -> None:
    running = {e.name.casefold() for e in _entries()} | {m.name.casefold() for m in modules}
    if found := sorted(running & _PROTECTED):
        raise CaptureError(f"anti-cheat is running: {', '.join(found)}")


def _module_listing(pid: int) -> int:
    """Windows walks the program's own module list, which can fail for a moment while it loads one."""
    for attempt in range(_LIST_TRIES):
        listing = KERNEL.CreateToolhelp32Snapshot(_LIST_MODULES, pid)
        if listing != _NO_HANDLE:
            return listing
        code = ctypes.get_last_error()
        if code not in (_BAD_LENGTH, _PARTIAL_COPY):
            break
        if attempt + 1 < _LIST_TRIES:
            time.sleep(_LIST_PAUSE)
    hint = " (is it running as administrator?)" if code == _ACCESS_DENIED else ""
    raise windows_error(f"cannot list the modules of process {pid}{hint}", code)


def modules_of(pid: int) -> list[Module]:
    listing = _module_listing(pid)
    found: list[Module] = []
    try:
        entry = _ModuleEntry(length=ctypes.sizeof(_ModuleEntry))
        more = KERNEL.Module32FirstW(listing, ctypes.byref(entry))
        while more:
            found.append(Module(entry.name, entry.path, entry.base or 0, entry.size))
            more = KERNEL.Module32NextW(listing, ctypes.byref(entry))
    finally:
        KERNEL.CloseHandle(listing)
    if not found:
        raise CaptureError(f"process {pid} has no modules")
    # The 64-bit and the 32-bit list both hold a 32-bit program's own image.
    return _with_full_paths(pid, list(dict.fromkeys(found)))


def _with_full_paths(pid: int, modules: list[Module]) -> list[Module]:
    """The listing turns letters outside the system's code page into question marks: ask again for those."""
    if not any("?" in _plain(m.path) for m in modules):
        return modules
    handle = KERNEL.OpenProcess(_QUERY | VM_READ, False, pid)
    if not handle:
        raise windows_error(f"cannot read the module paths of process {pid}")
    try:
        return [replace(m, path=_module_path(handle, m)) if "?" in _plain(m.path) else m for m in modules]
    finally:
        KERNEL.CloseHandle(handle)


def _plain(path: str) -> str:
    return path.removeprefix("\\\\?\\")


def _module_path(handle: int, module: Module) -> str:
    path = ctypes.create_unicode_buffer(_LONG_PATH)
    length = KERNEL.K32GetModuleFileNameExW(handle, module.base, path, len(path))
    if not length or length >= len(path) or "?" in _plain(path.value):
        raise CaptureError(f"cannot read the path of module {module.name}")
    return path.value


def is_32bit(exe: Path) -> bool:
    with open(exe, "rb") as file:
        header = file.read(0x40)
        if len(header) == 0x40 and header[:2] == b"MZ":
            file.seek(struct.unpack_from("<I", header, 0x3C)[0])
            start = file.read(6)
            if len(start) == 6 and start[:4] == b"PE\0\0":
                return struct.unpack_from("<H", start, 4)[0] == _X86
    raise CaptureError(f"{exe} is not a Windows program")


class Memory:
    """The memory of a 32-bit process behind a handle that can read it."""

    def __init__(self, handle: int) -> None:
        self.handle: int | None = handle

    def regions(self) -> Iterator[Region]:
        """Committed memory that can be read."""
        at, info = 0, _RegionInfo()
        while at < 1 << 32 and KERNEL.VirtualQueryEx(self.handle, at, ctypes.byref(info), ctypes.sizeof(info)):
            if info.state == _COMMIT and not info.protect & (_GUARD | _NO_ACCESS):
                yield Region(info.base, info.size, info.kind, info.protect)
            if info.base + info.size <= at:
                break
            at = info.base + info.size

    def read_into(self, base: int, output: memoryview) -> None:
        size, got = output.nbytes, _SIZE()
        if not self.handle or base <= 0 or not 0 < size <= _MAX_READ:
            raise CaptureError(f"bad read of {size:#x} bytes at {base:#x}")
        window = (ctypes.c_char * size).from_buffer(output)
        done = KERNEL.ReadProcessMemory(self.handle, base, window, size, ctypes.byref(got))
        if not done or got.value != size:
            raise windows_error(f"cannot read {size:#x} bytes at {base:#x}")


def image_path(handle: int) -> str:
    path, size = ctypes.create_unicode_buffer(_LONG_PATH), wt.DWORD(_LONG_PATH)
    if not KERNEL.QueryFullProcessImageNameW(handle, 0, path, ctypes.byref(size)):
        raise windows_error("cannot read the program's path")
    return path.value


def is_running(handle: int) -> bool:
    code = wt.DWORD()
    return bool(KERNEL.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == _STILL_ACTIVE
