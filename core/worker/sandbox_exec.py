"""One launch boundary for short-lived tools and streaming workers."""
from __future__ import annotations

import ctypes
import os
import subprocess
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager, nullcontext
from pathlib import Path

from core.filelock import FileLock, LockTimeout
from core.process_tree import SUSPENDED, ProcessTree
from core.ram_brake import RamBrake
from core.stamp import child_temp_dir

HEAVY_LIMIT = 2
_HEAVY_NAME = r"Global\dp-heavy-link"
_HEAVY = {"link", "lld-link", "lib", "mwldeppc", "ninja", "dtk"}
_TEMP_KEYS = {"TMP", "TEMP", "TMPDIR"}


@contextmanager
def heavy_slot(timeout: float = 120.0) -> Iterator[None]:
    """Two host-wide permits, each released by the OS if its owner dies."""
    if os.name != "nt":
        deadline = time.monotonic() + timeout
        while True:
            for index in range(HEAVY_LIMIT):
                lock = FileLock(f"/tmp/dp-heavy-link-{index}.lock", 0, remove_on_release=True)
                try:
                    lock.acquire()
                except LockTimeout:
                    continue
                try:
                    yield
                finally:
                    lock.release()
                return
            if time.monotonic() >= deadline:
                raise TimeoutError("no heavy link slot available")
            time.sleep(0.02)

    dll = ctypes.WinDLL("kernel32", use_last_error=True)
    handle, word = ctypes.c_void_p, ctypes.c_uint32
    dll.CreateMutexW.argtypes = (handle, ctypes.c_int, ctypes.c_wchar_p)
    dll.CreateMutexW.restype = handle
    dll.WaitForMultipleObjects.argtypes = (word, ctypes.POINTER(handle), ctypes.c_int, word)
    dll.WaitForMultipleObjects.restype = word
    dll.ReleaseMutex.argtypes = (handle,)
    dll.CloseHandle.argtypes = (handle,)
    handles = (handle * HEAVY_LIMIT)()
    try:
        for i in range(HEAVY_LIMIT):
            handles[i] = dll.CreateMutexW(None, False, rf"{_HEAVY_NAME}-{i}")
            if not handles[i]:
                raise ctypes.WinError(ctypes.get_last_error())
        status = dll.WaitForMultipleObjects(HEAVY_LIMIT, handles, False, max(0, int(timeout * 1000)))
        if 0 <= status < HEAVY_LIMIT:
            index = status
        elif 0x80 <= status < 0x80 + HEAVY_LIMIT:
            # WAIT_ABANDONED_0 also grants ownership. No shared data needs repair.
            index = status - 0x80
        elif status == 258:  # WAIT_TIMEOUT
            raise TimeoutError("no heavy link slot available")
        else:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            yield
        finally:
            if not dll.ReleaseMutex(handles[index]):
                raise ctypes.WinError(ctypes.get_last_error())
    finally:
        for mutex in handles:
            if mutex:
                dll.CloseHandle(mutex)


def _is_heavy(command: Sequence[str]) -> bool:
    tool = Path(command[0]).stem.casefold()
    if tool in {"wibo", "wine", "wine64"} and len(command) > 1:
        tool = Path(command[1]).stem.casefold()
    return tool in _HEAVY or tool.startswith("dtk-") or any(
        str(arg).casefold().startswith(("/ltcg", "-ltcg")) for arg in command[1:]
    )


@contextmanager
def _admission(heavy: bool, brake: RamBrake) -> Iterator[None]:
    while True:
        brake.admit()
        with heavy_slot() if heavy else nullcontext():
            if heavy and not brake.is_clear():
                continue  # RAM filled while queued. Never wait with a permit held.
            yield
            return


class SandboxExec:
    """Preserve the caller's cwd, explicit environment and output handling. Own the process tree."""

    @staticmethod
    @contextmanager
    def start(
        command: Sequence[str], *, cwd=None, env: Mapping[str, str] | None = None,
        stdin=None, stdout=None, stderr=None, text=False, encoding=None, errors=None,
        heavy: bool = False, ram_brake: RamBrake | None = None,
    ) -> Iterator[subprocess.Popen]:
        with _admission(heavy or _is_heavy(command), ram_brake or RamBrake()), child_temp_dir() as temp:
            source = os.environ if env is None else env
            child = {key: value for key, value in source.items() if key.upper() not in _TEMP_KEYS}
            child.update(dict.fromkeys(_TEMP_KEYS, str(temp)))
            with subprocess.Popen(
                command, cwd=cwd, env=child, stdin=stdin, stdout=stdout, stderr=stderr,
                text=text, encoding=encoding, errors=errors, shell=False,
                creationflags=SUSPENDED, start_new_session=os.name != "nt",
            ) as process:
                tree = ProcessTree(process, temp, isolated=True)
                try:
                    if SUSPENDED:
                        tree.resume()
                    yield process
                finally:
                    if process.poll() is None:
                        if left := tree.kill():
                            raise OSError(f"tool processes did not end: {left}")
                    else:
                        tree.close()

    @staticmethod
    def run(
        command: Sequence[str], *, timeout: float, capture_output: bool = False,
        input: bytes | str | None = None, check: bool = False, **options,
    ) -> subprocess.CompletedProcess:
        """As subprocess.run for pipeline tools, with a mandatory execution deadline."""
        if capture_output:
            options.update(stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if input is not None:
            options["stdin"] = subprocess.PIPE
        with SandboxExec.start(command, **options) as process:
            stdout, stderr = process.communicate(input, timeout=timeout)
            result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
            if check:
                result.check_returncode()
            return result
