"""Warm Ghidra JVM slots: a bounded pool that cannot leak or deadlock, and its real backend.

Each slot holds one headless Ghidra with one program loaded, serving decompile requests over its
standard input. A lease is always given back; a slot whose worker failed is closed and made anew
on its next use. Waits and calls are all bounded.
"""
from __future__ import annotations

import base64
import itertools
import os
import queue
import shutil
import subprocess
import threading
import time
import warnings
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Protocol, Sequence

from core.broker_zword import TOOL_ROOTS, ToolRefusedError, vet_binary, vet_tool
from core.filelock import retry_permission_error
from core.ghidra_server import SERVER
from core.process_tree import ProcessTree
from core.ram_brake import RamBrake, RamBrakeTimeoutError, SlotMeter
from core.stamp import short_temp_path

GHIDRA_DEFAULT = Path(r"C:\Tools\ghidra_12.1.2_PUBLIC_20260605")
HEADLESS_NAMES = frozenset({"analyzeheadless.bat", "analyzeheadless"})
# A .bat is run by cmd.exe, which reads these itself or divides arguments at them.
_CMD_SPECIAL = set('&|<>^%!"\r\n(),;=')
_MARK = "DPSERVE "


class GhidraError(RuntimeError):
    """A warm worker failed; its slot is discarded."""


class GhidraDecompileError(GhidraError):
    """One function could not be decompiled; the worker is still good."""


class GhidraUnavailable(GhidraError):
    """No Ghidra can serve this program."""


class SlotTimeoutError(TimeoutError):
    """No slot came free in time."""


class SlotBackend(Protocol):
    def start(self) -> None: ...
    def decompile(self, va: int, timeout_s: float) -> str: ...
    def alive(self) -> bool: ...
    def close(self) -> None: ...


def find_headless(
    ghidra_path: str | os.PathLike[str] = GHIDRA_DEFAULT,
    tool_roots: Sequence[Path] = TOOL_ROOTS,
) -> Path:
    """The vetted analyzeHeadless under a Ghidra folder, or the given script itself."""
    path = Path(ghidra_path)
    name = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"
    if path.is_dir():
        found = [*path.glob(f"support/{name}"), *path.glob(f"ghidra_*/support/{name}")]
        if not found:
            raise ToolRefusedError(f"{path} holds no support/{name}")
        path = found[0]
    return vet_tool(path, HEADLESS_NAMES, tool_roots)


class HeadlessBackend:
    """A real headless Ghidra that stays up with one program imported, without auto-analysis."""

    _serial = itertools.count()

    def __init__(
        self,
        binary: str | os.PathLike[str],
        headless: Path,
        *,
        start_timeout_s: float = 240.0,
    ) -> None:
        self.binary, self.headless = vet_binary(binary), headless
        self.start_timeout_s = start_timeout_s
        self._process: subprocess.Popen | None = None
        self._tree: ProcessTree | None = None
        self._lines: queue.Queue[str | None] = queue.Queue()
        self._folder: Path | None = None
        self._log: list[str] = []

    def start(self) -> None:
        # Ghidra refuses any folder whose name starts with a dot, so `.work` cannot hold these.
        key = f"ghidra-{os.getpid()}-{next(self._serial)}-{self.binary}"
        folder = short_temp_path(key)
        shutil.rmtree(folder, ignore_errors=True)
        (folder / "scripts").mkdir(parents=True)
        (folder / "project").mkdir()
        (folder / "tmp").mkdir()
        self._folder = folder
        (folder / "scripts" / "DpServe.java").write_text(SERVER, encoding="utf-8")
        program = folder / "program.bin"  # a plain name: the real one may hold `&`
        shutil.copyfile(self.binary, program)
        command = [
            str(self.headless), str(folder / "project"), "dp", "-import", str(program),
            "-noanalysis", "-scriptPath", str(folder / "scripts"),
            "-postScript", "DpServe.java", "-deleteProject",
        ]  # fmt: skip
        if bad := [word for word in command if _CMD_SPECIAL & set(word)]:
            raise ToolRefusedError(f"unsafe characters for a script argument: {bad}")
        self._process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            encoding="utf-8", errors="replace", shell=False,
            env={**os.environ, "TEMP": str(folder / "tmp"), "TMP": str(folder / "tmp")},
        )  # fmt: skip
        self._tree = ProcessTree(self._process, folder)
        threading.Thread(target=self._pump, args=(self._process,), daemon=True).start()
        try:
            self._reply(self.start_timeout_s)
            self._tree.note()  # now Java runs
        except BaseException:
            self.close()
            raise

    def _pump(self, process: subprocess.Popen) -> None:
        for line in process.stdout:
            self._lines.put(line)
        self._lines.put(None)

    def _reply(self, timeout_s: float) -> tuple[str, str]:
        deadline = time.monotonic() + timeout_s
        while True:
            try:
                line = self._lines.get(timeout=max(deadline - time.monotonic(), 0.001))
            except queue.Empty:
                raise GhidraError(f"Ghidra gave no answer in {timeout_s:.0f} s") from None
            if line is None:
                raise GhidraError("Ghidra ended: " + " | ".join(self._log[-5:]))
            if (at := line.find(_MARK)) >= 0:
                status, _, body = line[at + len(_MARK) :].strip().partition(" ")
                return status, base64.b64decode(body).decode("utf-8", "replace")
            self._log = [*self._log[-20:], line.strip()]

    def decompile(self, va: int, timeout_s: float) -> str:
        if not self.alive():
            raise GhidraError("the Ghidra worker is not running")
        try:
            self._process.stdin.write(f"0x{va:x}\n")
            self._process.stdin.flush()
        except OSError as error:
            raise GhidraError(f"the Ghidra worker stopped reading: {error}") from error
        status, text = self._reply(timeout_s)
        if status != "OK":
            raise GhidraDecompileError(text)
        return text

    def alive(self) -> bool:
        return self._process is not None and self._process.poll() is None

    def close(self) -> None:
        """End the worker and remove its folder. That its script ended does not mean that the Java
        behind it did, so all of the tree is looked for either way."""
        process, self._process = self._process, None
        tree, self._tree = self._tree, None
        folder, self._folder = self._folder, None
        left: list[int] = []
        try:
            if process is not None and process.poll() is None:
                try:
                    process.stdin.write("quit\n")
                    process.stdin.close()
                    process.wait(timeout=20)
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    pass  # it is killed below
            if tree is not None:
                left = tree.kill()
        finally:
            if folder is not None:
                _remove(folder)
        if left:
            raise GhidraError(f"processes {left} of a Ghidra worker did not end")


def _remove(folder: Path) -> None:
    """Windows lets go of the files of a killed process a moment after its end."""
    try:
        retry_permission_error(lambda: shutil.rmtree(folder))
    except FileNotFoundError:
        pass
    except OSError as error:
        raise GhidraError(f"the folder of a Ghidra worker is still there: {error}") from error


@dataclass(eq=False)
class _Slot:
    backend: SlotBackend | None = None
    key: str | None = None
    busy: bool = False
    used: int = 0


class GhidraSlotPool:
    """Bounded leases on warm workers. A worker is kept for the program it was started with."""

    def __init__(
        self,
        factory: Callable[[str], SlotBackend],
        size: int = 2,
        *,
        ram_brake: RamBrake | None = None,
    ) -> None:
        if size < 1:
            raise ValueError("a pool needs at least one slot")
        self.factory, self.ram_brake = factory, ram_brake or RamBrake()
        self.ram_brake.add_relief(lambda: self.evict_idle())
        self.meter = SlotMeter()
        self.starts = self.discards = 0
        self.close_errors: list[str] = []  # of workers that did not end as they should
        self._slots = [_Slot() for _ in range(size)]
        self._changed = threading.Condition()
        self._clock = itertools.count(1)
        self._closed = False

    def is_warm(self, key: str) -> bool:
        with self._changed:
            return any(s.key == key and s.backend is not None for s in self._slots)

    def _choose(self, key: str) -> _Slot | None:
        """A free slot: warm for `key`, else empty, else the longest unused."""
        free = [slot for slot in self._slots if not slot.busy]
        if not free:
            return None
        for slot in free:
            if slot.key == key and slot.backend is not None:
                return slot
        return min(free, key=lambda slot: (slot.backend is not None, slot.used))

    @contextmanager
    def acquire_slot(self, key: str, timeout: float = 30.0) -> Iterator[SlotBackend]:
        """Lease a running worker for `key`. The slot is given back however the block ends; a
        worker that failed, or that an unexpected error passed through, is closed."""
        slot = self._lease(key, timeout)
        keep = False
        try:
            if slot.backend is not None and (slot.key != key or not slot.backend.alive()):
                self._drop(slot)
            if slot.backend is None:
                backend = self.factory(key)
                slot.backend, slot.key = backend, key
                backend.start()
                self.starts += 1
            try:
                yield slot.backend
            except GhidraDecompileError:
                keep = True
                raise
            keep = True
        finally:
            try:
                if slot.backend is not None and (not keep or not slot.backend.alive()):
                    self.discards += 1
                    self._drop(slot)
                elif self._closed:
                    self._drop(slot)
            finally:
                slot.used = next(self._clock)
                self._give(slot)

    def _lease(self, key: str, timeout: float) -> _Slot:
        """A slot of one's own, with room for its worker. The RAM may have filled up while the
        slot was waited for: a new worker starts only if it is still below the limit. If not, the
        slot goes back, as nobody may hold one while waiting for memory."""
        deadline = time.monotonic() + timeout
        while True:
            self.ram_brake.admit(max(deadline - time.monotonic(), 0.0))
            slot = self._take(key, deadline, timeout)
            try:
                is_warm = slot.key == key and slot.backend is not None and slot.backend.alive()
                if is_warm or self.ram_brake.is_clear():
                    return slot
            except BaseException:
                self._give(slot)
                raise
            self._give(slot)
            if time.monotonic() >= deadline:
                raise RamBrakeTimeoutError(
                    f"no memory for a new Ghidra worker in {timeout} s"
                    f"{self.ram_brake.describe_pressure()}"
                )

    def _take(self, key: str, deadline: float, timeout: float) -> _Slot:
        with self._changed:
            while True:
                if self._closed:
                    raise GhidraUnavailable("the slot pool is closed")
                if slot := self._choose(key):
                    break
                left = deadline - time.monotonic()
                if left <= 0:
                    raise SlotTimeoutError(f"no Ghidra slot came free in {timeout} s")
                self._changed.wait(left)
            slot.busy = True
            self.meter.take()
        return slot

    def _give(self, slot: _Slot) -> None:
        with self._changed:
            slot.busy = False
            self.meter.give()
            self._changed.notify_all()

    def _drop(self, slot: _Slot) -> None:
        """Close the slot's worker. A failure of that is noted, not raised: the slot is free all
        the same, and it must not keep other slots from being closed or given back."""
        backend, slot.backend, slot.key = slot.backend, None, None
        if backend is None:
            return
        try:
            backend.close()
        except Exception as error:
            self.close_errors.append(f"{type(error).__name__}: {error}")
            warnings.warn(f"a Ghidra worker did not close: {error}", RuntimeWarning, stacklevel=2)

    def decompile(self, key: str, va: int, *, timeout: float = 30.0, call_s: float = 60.0) -> str:
        with self.acquire_slot(key, timeout) as backend:
            return backend.decompile(va, call_s)

    def evict_idle(self) -> int:
        """Close every idle worker, to give their memory back."""
        return self._close_idle()

    def _close_idle(self) -> int:
        with self._changed:
            idle = [s for s in self._slots if not s.busy and s.backend is not None]
            for slot in idle:
                slot.busy = True  # nobody leases it while it closes
        waiting = list(idle)
        try:
            while waiting:
                self._drop(waiting[0])
                self._reopen([waiting.pop(0)])
        finally:
            self._reopen(waiting)  # after an interrupt
        return len(idle)

    def _reopen(self, slots: Sequence[_Slot]) -> None:
        with self._changed:
            for slot in slots:
                slot.busy = False
            self._changed.notify_all()

    @property
    def active_slots(self) -> int:
        return self.meter.active

    @property
    def peak_slots(self) -> int:
        return self.meter.peak

    @property
    def slot_leaks(self) -> int:
        """Slots that nobody can have although no lease holds them. One whose idle worker is just
        being closed counts until it is back."""
        with self._changed:
            busy = sum(slot.busy for slot in self._slots)
        return self.meter.leaks + max(busy - self.meter.active, 0)

    def close(self) -> None:
        with self._changed:
            self._closed = True
            self._changed.notify_all()
        self._close_idle()
