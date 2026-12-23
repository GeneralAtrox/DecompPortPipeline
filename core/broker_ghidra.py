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
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Protocol, Sequence

import psutil

from core.broker_zword import TOOL_ROOTS, ToolRefusedError, vet_binary, vet_tool
from core.ram_brake import RamBrake, SlotMeter
from core.stamp import short_temp_path

GHIDRA_DEFAULT = Path(r"C:\Tools\ghidra_12.1.2_PUBLIC_20260605")
HEADLESS_NAMES = frozenset({"analyzeheadless.bat", "analyzeheadless"})
_CMD_SPECIAL = set('&|<>^%!"\r\n')  # a .bat is run by cmd.exe, which reads these itself
_MARK = "DPSERVE "

_SERVER = """\
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Base64;

public class DpServe extends GhidraScript {
  public void run() throws Exception {
    DecompInterface decompiler = new DecompInterface();
    decompiler.openProgram(currentProgram);
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"));
    reply("READY", currentProgram.getName());
    String line;
    while ((line = in.readLine()) != null && !line.equals("quit")) {
      try {
        Address at = toAddr(Long.decode(line.trim()));
        Function function = getFunctionAt(at);
        if (function == null) {
          new DisassembleCommand(at, null, true).applyTo(currentProgram, monitor);
          new CreateFunctionCmd(at).applyTo(currentProgram, monitor);
          function = getFunctionAt(at);
        }
        if (function == null) { reply("ERR", "no function at " + line); continue; }
        DecompileResults result = decompiler.decompileFunction(function, 30, monitor);
        if (result.getDecompiledFunction() == null) reply("ERR", result.getErrorMessage());
        else reply("OK", result.getDecompiledFunction().getC());
      } catch (Exception error) {
        reply("ERR", error.toString());
      }
    }
    decompiler.dispose();
  }

  private void reply(String status, String text) throws Exception {
    String body = Base64.getEncoder().encodeToString(text.getBytes("UTF-8"));
    System.out.println("DPSERVE " + status + " " + body);
    System.out.flush();
  }
}
"""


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


def kill_tree(process: subprocess.Popen) -> None:
    """End a process this module started, and what it started, by their PIDs."""
    try:
        children = psutil.Process(process.pid).children(recursive=True)
    except psutil.NoSuchProcess:
        children = []
    for child in children:
        try:
            child.kill()
        except psutil.NoSuchProcess:
            pass
    process.kill()
    psutil.wait_procs(children, timeout=10)
    process.wait(timeout=10)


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
        (folder / "scripts" / "DpServe.java").write_text(_SERVER, encoding="utf-8")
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
        threading.Thread(target=self._pump, args=(self._process,), daemon=True).start()
        try:
            self._reply(self.start_timeout_s)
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
        process, self._process = self._process, None
        if process is not None and process.poll() is None:
            try:
                process.stdin.write("quit\n")
                process.stdin.close()
                process.wait(timeout=20)
            except (OSError, subprocess.TimeoutExpired):
                kill_tree(process)
        if self._folder is not None:
            shutil.rmtree(self._folder, ignore_errors=True)
            self._folder = None


@dataclass(eq=False)
class _Slot:
    backend: SlotBackend | None = None
    key: str | None = None
    busy: bool = False
    closing: bool = False  # busy because its idle worker is being closed, not because of a lease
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
        deadline = time.monotonic() + timeout
        self.ram_brake.admit(timeout)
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
                with self._changed:
                    slot.busy, slot.used = False, next(self._clock)
                    self.meter.give()
                    self._changed.notify_all()

    def _drop(self, slot: _Slot) -> None:
        backend, slot.backend, slot.key = slot.backend, None, None
        if backend is not None:
            backend.close()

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
                slot.busy = slot.closing = True  # nobody leases it while it closes
        for slot in idle:
            try:
                self._drop(slot)
            finally:
                with self._changed:
                    slot.busy = slot.closing = False
                    self._changed.notify_all()
        return len(idle)

    @property
    def active_slots(self) -> int:
        return self.meter.active

    @property
    def peak_slots(self) -> int:
        return self.meter.peak

    @property
    def slot_leaks(self) -> int:
        with self._changed:
            busy = sum(slot.busy and not slot.closing for slot in self._slots)
        return self.meter.leaks + max(busy - self.meter.active, 0)

    def close(self) -> None:
        with self._changed:
            self._closed = True
            self._changed.notify_all()
        self._close_idle()
