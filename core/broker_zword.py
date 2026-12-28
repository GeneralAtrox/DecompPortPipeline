"""Zword 0.2.7 as a static parser: a content-addressed store and a bounded pool of calls.

A binary is imported once, under its SHA-256, and every later call names that ID. Zword reads
ELF, PE and Mach-O; a PowerPC Mac PEF is given to it as an ELF view of its code and symbols.
The analysed binary is only ever read. Nothing is run but the vetted Zword executable.
"""
from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator, Sequence

from core.worker.sandbox_exec import SandboxExec
from core.cleanroom import assert_clean_room_path
from core.filelock import atomic_write_bytes
from core.ram_brake import RamBrake, SlotMeter
from core.stamp import hash_file
from formats import FormatError, load_binary
from formats.apple import is_macho, is_pef

VERSION = "0.2.7"
TOOL_ROOTS = (Path(r"C:\Tools"),)
ZWORD_DEFAULT = Path(rf"C:\Tools\zword\bin\zword-v{VERSION}-x86_64-pc-windows-msvc\zword.exe")
ZWORD_NAMES = frozenset({"zword.exe", "zword"})
_MAGICS = (b"MZ", b"\x7fELF", b"\x4c\x01", b"XBEH", b"XEX2")  # PEF and Mach-O have own tests
_CALL = re.compile(r"(?<![\w.>])(sub_[0-9a-f]+|_[A-Za-z?][\w$]*)\(")
_ADDRESS = re.compile(r"\b0x([0-9a-f]{5,8})\b")
_TEXT = re.compile(rb"[\t\n\r\x20-\x7e]{4,200}\x00")
_NOT_CALLS = frozenset({"__opaque"})
_STRING_OR_COMMENT = re.compile(r'"(?:\\.|[^"\\])*"|/\*.*?\*/|//[^\n]*', re.DOTALL)
_OPAQUE = re.compile(r"__opaque\([^()]*\)\s*;")


class ToolRefusedError(PermissionError):
    """A path given for an analysis tool is not one of the vetted tools."""


class ZwordError(RuntimeError):
    """Zword gave no pseudocode, or failed."""


def vet_tool(
    path: str | os.PathLike[str], names: frozenset[str], roots: Sequence[Path] = TOOL_ROOTS
) -> Path:
    """The tool's resolved path: a known file name, in a vetted tool folder, that exists."""
    resolved = Path(os.path.realpath(path))
    if resolved.name.lower() not in names:
        raise ToolRefusedError(f"{path} is not a vetted tool; expected {sorted(names)}")
    if not any(resolved.is_relative_to(os.path.realpath(root)) for root in roots):
        raise ToolRefusedError(f"{path} is outside the vetted tool folders {list(map(str, roots))}")
    if not resolved.is_file():
        raise ToolRefusedError(f"{path} does not exist")
    return resolved


def vet_binary(path: str | os.PathLike[str]) -> Path:
    """A program or object to analyse: outside every clean-room repository, and recognisable."""
    source = assert_clean_room_path(path)
    if not source.is_file():
        raise FormatError(f"{path} is not a file")
    with open(source, "rb") as handle:
        head = handle.read(64)
    if not (head.startswith(_MAGICS) or is_pef(head) or is_macho(head)):
        raise FormatError(f"{path} is not a program or object format that can be analysed")
    return source


def elf_view(va: int, code: bytes, symbols: Sequence[tuple[str, int, int]], *, ee=False) -> bytes:
    """A PowerPC or R5900 ELF holding one code section at `va` and its function symbols."""
    order = "<" if ee else ">"
    names, strings, table = b"\0.text\0.symtab\0.strtab\0.shstrtab\0", bytearray(1), bytearray(16)
    for name, address, size in symbols:
        table += struct.pack(order + "IIIBBH", len(strings), address, size, 0x12, 0, 1)
        strings += name.encode("utf-8", "surrogateescape") + b"\0"
    text_at = 52 + 32
    table_at = text_at + len(code)
    strings_at = table_at + len(table)
    names_at = strings_at + len(strings)
    headers_at = (names_at + len(names) + 3) & ~3

    def header(name, kind, flags, address, offset, size, link=0, info=0, entry=0):
        index = names.index(name) if name else 0
        fields = (index, kind, flags, address, offset, size, link, info, 4 if kind else 0, entry)
        return struct.pack(order + "10I", *fields)

    ident = b"\x7fELF\x01" + bytes([1 if ee else 2, 1]) + bytes(9)
    top = struct.pack(order + "HHIIIIIHHHHHH", 2, 8 if ee else 20, 1, va, 52, headers_at,
                      0x20920001 if ee else 0, 52, 32, 1, 40, 5, 4)
    load = struct.pack(order + "8I", 1, text_at, va, va, len(code), len(code), 5, 4)
    body = ident + top + load + code + table + strings + names
    return (
        body.ljust(headers_at, b"\0")
        + header(b"", 0, 0, 0, 0, 0)
        + header(b".text", 1, 6, va, text_at, len(code))
        + header(b".symtab", 2, 0, 0, table_at, len(table), 3, 1, 16)
        + header(b".strtab", 3, 0, 0, strings_at, len(strings))
        + header(b".shstrtab", 3, 0, 0, names_at, len(names))
    )


@dataclass(frozen=True)
class ZwordDecompResult:
    binary_id: str  # SHA-256 of the file that was analysed (of the ELF view for a PEF)
    va: int
    pseudocode: str
    signature: str
    callees: tuple[str, ...]
    strings: tuple[str, ...]
    status: str
    elapsed_ms: float
    name: str = ""


def signature_of(pseudocode: str) -> str:
    for line in pseudocode.splitlines():
        if line.endswith("{") and "(" in line and not line.startswith("//"):
            return line[:-1].strip()
    return ""


def callees_of(pseudocode: str, signature: str) -> tuple[str, ...]:
    body = pseudocode.partition(signature)[2] if signature else pseudocode
    found = dict.fromkeys(m[1] for m in _CALL.finditer(body) if m[1] not in _NOT_CALLS)
    return tuple(found)


def is_placeholder_pseudocode(code: str) -> bool:
    """Whether the text says nothing of what the function does: there is no body, or it holds only
    comments and `__opaque(...)`, an instruction that Zword has no model of. A body with nothing in
    it at all is no placeholder: that is what Zword answers for a function that only returns."""
    # Strings are emptied, since a reason may hold a bracket or `//`.
    plain = _STRING_OR_COMMENT.sub(lambda m: '""' if m[0][0] == '"' else "/**/", code)
    _, opened, rest = plain.partition("{")
    body, closed, _ = rest.rpartition("}")
    if not opened or not closed:
        return True
    left, unmodelled = _OPAQUE.subn("", body)
    is_empty = left.replace("/**/", "").strip() in ("", "return;", "return")
    return is_empty and (unmodelled > 0 or "/**/" in left)


class ZwordPool:
    """Bounded concurrent Zword calls over one content-addressed store."""

    def __init__(
        self,
        store_root: str | os.PathLike[str],
        zword_path: str | os.PathLike[str] = ZWORD_DEFAULT,
        *,
        workers: int = 4,
        rayon_threads: int | None = None,
        ram_brake: RamBrake | None = None,
        timeout_s: float = 60.0,
        tool_roots: Sequence[Path] = TOOL_ROOTS,
    ) -> None:
        if workers < 1:
            raise ValueError("a pool needs at least one worker")
        if rayon_threads is not None and rayon_threads < 1:
            raise ValueError("a call needs at least one thread")
        self.tool = vet_tool(zword_path, ZWORD_NAMES, tool_roots)
        # Zword wants to make `store` and `state` itself, private to this account, so nothing
        # else is put inside them. `state` is its record of the store's folder identity, which
        # would otherwise go to AppData and outlive a deleted store.
        root = assert_clean_room_path(store_root)  # made by the first call that writes
        self.store, self.state, self.views = root / "store", root / "state", root / "views"
        self.ram_brake = ram_brake or RamBrake()
        self.timeout_s = timeout_s
        self.meter = SlotMeter()
        self.imports = self.cache_hits = 0
        self._workers = workers
        # All calls together get the cores once, not each of them all the cores. 0.2.3 does not read
        # the variable that says so; a build of Zword with rayon in it does.
        self._rayon_threads = rayon_threads or max(1, (os.cpu_count() or 4) // workers)
        self._slots = threading.BoundedSemaphore(workers)
        self._lock = threading.Lock()
        self._id_locks: dict[str, threading.Lock] = {}
        self._views: dict[str, str] = {}  # PEF SHA-256 -> ID of its ELF view
        self._images: dict[str, object] = {}  # SHA-256 -> BinaryImage or None, for strings

    @contextmanager
    def _slot(self) -> Iterator[None]:
        self.ram_brake.admit()
        if not self._slots.acquire(timeout=self.timeout_s):
            raise TimeoutError(f"no Zword worker came free in {self.timeout_s} s")
        self.meter.take()
        try:
            yield
        finally:
            self.meter.give()
            self._slots.release()

    def _run(self, arguments: Sequence[str]) -> dict:
        env = {k: v for k, v in os.environ.items() if k != "ZWORD_SYMBOL_PATH"}
        env["ZWORD_STATE_DIR"] = str(self.state)
        env["RAYON_NUM_THREADS"] = str(self._rayon_threads)
        command = [str(self.tool), *arguments, "--store", str(self.store)]
        with self._slot():
            self.store.parent.mkdir(parents=True, exist_ok=True)
            try:
                done = SandboxExec.run(
                    command, capture_output=True, timeout=self.timeout_s, env=env
                )
            except subprocess.TimeoutExpired as error:
                raise ZwordError(f"zword {arguments[0]} exceeded {self.timeout_s} s") from error
        text = done.stdout.decode("utf-8", "replace")
        try:
            return json.loads(text)
        except json.JSONDecodeError as error:
            said = done.stderr.decode("utf-8", "replace")[-400:]
            raise ZwordError(f"zword {arguments[0]} gave code {done.returncode}: {said}") from error

    def _import(self, path: Path, digest: str) -> str:
        with self._lock:
            lock = self._id_locks.setdefault(digest, threading.Lock())
        with lock:
            if (self.store / "objects" / digest[:2] / digest / "input.bin").is_file():
                with self._lock:
                    self.cache_hits += 1
                return digest
            answer = self._run(["import", str(path)])
            if answer.get("binary_id") != digest:
                raise ZwordError(f"{path} was not imported as {digest}: {answer}")
            with self._lock:
                self.imports += 1
            return digest

    def ensure_imported(
        self, binary_path: str | os.PathLike[str], digest: str | None = None
    ) -> str:
        """The artifact ID that stands for this file's bytes, importing them if they are new.

        `digest` is the file's SHA-256, where the caller has just computed it."""
        source = vet_binary(binary_path)
        digest = digest or hash_file(source)
        with open(source, "rb") as handle:
            if not is_pef(handle.read(12)):
                return self._import(source, digest)
        with self._lock:
            lock = self._id_locks.setdefault(f"view:{digest}", threading.Lock())
        with lock:
            view = self.views / f"{digest}.elf"
            if not view.is_file():
                image = load_binary(source)
                code = next(s for s in image.sections if s.executable)
                symbols = [
                    (s.name, s.va, s.size)
                    for s in image.symbols
                    if s.is_function and s.size and s.section == code.name
                ]
                self.views.mkdir(parents=True, exist_ok=True)
                atomic_write_bytes(view, elf_view(code.va, code.data, symbols))
            if digest not in self._views:
                self._views[digest] = hash_file(view)
        return self._import(view, self._views[digest])

    def decompile_function(
        self,
        binary_path: str | os.PathLike[str],
        va: int,
        *,
        assume_entry: bool = True,
        digest: str | None = None,
    ) -> ZwordDecompResult:
        """Pseudocode of the function at `va`. `assume_entry` says that `va` is known to start
        one, which spares Zword from indexing the whole image."""
        if va < 0:
            raise ValueError("an address is not negative")
        start = time.perf_counter()
        digest = digest or hash_file(vet_binary(binary_path))
        artifact = self.ensure_imported(binary_path, digest)
        arguments = ["decompile", artifact, f"0x{va:x}", "--budget-ms", "30000"]
        answer = self._run(arguments + (["--assume-entry"] if assume_entry else []))
        code = answer.get("pseudocode")
        if not code:
            why = answer.get("message") or answer.get("status") or "no answer"
            raise ZwordError(f"no pseudocode at {va:#x}: {why}")
        if is_placeholder_pseudocode(code):
            raise ZwordError(f"placeholder-only pseudocode at {va:#x}")
        signature = signature_of(code)
        return ZwordDecompResult(
            binary_id=artifact,
            va=va,
            pseudocode=code,
            signature=signature,
            callees=callees_of(code, signature),
            strings=self._strings(binary_path, digest, code),
            status=answer.get("status", ""),
            elapsed_ms=(time.perf_counter() - start) * 1000,
            name=answer.get("function", {}).get("name", ""),
        )

    def _strings(
        self, binary_path: str | os.PathLike[str], digest: str, code: str
    ) -> tuple[str, ...]:
        """Text that the constants in the pseudocode point to, read from the image itself."""
        addresses = dict.fromkeys(int(m[1], 16) for m in _ADDRESS.finditer(code))
        if not addresses:
            return ()
        image = self._image(binary_path, digest)
        if image is None:
            return ()
        found = []
        for address in addresses:
            for section in image.sections:
                offset = address - section.va
                if not section.executable and 0 <= offset < len(section.data):
                    if text := _TEXT.match(section.data, offset):
                        found.append(text[0][:-1].decode("ascii"))
        return tuple(dict.fromkeys(found))

    def _image(self, binary_path: str | os.PathLike[str], digest: str):
        with self._lock:
            if digest not in self._images:
                try:
                    self._images[digest] = load_binary(binary_path)
                except FormatError:
                    self._images[digest] = None  # an object file has no addresses to read
            return self._images[digest]
