"""Compile C with the real mwcceppc: the Dolphin SDK's sources, and units of a dtk workspace.

The originals are only read. Every source is written to a temp folder of its own.
"""
from __future__ import annotations

import hashlib
import re
import threading
import time
from collections.abc import Mapping
from concurrent.futures import Future
from dataclasses import dataclass, field
from pathlib import Path

from core.headers.compile import HeaderCompiler
from core.stamp import short_temp_dir
from formats import FormatError, ObjectUnit, load_object
from matching.multi_ver import CompileError, run_compiler
from projects.dtk.layout import DtkVersion
from projects.dtk.tools import toolchain

SDK_COMPILER = "mwcc_2.3.3"  # GC 1.2.5n
_SIGNED = re.compile(r"src/(?:dvd/|demo/|mtx/mtx(?:44)?\.c|card/CARD(?:Rename|Open)\.c)")
_LOWER = re.compile(r"src/exi/EXIBios\.c")
_TARGET = ("-nodefaults", "-proc", "gekko", "-fp", "hard", "-Cpp_exceptions", "off", "-enum", "int")
_OUTPUT = ("{src}", "-o", "{obj}")
# For workspaces whose units include `gc_types.h` from a tool that is not among their files.
TYPES_HEADER = """\
#ifndef GC_TYPES_H
#define GC_TYPES_H
typedef signed char s8;
typedef unsigned char u8;
typedef signed short s16;
typedef unsigned short u16;
typedef signed long s32;
typedef unsigned long u32;
typedef signed long long s64;
typedef unsigned long long u64;
typedef float f32;
typedef double f64;
typedef int BOOL;
#define TRUE 1
#define FALSE 0
#define NULL ((void *)0)
#endif
"""


def sdk_compiler(root: Path, source: str, revision: int = 0) -> HeaderCompiler:
    """The release compile of the SDK's Makefile for `source`, a path from its root."""
    flags = [
        "-c", "-O3,p" if _LOWER.match(source) else "-O4,p", "-inline", "auto", "-DRELEASE", "-sym", "on",
        "-char", "signed" if _SIGNED.match(source) else "unsigned", *_TARGET, "-warn", "pragmas",
        "-requireprotos", "-pragma", "cats off", "-D__GEKKO__", f"-DSDK_REVISION={revision}",
        "-I-", "-Iinclude", "-Iinclude/libc", "-ir", "src", *_OUTPUT,
    ]  # fmt: skip
    return HeaderCompiler(
        "gc", toolchain(SDK_COMPILER), tuple(flags), working_dir=root, source_name=Path(source).name
    )  # fmt: skip


def workspace_compiler(version: DtkVersion, source: Path, types: Path) -> HeaderCompiler:
    """The compile that the workspace's own project.json gives, with the headers beside the source."""
    headers = (types, *sorted(source.parent.glob("*.h")))
    flags = ("-c", "-lang=c", *version.cflags, "-I{tmp}", *_OUTPUT)
    return HeaderCompiler(
        "gc", toolchain(str(version.compiler)), flags, support_files=headers, source_name=source.name
    )  # fmt: skip


def headers_stamp(folders: Mapping[str, Path]) -> str:
    """The content of every header below the folders."""
    digest = hashlib.sha256()
    for name, folder in sorted(folders.items()):
        for path in sorted(folder.rglob("*.h")):
            text = path.read_bytes()
            digest.update(f"{name}/{path.relative_to(folder).as_posix()}\0{len(text)}\0".encode() + text)
    return digest.hexdigest()


@dataclass(frozen=True)
class Compiled:
    """`unit` is None if it did not compile, for the reason in `error`. `data` is the object file."""

    unit: ObjectUnit | None
    seconds: float
    error: str = ""
    data: bytes = field(default=b"", repr=False)


@dataclass
class SourceCompiler:
    """Compiles each text of a source once, however many of its functions are asked for."""

    compilers: Mapping[str, HeaderCompiler]  # by source
    compiles: int = 0
    _done: dict[tuple[str, str], Future[Compiled]] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def compile(self, source: str, text: bytes) -> Compiled:
        key = (source, hashlib.sha256(text).hexdigest())
        with self._lock:
            future, is_mine = self._done.get(key), False
            if future is None:
                future = self._done[key] = Future()
                is_mine, self.compiles = True, self.compiles + 1
        if is_mine:
            try:
                future.set_result(self._run(source, text))
            except BaseException as error:
                future.set_exception(error)
        return future.result()

    def _run(self, source: str, text: bytes) -> Compiled:
        started = time.perf_counter()
        with short_temp_dir(f"gc:{source}:{hashlib.sha256(text).hexdigest()}") as folder:
            try:
                path = run_compiler(self.compilers[source], text, folder)
                unit, error, data = load_object(path), "", path.read_bytes()
            except (CompileError, FormatError) as problem:
                unit, error, data = None, str(problem), b""
        return Compiled(unit, time.perf_counter() - started, error, data)
