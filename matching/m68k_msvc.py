"""This machine's Visual C++ for the MC68000 harness: found, vetted, and run in one folder.

It needs neither headers of Windows nor of the C library, since the harness brings its own
declarations. Nothing of the caller's environment reaches it.
"""
from __future__ import annotations

import functools
import os
import subprocess
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Sequence

from core.broker_zword import vet_tool
from core.process_tree import ProcessTree
from core.stamp import compiler_identity_stamp
from matching.multi_ver import CompilerUnavailable
from modes.mode_c_zword import VISUAL_STUDIO

WINDOWS_KITS = Path(r"C:\Program Files (x86)\Windows Kits\10\Lib")
FLAGS = ("/nologo", "/O2", "/std:c11", "/GS-", "/MT")
STRICT = ("/W4", "/WX")
COMPILE_LIMIT_S = 60.0
WORKERS = 2  # compilers at the same time
_free = threading.Condition()
_running = 0


@dataclass(frozen=True)
class Toolset:
    compiler: Path
    libraries: tuple[Path, ...]

    @functools.cached_property
    def stamp(self) -> str:
        tools = self.compiler.parent
        return compiler_identity_stamp([self.compiler, tools / "c1.dll", tools / "c2.dll"])


def _version(path: Path) -> tuple[int, ...]:
    return tuple(int(part) if part.isdigit() else 0 for part in path.name.split("."))


@functools.lru_cache(maxsize=1)
def installed_toolset() -> Toolset:
    """The newest compiler that is whole, with the newest kit that has its libraries."""
    tools = VISUAL_STUDIO.glob("*/*/VC/Tools/MSVC/*")
    for version in sorted(tools, key=_version, reverse=True):
        compiler, runtime = version / "bin/Hostx64/x64/cl.exe", version / "lib/x64"
        if not (compiler.is_file() and (runtime / "libcmt.lib").is_file()):
            continue
        for kit in sorted(WINDOWS_KITS.glob("10.*"), key=_version, reverse=True):
            parts = kit / "um/x64", kit / "ucrt/x64"
            if (parts[0] / "kernel32.lib").is_file() and (parts[1] / "libucrt.lib").is_file():
                vetted = vet_tool(compiler, frozenset({"cl.exe"}), (VISUAL_STUDIO,))
                return Toolset(vetted, (runtime, *parts))
    raise CompilerUnavailable("this machine has no Visual C++ for x64 with the libraries of a Windows kit")


def _environment(tools: Toolset, folder: Path) -> dict[str, str]:
    found = {name: os.environ[name] for name in ("SystemRoot", "windir") if name in os.environ}
    return found | {"PATH": str(tools.compiler.parent), "TEMP": str(folder), "TMP": str(folder)}


@contextmanager
def _slots(count: int) -> Iterator[None]:
    """Waits until `count` more compilers may run, whichever threads the others belong to."""
    global _running
    with _free:
        _free.wait_for(lambda: _running + count <= WORKERS)
        _running += count
    try:
        yield
    finally:
        with _free:
            _running -= count
            _free.notify_all()


def run_compiler(tools: Toolset, folder: Path, arguments: Sequence[str]) -> tuple[int, str]:
    """The exit code and the messages. After a timeout all that the compiler started ends too."""
    log = folder / "log.txt"
    command = [str(tools.compiler), *arguments]
    many = any(argument.startswith("/MP") for argument in arguments)
    with _slots(WORKERS if many else 1), open(log, "wb") as output:
        try:
            process = subprocess.Popen(
                command, cwd=folder, env=_environment(tools, folder), stdin=subprocess.DEVNULL,
                stdout=output, stderr=subprocess.STDOUT, shell=False,
            )  # fmt: skip
        except OSError as error:
            raise CompilerUnavailable(f"cl.exe cannot start: {error}") from error
        tree = ProcessTree(process, folder)
        try:
            code = process.wait(timeout=COMPILE_LIMIT_S)
        except BaseException as error:
            tree.kill()
            if not isinstance(error, subprocess.TimeoutExpired):
                raise
            raise CompilerUnavailable(f"cl.exe: no result after {COMPILE_LIMIT_S:g} s") from None
        finally:
            tree.close()
    return code, log.read_bytes().decode("latin-1").strip()


def link_arguments(tools: Toolset, program: str, objects: Sequence[str]) -> list[str]:
    paths = [f"/LIBPATH:{path}" for path in tools.libraries]
    return [*objects, f"/Fe:{program}", "/link", "/INCREMENTAL:NO", *paths, "kernel32.lib"]
