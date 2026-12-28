"""Build a disposable reduced /GL image from a closed symbol dependency graph."""
from __future__ import annotations

import os
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.run_scope import compiler_timeout
from core.worker.sandbox_exec import SandboxExec
from core.stamp import short_temp_dir
from formats.base import BinaryImage, FormatError
from formats.pe_coff import parse_pe
from symbols.global_consensus import entry_first
from symbols.readers.map import parse_map

_MACHINE = {"x86_32": ("/MACHINE:X86",), "ppc_xenon_be": ("/MACHINE:PPCBE", "/XEX:NO")}
_FIXED = ("/NOLOGO", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/INCREMENTAL:NO",
          "/LTCG", "/OPT:REF", "/OPT:NOICF", "/OUT:reduced.dll", "/MAP:reduced.map")


@dataclass(frozen=True)
class ReducedImage:
    image: bytes
    map_text: str
    command: tuple[str, ...]
    log: str

    @cached_property
    def binary(self) -> BinaryImage:
        return parse_pe(self.image)

    def bodies(self, sizes: Mapping[str, int]) -> dict[str, bytes]:
        """Read independently sized functions. The next map address only bounds a body.

        An inlined or discarded symbol stays absent so compare_callees can flag it.
        """
        image = self.binary
        symbols = parse_map(self.map_text.encode()).symbols
        found = {}
        for symbol in symbols:
            if symbol.kind != "func" or symbol.name not in sizes:
                continue
            name, size = symbol.name, sizes[symbol.name]
            if name in found or size <= 0 or symbol.size and size > symbol.size:
                raise FormatError(f"ambiguous or invalid reduced extent for {name}")
            section = image.section_at(symbol.va, size)
            start = symbol.va - section.va
            if not section.executable or start + size > len(section.data):
                raise FormatError(f"missing stored code for {name}")
            found[name] = section.data[start:start + size]
        return found


def link_command(
    linker: Path, entry: str, graph: Mapping[str, Iterable[str]], objects: Mapping[str, Path],
    *, arch: str = "x86_32", flags: Iterable[str] = (),
) -> tuple[str, ...]:
    """Keep only reachable objects. /INCLUDE roots the entry, leaving callees free to inline."""
    tool = assert_clean_room_path(linker)
    if tool.name.lower() != "link.exe" or arch not in _MACHINE:
        raise ValueError("expected MSVC link.exe and an Xbox or Xenon target")
    if not re.fullmatch(r"[a-zA-Z_?@$][a-zA-Z_?@$0-9.]*", entry):
        raise ValueError("invalid /INCLUDE symbol")
    extra = tuple(flags)
    for flag in extra:
        # Closed list: no response files, alternate roots, or /OPT:NOREF ballast.
        if not re.fullmatch(r"/(?:BASE:0x[0-9a-f]+|FIXED:NO|DEBUG|PDB:reduced\.pdb)", flag, re.I):
            raise ValueError(f"unsupported reduced link flag: {flag}")
    inputs = {}
    for symbol in entry_first(graph, entry):
        if symbol not in objects:
            raise ValueError(f"no object for {symbol}")
        path = assert_clean_room_path(objects[symbol])
        if path.suffix.lower() != ".obj":
            raise ValueError(f"expected .obj for {symbol}")
        inputs[path] = None
    return (str(tool), *_MACHINE[arch], *extra, *_FIXED, f"/INCLUDE:{entry}", *map(str, inputs))


def link_reduced(
    linker: Path, entry: str, graph: Mapping[str, Iterable[str]], objects: Mapping[str, Path],
    *, arch: str = "x86_32", flags: Iterable[str] = (),
) -> ReducedImage:
    """Link once in a private folder. Return bytes and map for static analysis only."""
    command = link_command(linker, entry, graph, objects, arch=arch, flags=flags)
    tools = Path(command[0]).parent
    with short_temp_dir("ltcg-reduced") as folder:
        env = {k: os.environ[k] for k in ("SystemRoot", "windir") if k in os.environ}
        env.update(PATH=os.pathsep.join((str(tools), str(tools / "1033"))),
                   _MSPDBSRV_ENDPOINT_=folder.name)
        # A server can inherit a pipe and keep it open after link.exe exits.
        log = folder / "link.log"
        with log.open("wb") as output:
            result = SandboxExec.run(command, cwd=folder, env=env, stdout=output, stderr=output,
                                     timeout=compiler_timeout(120))
        messages = log.read_text("latin-1")
        dll, listing = folder / "reduced.dll", folder / "reduced.map"
        if result.returncode or not dll.is_file() or not listing.is_file():
            raise RuntimeError(f"reduced link failed ({result.returncode}): {messages[-2000:]}")
        output = ReducedImage(dll.read_bytes(), listing.read_text("latin-1"), command, messages)
        if output.binary.arch != arch:
            raise FormatError("wrong machine in reduced image")
        return output
