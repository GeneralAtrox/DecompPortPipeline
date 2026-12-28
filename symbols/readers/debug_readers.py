"""One entry point for every debug and map format: `read_debug_file`.

The format is told from the file's own bytes. Files are only ever read, never run, and never
from a clean-room repository.
"""
from __future__ import annotations

import dataclasses
import io
import os
import struct
from pathlib import Path

from elftools.common.exceptions import DWARFError, ELFError
from elftools.construct import ConstructError
from elftools.elf.elffile import ELFFile

from core.cleanroom import assert_clean_room_path
from formats import load_binary
from formats.apple import is_macho, is_pef
from formats.base import FormatError
from symbols.readers.debug_model import (
    Collector, DebugExtraction, DebugFormatError, DebugSymbol,
    DebugField as DebugField, DebugLocal as DebugLocal, DebugType as DebugType,
)  # fmt: skip
from symbols.readers.dwarf1 import read_dwarf1
from symbols.readers.dwarf import add_symtab, cu_versions, dwarf5_fallback, read_dwarf
from symbols.readers.map import parse_map
from symbols.readers.pdb_msf import MAGIC_2, MAGIC_7
from symbols.readers.pdb import parse_pdb
from symbols.readers.psyq import MAGIC as PSYQ_MAGIC, parse_psyq
from symbols.readers.stabs_mdebug import elf_stabs, macho_stabs, read_mdebug, read_stabs

_DAMAGE = (
    struct.error, IndexError, KeyError, ValueError, TypeError, AttributeError, OverflowError,
    AssertionError, MemoryError, RecursionError, ELFError, DWARFError,
    ConstructError,
)  # fmt: skip


def _section(elf: ELFFile, name: str):
    section = elf.get_section_by_name(name)
    if section is None or section["sh_type"] == "SHT_NOBITS" or not section["sh_size"]:
        return None
    return section


def _open_elf(data: bytes) -> ELFFile:
    """pyelftools reads a section that the file cuts short without complaint, so check first."""
    elf = ELFFile(io.BytesIO(data))
    for section in elf.iter_sections():
        end = section["sh_offset"] + section["sh_size"]
        if section["sh_type"] != "SHT_NOBITS" and end > len(data):
            raise DebugFormatError(f"truncated: section {section.name} runs past the file")
    return elf


def _read_elf(
    data: bytes, path: Path, zword_path: str | None, dwarfdump_path: str | None
) -> DebugExtraction:
    elf, found, kinds = _open_elf(data), Collector(), []
    little = elf.little_endian
    if info := _section(elf, ".debug_info"):
        versions = cu_versions(info.data(), little)
        if not versions:
            raise DebugFormatError(".debug_info holds no compile unit")
        if max(versions) >= 5:
            dwarf5_fallback(path, found, zword_path, dwarfdump_path)
            kinds.append("dwarf5")
        else:
            read_dwarf(elf, found)
            kinds.append("dwarf")
    elif debug := _section(elf, ".debug"):
        line = _section(elf, ".line")
        read_dwarf1(debug.data(), line.data() if line else b"", little, found)
        kinds.append("dwarf1")
    if (stab := _section(elf, ".stab")) and (strings := _section(elf, ".stabstr")):
        read_stabs(elf_stabs(stab.data(), strings.data(), little), found)
        kinds.append("stabs")
    if mdebug := _section(elf, ".mdebug"):
        read_mdebug(data, mdebug["sh_offset"], little, found)
        kinds.append("mdebug")
    if add_symtab(elf, found):
        kinds.append("symtab")
    if not found.symbols and not found.types:
        raise DebugFormatError("no debug information and no symbols (stripped)")
    return found.result("elf_" + "_".join(kinds))


def _image_symbols(path: Path, found: Collector) -> None:
    """Names that the loader itself reads: PEF traceback tables and exports, Mach-O symbols."""
    image = load_binary(path)
    executable = {s.index: s.executable for s in image.sections}
    known = {s.va for s in found.symbols.values()}
    for symbol in image.symbols:
        if symbol.section_index is None or not symbol.name or symbol.va in known:
            continue
        code = symbol.is_function or executable.get(symbol.section_index, False)
        found.symbol(
            DebugSymbol(symbol.name, symbol.va, symbol.size, "func" if code else "data",
                        symbol.section or "")  # fmt: skip
        )


def _read_apple(data: bytes, path: Path) -> DebugExtraction:
    found = Collector()
    if not is_pef(data):
        read_stabs(macho_stabs(data), found)
    stabs = bool(found.symbols)
    _image_symbols(path, found)
    if not found.symbols:
        raise DebugFormatError("no traceback tables, stabs or symbols")
    kind = "apple_pef" if is_pef(data) else "macho_stabs" if stabs else "macho_symbols"
    return found.result(kind)


def _dispatch(
    data: bytes, path: Path, zword_path: str | None, dwarfdump_path: str | None
) -> DebugExtraction:
    if data.startswith((MAGIC_7, MAGIC_2)):
        return parse_pdb(data)
    if data.startswith(b"Microsoft C/C++"):
        raise DebugFormatError("a program database of an unsupported or damaged kind")
    if data.startswith(PSYQ_MAGIC):
        return parse_psyq(data)
    if data.startswith(b"\x7fELF"):
        return _read_elf(data, path, zword_path, dwarfdump_path)
    if is_pef(data) or is_macho(data):
        return _read_apple(data, path)
    return parse_map(data)


def read_debug_file(
    path: str | os.PathLike[str],
    *,
    zword_path: str | None = None,
    dwarfdump_path: str | None = None,
) -> DebugExtraction:
    """Symbols and types of one debug or map file.

    `zword_path` and `dwarfdump_path` serve DWARF 5 only: None picks the installed tool, an empty
    string uses none. Raises DebugFormatError for a damaged or unknown file.
    """
    source = assert_clean_room_path(path)
    data = source.read_bytes()
    if not data:
        raise DebugFormatError(f"{source}: empty file")
    try:
        result = _dispatch(data, source, zword_path, dwarfdump_path)
    except FormatError as error:
        raise DebugFormatError(f"{source}: {error}") from error
    except _DAMAGE as error:
        raise DebugFormatError(f"{source}: damaged file: {error!r}") from error
    return dataclasses.replace(result, source_path=str(source))
