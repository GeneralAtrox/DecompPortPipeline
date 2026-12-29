"""Which compiler made an object file, a program or one function.

Records that name the compiler count for most; then what the code shows. A program is often made
of objects from several compilers, so its answer is only the most common one, and code that shows
something else wins for its own unit.
"""
from __future__ import annotations

import dataclasses
import os
from pathlib import Path
from types import MappingProxyType
from typing import Callable, Iterable, Mapping

from compilers.msvc import msvc6, modern as msvc_modern
from compilers import mwcc
from compilers.callees import variadic_imports
from compilers.clues import (
    UNKNOWN,
    Clue,
    CompilerFingerprint as CompilerFingerprint,
    combine,
    covers,
)
from compilers.msvc.rich import compilers_in, linker_version, object_tool
from core.cleanroom import assert_clean_room_path
from core.schema import SliceRecord
from formats import XexUnsupportedError, load_binary, load_object
from formats.base import BinaryImage, FormatError
from formats.coff_ppc import ARCH as XENON
from formats.object_unit import ObjectUnit
from formats.xbox_xbe_xex import is_xex, xex_program

IsAvailable = Callable[[str], bool]
_INHERITED = 0.6  # how much of a program's certainty holds for a unit that shows nothing itself


def _with_gap(
    found: CompilerFingerprint, is_available: IsAvailable | None
) -> CompilerFingerprint:
    """Cap the unit at Mode B where its compiler is missing. Without a registry to ask, only the
    compiler that is known to be nowhere is treated as missing."""
    if found.compiler_id == "unknown":
        return found
    missing = (
        found.compiler_id == msvc6.RTM_SP3
        if is_available is None
        else not is_available(found.compiler_id)
    )
    if not missing:
        return found
    reason = f"no compiler {found.compiler_id} is in the registry"
    if found.compiler_id == msvc6.RTM_SP3:
        reason = msvc6.GAP_REASON
    return dataclasses.replace(found, mode_cap="mode_b", compiler_gap_reason=reason)


def _inherited(program: CompilerFingerprint | None) -> list[Clue]:
    if program is None or program.compiler_id == "unknown":
        return []
    text = f"most of the program was made by {program.compiler_id}"
    return [Clue(program.compiler_id, program.family, _INHERITED * program.confidence, text)]


def _x86_clues(
    code: bytes,
    records: Iterable[SliceRecord],
    literals: Iterable[str],
    program: CompilerFingerprint | None,
    names: Mapping[int, str],
) -> list[Clue]:
    """What a unit without a record of its compiler shows. The program's own verdict makes it
    more precise, unless the unit says something else."""
    clues = msvc_modern.code_clues(code) + msvc6.literal_clues(literals)
    inherited = _inherited(program)
    if all(clue.compiler_id.startswith("msvc6.") for clue in clues):
        slots = frozenset(program.variadic_imports or ()) if program else frozenset()
        used = {program.compiler_id, *(program.linked or ())} if program else set()
        clues += msvc6.pop_clues(records, bool(clues), used, names, slots)
    fits = all(covers(own.compiler_id, clue.compiler_id) for own in clues for clue in inherited)
    return clues + inherited if fits else clues


def _mingw(data: bytes) -> list[Clue]:
    if b"GCC: " in data and b"mingw" in data.lower():
        return [Clue("mingw_gcc_x64", "unknown", 0.8, "MinGW runtime and GCC signature")]
    return []


def fingerprint_object(
    unit: ObjectUnit,
    program: CompilerFingerprint | None = None,
    is_available: IsAvailable | None = None,
    *,
    data: bytes = b"",
) -> CompilerFingerprint:
    """`program` is the verdict on the program the object belongs to, if that is known. `data` is
    the file, for the records in it that are no part of the program."""
    if unit.arch == XENON:
        clues = msvc_modern.xenon_object_clues(unit) or _inherited(program)
        return _with_gap(combine(clues), is_available)
    if unit.arch == "ppc_32_be":
        clues = mwcc.comment_clues(data) or mwcc.object_clues(unit) or _inherited(program)
        return _with_gap(combine(clues), is_available)
    if not unit.arch.startswith("x86"):
        return UNKNOWN
    clues = msvc_modern.intel_clues(unit)
    tool = object_tool(unit)
    if not clues and tool and tool.compiler_id:
        text = f"@comp.id names tool {tool.product}, build {tool.build}"
        name = tool.x64_id if unit.arch == "x86_64" else tool.compiler_id
        clues.append(Clue(name, "msvc", 0.99, text))
    if not clues and unit.arch == "x86_64":
        clues = _mingw(data) if unit.format_name == "coff" else []
        return _with_gap(combine(clues or _inherited(program)), is_available)
    if not clues:
        code = b"".join(section.data for section in unit.sections if section.executable)
        literals = [symbol.name for symbol in unit.symbols]
        clues = _x86_clues(code, msvc6.functions_of(unit), literals, program, {})
    return _with_gap(combine(clues), is_available)


def fingerprint_functions(
    records: Iterable[SliceRecord],
    program: CompilerFingerprint | None = None,
    is_available: IsAvailable | None = None,
    *,
    names: Mapping[int, str] = MappingProxyType({}),
) -> CompilerFingerprint:
    """The unit that `records`, functions cut from a linked program, came from.

    Give the whole unit: one function seldom shows enough. `names` has the program's functions
    by address, where a map gives them.
    """
    records = list(records)
    clues: list[Clue] = []
    if records and records[0].arch == "x86_32":
        code = b"".join(record.raw_bytes for record in records)
        literals = [site.target_name for record in records for site in record.relocs]
        clues = _x86_clues(code, records, literals, program, names)
    elif records and records[0].arch == "ppc_32_be":
        clues = mwcc.section_clues((record.raw_bytes for record in records), 1)
    return _with_gap(combine(clues or _inherited(program)), is_available)


def fingerprint_image(
    data: bytes, image: BinaryImage | None, is_available: IsAvailable | None = None
) -> CompilerFingerprint:
    """The compiler that made most of a program. `data` is the file that `image` was read from.

    An Xbox 360 program names its development kit even where the rest is encrypted and `image`
    is None."""
    clues = msvc_modern.xbox_clues(data)
    linked: tuple[str, ...] | None = None
    slots: tuple[int, ...] | None = None
    if image is None:
        return _with_gap(combine(clues), is_available)
    if image.arch == XENON:
        pe = xex_program(data) if is_xex(data) else data
        clues = msvc_modern.xenon_clues(pe) or clues
        linked = tuple(sorted(compilers_in(pe))) or None
    elif not clues and image.arch == "ppc_32_be":
        clues = mwcc.image_clues(image)
    elif not clues and image.arch.startswith("x86") and image.format_name == "pe":
        counts = compilers_in(data)
        if counts:
            name, objects = counts.most_common(1)[0]
            share = objects / counts.total()
            text = f"the Rich header counts {objects} of {counts.total()} C and C++ objects for it"
            clues.append(Clue(name, "msvc", 0.5 + 0.49 * share, text))
            linked = tuple(sorted(counts))
        x64 = image.arch == "x86_64"
        if x64 and not counts:
            clues += _mingw(data)
        slots = None if x64 else variadic_imports(data) or None
        clues += msvc_modern.linker_clue(linker_version(data), x64=x64)
        for section in (() if x64 else image.sections):
            if section.executable:
                clues += msvc_modern.code_clues(section.data)
    found = dataclasses.replace(combine(clues), linked=linked, variadic_imports=slots)
    return _with_gap(found, is_available)


def fingerprint_file(
    path: str | os.PathLike[str], is_available: IsAvailable | None = None
) -> CompilerFingerprint:
    """An object file or a program. The file is only read, never run."""
    source: Path = assert_clean_room_path(path)
    data = source.read_bytes()
    try:
        unit = load_object(source)
    except FormatError:
        pass
    else:
        return fingerprint_object(unit, None, is_available, data=data)
    try:
        image = load_binary(source)
    except XexUnsupportedError:
        image = None
    return fingerprint_image(data, image, is_available)
