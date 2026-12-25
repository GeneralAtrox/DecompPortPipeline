"""Visual C++ 7.0 and later, the Xbox and Xbox 360 compilers, and Intel C++ 5."""
from __future__ import annotations

import re
import struct

from compilers.clues import Clue
from compilers.rich import object_tool, xenon_compiler_id, xenon_objects
from formats import xbox_xbe_xex
from formats.base import FormatError
from formats.object_unit import ObjectUnit

# The linker that ships with a compiler; a program is usually linked by its own compiler's.
LINKERS = {
    (6, 0): "msvc6.x", (7, 0): "msvc7.0", (7, 10): "msvc7.1", (8, 0): "msvc8.0",
    (9, 0): "msvc9.0", (10, 0): "msvc10.0", (11, 0): "msvc11.0", (12, 0): "msvc12.0",
}  # fmt: skip

# /GS mixes the cookie with the return address in 7.0 and 7.1, and with ebp or esp from 8.0 on.
_COOKIE_7 = re.compile(rb"\xa1....\x33\x45\x04", re.DOTALL)
_COOKIE_8 = re.compile(rb"\xa1....\x33[\xc4\xc5]\x89[\x45\x44\x84]", re.DOTALL)
_MIN_COOKIES = 3
# Visual C++ 7.1 and later call this helper instead of setting up `__try` in each function.
_SEH_PROLOG = re.compile(rb"\x68....\x64\xa1\0\0\0\0\x50\x8b\x44\x24\x10\x89\x6c\x24\x10", re.S)

_INTEL = re.compile(rb"Intel\(R\) C\+\+ Compiler[^\0\"]{0,60}Version (\d+)\.(\d+)(?:\.(\d+))?")


def code_clues(code: bytes) -> list[Clue]:
    """What x86 machine code alone shows about compilers from 7.0 on."""
    clues = []
    old, new = len(_COOKIE_7.findall(code)), len(_COOKIE_8.findall(code))
    if old >= _MIN_COOKIES and old > new:
        text = f"{old} /GS prologues mix the cookie with the return address, as 7.0 and 7.1 do"
        clues.append(Clue("msvc7.x", "msvc", 0.8, text))
    elif new >= _MIN_COOKIES:
        text = f"{new} /GS prologues mix the cookie with a stack register, as 8.0 and later do"
        clues.append(Clue("msvc8.0+", "msvc", 0.6, text))
    if _SEH_PROLOG.search(code):
        text = "the __SEH_prolog helper of 7.0 and later is linked in"
        clues.append(Clue("msvc7.0+", "msvc", 0.3, text))
    return clues


def linker_clue(version: tuple[int, int] | None) -> list[Clue]:
    if version is None:
        return []
    major, minor = version
    name = LINKERS.get(version) or ("msvc14.x" if major == 14 else None)
    if name is None:
        return []
    return [Clue(name, "msvc", 0.5, f"linked by a version {major}.{minor:02d} linker")]


def intel_clues(unit: ObjectUnit) -> list[Clue]:
    """Intel C++ names itself in `.comment`, or in a linker directive in the `.drectve` section."""
    clues = []
    for section in unit.sections:
        if section.name not in (".comment", ".drectve"):
            continue
        for match in _INTEL.finditer(section.data):
            major, minor = int(match[1]), int(match[2])
            name = "icc5.0.1" if (major, minor) == (5, 0) else f"icc{major}.{minor}"
            text = f"{section.name} says {match[0].decode('latin-1')!r}"
            clues.append(Clue(name, "icc", 0.99, text))
    names = [section.name for section in unit.sections]
    if ".data1" in names and any(s.name.startswith("___sti__") for s in unit.symbols):
        text = "constants are in .data1 and static constructors are named ___sti__"
        clues.append(Clue("icc5.0.1", "icc", 0.7, text))
    return clues


def xbox_clues(data: bytes) -> list[Clue]:
    """Console programs name the development kit; its compiler came with it."""
    if xbox_xbe_xex.is_xbe(data):
        builds = _xbe_libraries(data)
        crt = builds.get("LIBCMT") or builds.get("LIBCMTD") or builds.get("XAPILIB")
        if crt:
            text = f"linked with the C library of Xbox development kit {crt}"
            return [Clue(f"xdk_{crt}", "msvc_xbox", 0.9, text)]
        return [Clue("xdk_x", "msvc_xbox", 0.5, "an Xbox program that lists no libraries")]
    if xbox_xbe_xex.is_xex(data):
        metadata = xbox_xbe_xex.read_xex(data)
        versions = {library.version for library in metadata.libraries}
        text = "an Xbox 360 program"
        # Visual C++ 10 lists itself among the libraries. Its code generator is what counts.
        tools = [row.build for row in metadata.static_libraries if row.name == "C2"]
        if tools:
            text += f" that lists its code generator, 16.00.{tools[0]}"
            return [Clue(f"x360_1600_{tools[0]}", "msvc_xenon", 0.95, text)]
        builds = sorted({version >> 8 & 0xFFFF for version in versions})
        if builds:
            text += f" that imports system libraries of kit build {builds[-1]}"
            return [Clue(f"xenon_xdk_{builds[-1]}", "msvc_xenon", 0.9, text)]
        return [Clue("xenon_xdk_x", "msvc_xenon", 0.5, text)]
    return []


def xenon_clues(data: bytes) -> list[Clue]:
    """The compilers of an unpacked Xbox 360 program, from its Rich header."""
    found = xenon_objects(data)
    total = sum(row.plain + row.ltcg for row in found)
    clues = []
    for row in found[:1]:
        objects = row.plain + row.ltcg
        text = f"the Rich header counts {objects} of {total} C and C++ objects for it"
        text += f", {row.ltcg} of them generated by the linker" if row.ltcg else ""
        clues.append(Clue(row.compiler_id, "msvc_xenon", 0.5 + 0.49 * objects / total, text))
    return clues


def xenon_object_clues(unit: ObjectUnit) -> list[Clue]:
    tool = object_tool(unit)
    name = xenon_compiler_id(tool.product, tool.build) if tool else None
    if name is None:
        return []
    text = f"@comp.id names tool {tool.product}, build {tool.build}"
    return [Clue(name, "msvc_xenon", 0.99, text)]


def _xbe_libraries(data: bytes) -> dict[str, int]:
    """Development kit build of each static library that an .xbe header lists."""
    base, count, table = (struct.unpack_from("<I", data, at)[0] for at in (0x104, 0x160, 0x164))
    start = table - base
    if not 0 < count <= 256 or not 0 < start <= len(data) - 16 * count:
        return {}
    rows = (struct.unpack_from("<8sHHHH", data, start + 16 * i) for i in range(count))
    try:
        return {row[0].rstrip(b"\0").decode("ascii"): row[3] for row in rows}
    except UnicodeDecodeError as error:
        raise FormatError(f"damaged .xbe library list: {error}") from error
