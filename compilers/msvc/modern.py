"""Visual C++ 7.0 and later, the Xbox and Xbox 360 compilers, and Intel C++ 5."""
from __future__ import annotations

import os
from pathlib import Path
import re
import struct

import capstone as cs

from compilers.clues import Clue
from compilers.msvc.rich import object_tool, xenon_compiler_id, xenon_objects
from formats import xbox_xbe_xex
from formats.base import BinaryImage, FormatError
from formats.pe_coff import parse_pe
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


def x64_places(root: Path | None = None) -> dict[str, list[str]]:
    """Index installed native AMD64 drivers without invoking Visual Studio."""
    roots = [root] if root else [Path(os.environ[key]) / "Microsoft Visual Studio"
                                 for key in ("ProgramFiles", "ProgramFiles(x86)") if key in os.environ]
    places = {}
    for folder in roots:
        for cl in sorted(folder.glob("*/*/VC/Tools/MSVC/*/bin/Hostx64/x64/cl.exe"), reverse=True):
            version = cl.parents[3].name
            if re.match(r"14\.[1-5]\d\.", version):
                places.setdefault(version[:4] + "x", []).append(str(cl.parent))
    return places


def linker_clue(version: tuple[int, int] | None, *, x64=False) -> list[Clue]:
    if version is None:
        return []
    major, minor = version
    name = LINKERS.get(version) or ("msvc14.x" if major == 14 else None)
    if name is None:
        return []
    if x64:
        if major == 14 and minor < 60:
            name = "msvc14.0" if minor < 10 else f"msvc14.{minor // 10}x"
        name += "_x64"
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
    if not total:
        return []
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


_ENTRY = {alias: full for full, *aliases in (
    ("eax", "ax", "al", "ah"), ("ebx", "bx", "bl", "bh"), ("esi", "si"), ("edi", "di")
) for alias in (full, *aliases)}


def _entry_read(decoder: cs.Cs, code: bytes, start: int) -> bool:
    """Inspect only the entry block. A save of a nonvolatile register is not an argument."""
    live = set(_ENTRY.values())
    for ins in decoder.disasm(code[start:start + 128], start, count=24):
        if ins.group(cs.CS_GRP_JUMP) or ins.mnemonic in ("call", "ret", "retf", "int3"):
            break
        if ins.mnemonic in ("push", "pushal") and "[" not in ins.op_str:
            continue
        reads, writes = ins.regs_access()
        left, _, right = ins.op_str.partition(", ")
        clear = left == right and ins.mnemonic in ("xor", "sub", "sbb")
        save = (ins.mnemonic == "mov" and re.search(r"\[e[bs]p\b", left)
                and right in ("ebx", "esi", "edi"))
        if not clear and not save and any(_ENTRY.get(ins.reg_name(r)) in live for r in reads):
            return True
        live.difference_update(_ENTRY.get(ins.reg_name(r)) for r in writes)
        if not live:
            break
    return False


def _direct_targets(code: bytes) -> set[int]:
    """Decode on instruction boundaries, in chunks to bound Capstone's allocation."""
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    decoder.skipdata = True
    targets = set()
    start = 0
    while start < len(code):
        stop = start + 65536
        for at, size, mnemonic, _ in decoder.disasm_lite(code[start:stop + 15], start):
            if at >= stop:
                break
            start = at + size
            if mnemonic == "call" and size == 5 and code[at] == 0xE8:
                target = start + struct.unpack_from("<i", code, at + 1)[0]
                # call $+5 / pop reg materializes the PC, without entering a function.
                if 0 <= target < len(code) and not (target == start and 0x58 <= code[target] <= 0x5F):
                    targets.add(target)
    return targets


def ltcg_probe(data: bytes | BinaryImage) -> float:
    """Fraction of unique direct callees with unusual entry registers in x86 PE/XBE .text.

    Also accepts raw x86 .text. Zero means no evidence, including no direct calls.
    ECX and EDX alone are consistent with ordinary thiscall and fastcall.
    """
    if isinstance(data, bytes):
        if xbox_xbe_xex.is_xbe(data):
            data = xbox_xbe_xex.parse_xbe(data)
        elif data.startswith(b"MZ"):
            data = parse_pe(data)
    if isinstance(data, BinaryImage):
        if data.arch != "x86_32":
            return 0.0
        sections = [s.data for s in data.sections if s.executable and s.name == ".text"]
    else:
        sections = [data]
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    decoder.detail = True
    hits = count = 0
    for code in sections:
        targets = _direct_targets(code)
        count += len(targets)
        hits += sum(_entry_read(decoder, code, at) for at in targets)
    return hits / count if count else 0.0
