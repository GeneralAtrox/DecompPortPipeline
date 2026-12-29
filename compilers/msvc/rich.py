"""Microsoft's build records: the Rich header of a program and `@comp.id` of an object file.

The linker writes, for each tool and build number, how many objects it was given, so the header
says which compilers were used but not for which object.
"""
from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass

from formats.object_unit import ObjectUnit

# UTC LTCG_C / LTCG_CPP pairs, in decimal (richprint/comp_id.txt lists them in hex).
# In particular 30/31 are linker tools, 97/98 standard editions and 135/136 CVTCIL.
_LTCG = {
    product: version
    for first, version in (
        (43, "7.0"), (80, "7.1"), (99, "7.1"), (113, "8.0"), (137, "9.0"),
        (174, "10.0"), (192, "10.1"), (210, "11.0"), (228, "12.0"),
        (246, "12.1"), (264, "14.x"),
    )
    for product in (first, first + 1)
}
_C_COMPILERS = {
    **_LTCG,
    # UTC 1900 PGO instrumentation and optimized C/C++ (exclude CIL, MSIL and linker tools).
    **dict.fromkeys(range(0x10B, 0x10F), "14.x"),
    10: "6", 11: "6", 28: "7.0", 29: "7.0", 95: "7.1", 96: "7.1", 109: "8.0", 110: "8.0",
    131: "9.0", 132: "9.0", 170: "10.0", 171: "10.0", 206: "11.0", 207: "11.0",
    224: "12.0", 225: "12.0", 260: "14.x", 261: "14.x",
}  # fmt: skip
# The Xbox 360's compilers have Visual C++'s numbers with builds of their own. (role, version):
# "ltcg" is the intermediate language of /GL, whose code the linker had generated.
XENON_TOOLS = {
    109: ("c", "14.00"), 110: ("c++", "14.00"), 113: ("c ltcg", "14.00"),
    114: ("c++ ltcg", "14.00"), 120: ("linker", "14.00"), 123: ("import", "14.00"),
    125: ("assembler", "14.00"), 156: ("import", "16.00"), 157: ("linker", "16.00"),
    158: ("assembler", "16.00"), 170: ("c", "16.00"), 171: ("c++", "16.00"),
    174: ("c ltcg", "16.00"), 175: ("c++ ltcg", "16.00"),
}  # fmt: skip
XENON_MACHINE = 0x01F2
# Visual C++ 6 was serviced in place, so its build number tells the service pack.
_VC6_BUILDS = {
    8168: "msvc6.0_rtm_sp3", 8447: "msvc6.0_rtm_sp3", 8797: "msvc6.4_sp4", 8799: "msvc6.4_sp4",
    8966: "msvc6.5_sp5", 9044: "msvc6.5_pp", 9782: "msvc6.6_sp6",
}  # fmt: skip


@dataclass(frozen=True, slots=True)
class ToolCount:
    product: int
    build: int
    objects: int

    @property
    def ltcg(self) -> bool:
        """Whether the object came from the C/C++ link-time code generator."""
        return self.product in _LTCG

    @property
    def x64_id(self) -> str | None:
        name = self.compiler_id
        if name == "msvc14.x":
            # VS2015 onward reuse UTC 0x104/105 and LTCG 0x108/109.
            for floor, version in ((36000, "5x"), (34000, "4x"), (30500, "3x"),
                                   (27500, "2x"), (25000, "1x"), (23000, "0")):
                if self.build >= floor:
                    return f"msvc14.{version}_x64"
        return name and name + "_x64"

    @property
    def compiler_id(self) -> str | None:
        """The C or C++ compiler this is, or None for a linker, assembler or unlisted tool."""
        version = _C_COMPILERS.get(self.product)
        if version == "6":
            return _VC6_BUILDS.get(self.build, "msvc6.x")
        return version and f"msvc{version}"


@dataclass(frozen=True, slots=True)
class XenonObjects:
    """What one Xbox 360 compiler contributed to a program."""

    compiler_id: str
    plain: int  # objects of machine code
    ltcg: int  # objects whose code the linker had generated


def machine_of(data: bytes) -> int | None:
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    (header,) = struct.unpack_from("<I", data, 0x3C)
    signature = data[header : header + 6]
    return int.from_bytes(signature[4:], "little") if signature[:4] == b"PE\0\0" else None


def xenon_compiler_id(product: int, build: int) -> str | None:
    role, version = XENON_TOOLS.get(product, ("", ""))
    return f"x360_{version.replace('.', '')}_{build}" if role.startswith("c") else None


def xenon_objects(data: bytes) -> tuple[XenonObjects, ...]:
    """The C and C++ compilers of an Xbox 360 program, the one with the most objects first."""
    counts: dict[str, list[int]] = {}
    for tool in rich_header(data):
        if name := xenon_compiler_id(tool.product, tool.build):
            is_ltcg = "ltcg" in XENON_TOOLS[tool.product][0]
            counts.setdefault(name, [0, 0])[is_ltcg] += tool.objects
    found = [XenonObjects(name, plain, ltcg) for name, (plain, ltcg) in counts.items()]
    return tuple(sorted(found, key=lambda row: (-row.plain - row.ltcg, row.compiler_id)))


def _rotate(word: int, count: int) -> int:
    shift = count & 31
    return ((word << shift) | (word >> (32 - shift))) & 0xFFFFFFFF


def rich_header(data: bytes) -> tuple[ToolCount, ...]:
    """The tools recorded in a program, or nothing where the header is absent or damaged."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return ()
    (pe,) = struct.unpack_from("<I", data, 0x3C)
    end = data.find(b"Rich", 0x40, pe)
    if end < 0 or end % 4 or end + 8 > pe or pe > len(data):
        return ()
    (key,) = struct.unpack_from("<I", data, end + 4)
    marker = struct.pack("<4I", 0x536E6144 ^ key, key, key, key)  # DanS and three reserved words
    start = data.rfind(marker, 0x40, end)
    if start < 0 or (end - start) % 8:
        return ()
    # The linker sets e_lfanew after computing the checksum. The offsets after it still count.
    checksum = start + sum(_rotate(data[i], i) for i in range(start) if not 0x3C <= i < 0x40)
    rows = []
    for encoded, objects in struct.iter_unpack("<II", data[start + 16 : end]):
        tool, count = encoded ^ key, objects ^ key
        checksum += _rotate(tool, count)
        if count:
            rows.append(ToolCount(tool >> 16, tool & 0xFFFF, count))
    return tuple(rows) if checksum & 0xFFFFFFFF == key else ()


def compilers_in(data: bytes, *, ltcg_only: bool = False) -> Counter[str]:
    """Objects per C or C++ compiler, optionally just those compiled with /GL."""
    if machine_of(data) == XENON_MACHINE:
        return Counter({
            row.compiler_id: row.ltcg if ltcg_only else row.plain + row.ltcg
            for row in xenon_objects(data) if not ltcg_only or row.ltcg
        })
    counts: Counter[str] = Counter()
    x64 = machine_of(data) == 0x8664
    for tool in rich_header(data):
        name = tool.x64_id if x64 else tool.compiler_id
        if name and (not ltcg_only or tool.ltcg):
            counts[name] += tool.objects
    return counts


def object_tool(unit: ObjectUnit) -> ToolCount | None:
    """The compiler that signed an object file, from its `@comp.id` symbol."""
    for symbol in unit.symbols:
        if symbol.name == "@comp.id" and symbol.storage_class == "absolute":
            return ToolCount(symbol.offset >> 16, symbol.offset & 0xFFFF, 1)
    return None


def linker_version(data: bytes) -> tuple[int, int] | None:
    """(major, minor) from a PE file's optional header."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return None
    (header,) = struct.unpack_from("<I", data, 0x3C)
    if data[header : header + 4] != b"PE\0\0" or header + 28 > len(data):
        return None
    return data[header + 26], data[header + 27]
