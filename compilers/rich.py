"""Microsoft's build records: the Rich header of a program and `@comp.id` of an object file.

The linker writes, for each tool and build number, how many objects it was given, so the header
says which compilers were used but not for which object.
"""
from __future__ import annotations

import struct
from collections import Counter
from dataclasses import dataclass

from formats.object_unit import ObjectUnit

_C_COMPILERS = {
    10: "6", 11: "6", 28: "7.0", 29: "7.0", 95: "7.1", 96: "7.1", 109: "8.0", 110: "8.0",
    131: "9.0", 132: "9.0", 170: "10.0", 171: "10.0", 206: "11.0", 207: "11.0",
    224: "12.0", 225: "12.0", 260: "14.x", 261: "14.x",
}  # fmt: skip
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
    def compiler_id(self) -> str | None:
        """The C or C++ compiler this is, or None for a linker, assembler or unlisted tool."""
        version = _C_COMPILERS.get(self.product)
        if version == "6":
            return _VC6_BUILDS.get(self.build, "msvc6.x")
        return version and f"msvc{version}"


def rich_header(data: bytes) -> tuple[ToolCount, ...]:
    """The tools recorded in a program, or nothing where the header is absent or damaged."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        return ()
    end = data.find(b"Rich", 0x40, struct.unpack_from("<I", data, 0x3C)[0])
    if end < 0 or end + 8 > len(data):
        return ()
    (key,) = struct.unpack_from("<I", data, end + 4)
    words = []
    for at in range(end - 4, 0x3C, -4):
        word = struct.unpack_from("<I", data, at)[0] ^ key
        if word == 0x536E6144:  # "DanS"
            break
        words.append(word)
    else:
        return ()
    words = words[::-1][3:]  # after three words of padding: pairs of (tool, count)
    return tuple(
        ToolCount(tool >> 16, tool & 0xFFFF, count) for tool, count in zip(words[::2], words[1::2])
    )


def compilers_in(data: bytes) -> Counter[str]:
    """Objects per C or C++ compiler in a program's Rich header."""
    counts: Counter[str] = Counter()
    for tool in rich_header(data):
        if tool.compiler_id:
            counts[tool.compiler_id] += tool.objects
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
