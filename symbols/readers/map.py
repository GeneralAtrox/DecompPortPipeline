"""Linker maps and symbol lists: MSVC, MWCC, SN Systems, `.smap`, `.BINMAP` and `symbols.txt`."""
from __future__ import annotations

import re
import struct

from symbols.readers.debug_model import (
    Collector, DebugExtraction, DebugFormatError, DebugSymbol, size_by_next,
)  # fmt: skip

# A name of MSVC. That of an unnamed namespace holds the path of its source, which may have spaces.
MSVC_NAME = r"(?:\?%[^@\r\n]*@|(?!\?%[^@\r\n]*@)\S)+"
_MSVC_SYMBOL = re.compile(
    rf"^\s*([0-9a-f]{{4}}):([0-9a-f]{{8}})\s+({MSVC_NAME})\s+([0-9a-f]{{8,16}})\s+(?:(f)\s+)?(?:i\s+)?(.*)$", re.I
)
_MSVC_CHUNK = re.compile(r"^\s*([0-9a-f]{4}):([0-9a-f]{8})\s+([0-9a-f]{8})H\s+(\S+)\s+(\S+)", re.I)
_MWCC_SECTION = re.compile(r"^(\S+) section layout")
_MWCC_SYMBOL = re.compile(
    r"^\s*([0-9a-f]{8})\s+([0-9a-f]{6,8})\s+([0-9a-f]{8})\s+(?:[0-9a-f]{8}\s+)?(\d+)\s+(.*)$", re.I
)
_SN_ROW = re.compile(r"^([0-9a-f]{8})\s+([0-9a-f]{8})\s+(\d+) (\s*)(\S.*)$", re.I)
_DTK = re.compile(rf"^({MSVC_NAME}) = (?:(\S+?):)?(0x[0-9A-Fa-f]+|extern);(?: // (.*))?$")
_SMAP = re.compile(r"^0x([0-9a-fA-F]+) (.+)$")
_SN_FILE_DEPTH, _SN_SYMBOL_DEPTH = 16, 24  # spaces after the alignment column
_BINMAP_RECORD, _BINMAP_NAME = 160, 152
_CODE_SECTIONS = (".text", ".init", "text", ".code", "code")
_NO_VARIABLE = ("", "label", "code", "jtbl_label")  # types of a list that say so, or say nothing


def _kind(section: str, name: str, function: bool = False) -> str:
    if name.startswith(("??_7", "__vt__", "_ZTV", "vtable for ")):
        return "vtable"
    if name.startswith(("??_R", "__RTTI__", "_ZTI", "_ZTS", "typeinfo ")):
        return "rtti"
    if function or section.startswith(_CODE_SECTIONS):
        return "func"
    return "data"


def parse_msvc(lines: list[str], found: Collector) -> None:
    chunks: dict[int, list[tuple[int, int, str]]] = {}
    rows = []
    for line in lines:
        if match := _MSVC_CHUNK.match(line):
            segment, start = int(match[1], 16), int(match[2], 16)
            chunks.setdefault(segment, []).append((start, int(match[3], 16), match[4]))
        elif match := _MSVC_SYMBOL.match(line):
            rows.append(match)
    symbols, ends, bases = [], {}, {}
    for match in rows:
        segment, offset = int(match[1], 16), int(match[2], 16)
        if not segment:
            continue  # absolute values such as ___safe_se_handler_count
        section = next((name for start, size, name in chunks.get(segment, ())
                        if start <= offset < start + size), f"{segment:04x}")  # fmt: skip
        va, name, unit = int(match[4], 16), match[3], match[6].strip()
        bases.setdefault(segment, va - offset)
        symbols.append(DebugSymbol(name, va, 0, _kind(section, name, bool(match[5])), section,
                                   unit))  # fmt: skip
        found.unit(unit)
    for segment, rows_of in chunks.items():
        for start, size, name in rows_of:
            if segment in bases:
                ends[name] = bases[segment] + start + size
    for symbol in size_by_next(symbols, ends):
        found.symbol(symbol)


def parse_mwcc(lines: list[str], found: Collector) -> None:
    section, unused = "", 0
    for line in lines:
        if match := _MWCC_SECTION.match(line):
            section = match[1]
        elif line.lstrip().startswith("UNUSED"):
            unused += 1
        elif section and (match := _MWCC_SYMBOL.match(line)):
            name, _, unit = match[5].partition("\t")
            name, unit = name.strip(), " ".join(unit.split())
            if not unit:  # older linkers separate the object with spaces
                name, _, unit = name.partition(" ")
            if name.startswith((".", "*fill*")) or name == section:
                continue  # the row of an object's whole section, not of a symbol
            size = int(match[2], 16)
            found.unit(unit.strip())
            found.symbol(DebugSymbol(name, int(match[3], 16), size, _kind(section, name), section,
                                     unit.strip()))  # fmt: skip
    if unused:
        found.warn(f"{unused} symbols the linker stripped are not listed")


def parse_sn(lines: list[str], found: Collector) -> None:
    """Rows nest by indentation: output section, input section, object file, symbol."""
    section, unit = "", ""
    for line in lines:
        match = _SN_ROW.match(line)
        if not match:
            continue
        va, size, depth, name = int(match[1], 16), int(match[2], 16), len(match[4]), match[5]
        name = name.strip()
        if int(match[3]) == 0 and depth >= _SN_SYMBOL_DEPTH:
            found.symbol(DebugSymbol(name, va, size, _kind(section, name), section, unit))
        elif depth < _SN_FILE_DEPTH and name.startswith("."):
            section = "." + name.split(".")[1].split()[0]
        elif depth >= _SN_FILE_DEPTH:
            unit = name.split(":(")[0].split(" (TOC")[0]
            found.unit(unit)


def parse_dtk(lines: list[str], found: Collector) -> None:
    """`name = .section:0xADDR; // type:function size:0x40 scope:global`. The lists of splat have the
    same form, with `type:func` and no section."""
    symbols, external = [], 0
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        match = _DTK.match(line.strip())
        if not match:
            raise DebugFormatError(f"symbols.txt line {number} is not a symbol: {line[:80]!r}")
        name, section, address, notes = match.groups()
        if address == "extern":
            external += 1
            continue
        attributes = dict(n.split(":", 1) for n in (notes or "").split() if ":" in n)
        declared = attributes.get("type", "")
        if declared in ("function", "func"):
            kind = "func"
        elif declared in _NO_VARIABLE:
            kind = "unknown"
        else:
            kind = _kind(section or "", name, False)
            kind = "data" if kind == "func" else kind
        size = int(attributes.get("size", "0"), 16)
        symbols.append(DebugSymbol(name, int(address, 16), size, kind, section or ""))
    if external:
        found.warn(f"{external} extern symbols have no address and are left out")
    for symbol in symbols:
        found.symbol(symbol)


def parse_smap(lines: list[str], found: Collector) -> None:
    """Switch `.smap`: the first line is an end offset, then `0xOFFSET name`."""
    rows = [match for line in lines[1:] if (match := _SMAP.match(line))]
    if len(rows) < len([line for line in lines[1:] if line.strip()]):
        raise DebugFormatError(".smap has a line that is not `0xOFFSET name`")
    symbols = [
        DebugSymbol(match[2], int(match[1], 16), 0, _kind(".text", match[2]), ".text")
        for match in rows
    ]
    for symbol in size_by_next(symbols, {".text": int(lines[0], 16)}):
        found.symbol(symbol)
    found.warn("va is an offset from the module's load address")


def parse_binmap(data: bytes, found: Collector) -> None:
    """PS Vita: a count, then records of a 152-byte name, an address and a size."""
    (count,) = struct.unpack_from("<I", data)
    if len(data) != 16 + _BINMAP_RECORD * count:
        raise DebugFormatError(f"BINMAP of {count} records should not be {len(data)} bytes")
    imports = unnamed = 0
    for at in range(16, len(data), _BINMAP_RECORD):
        raw = data[at : at + _BINMAP_NAME]
        name = raw[: raw.find(b"\0")].decode("latin-1") if b"\0" in raw else ""
        if not name:
            unnamed += 1
            continue
        if name.startswith(("_NID_", "_INID_")):
            imports += 1  # their value is an import's identifier, not an address
            continue
        address, size = struct.unpack_from("<II", data, at + _BINMAP_NAME)
        found.symbol(DebugSymbol(name, address & ~1, size, "func", ".text"))
    if unnamed:
        found.warn(f"{unnamed} records have no name")
    if imports:
        found.warn(f"{imports} import identifier records have no address and are left out")


def is_binmap(data: bytes) -> bool:
    if len(data) < 16:
        return False
    count, width, zero, one = struct.unpack_from("<4I", data)
    return width == 16 and zero == 0 and one == 1 and 16 + _BINMAP_RECORD * count == len(data)


def detect_text(lines: list[str]) -> str:
    head = lines[:400]
    if any("Preferred load address" in line or "Publics by Value" in line for line in head):
        return "msvc_map"
    if any(_MWCC_SECTION.match(line) for line in head):
        return "mwcc_map"
    if head and head[0].startswith("Address") and "Out" in head[0] and "Symbol" in head[0]:
        return "sn_map"
    filled = [line for line in head if line.strip()]
    if filled and _DTK.match(filled[0].strip()):
        return "symbols_txt"
    if len(filled) > 1 and re.match(r"^0x[0-9a-fA-F]+\s*$", filled[0]) and _SMAP.match(filled[1]):
        return "smap"
    raise DebugFormatError("not a map format that is recognised")


_PARSERS = {
    "msvc_map": parse_msvc, "mwcc_map": parse_mwcc, "sn_map": parse_sn,
    "symbols_txt": parse_dtk, "smap": parse_smap,
}  # fmt: skip


def parse_map(data: bytes, source: str = "") -> DebugExtraction:
    found = Collector()
    if is_binmap(data):
        parse_binmap(data, found)
        return found.result("vita_binmap", source)
    if data[:4] in (b"daeh", b"head"):
        raise DebugFormatError("a Halo cache file (`head`), not a linker map")
    if b"\0" in data[:65536]:
        raise DebugFormatError("binary data, not a debug file or a text map")
    lines = data.decode("utf-8", "surrogateescape").splitlines()
    kind = detect_text(lines)
    _PARSERS[kind](lines, found)
    if not found.symbols:
        raise DebugFormatError(f"a {kind} with no symbols: truncated or damaged")
    return found.result(kind, source)
