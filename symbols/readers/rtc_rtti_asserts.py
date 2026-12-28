"""Evidence that a stripped program still carries: `/RTC` stack locals, RTTI and assert strings."""
from __future__ import annotations

import bisect
import re
import struct
from dataclasses import dataclass

from core.cleanroom import assert_clean_room_path
from formats.base import BinaryImage
from formats.object_unit import ObjectUnit
from symbols.readers.debug_model import (
    Collector, DebugExtraction, DebugField, DebugLocal, DebugSymbol, DebugType,
)  # fmt: skip
from symbols.code_xrefs import code_references, function_starts
from symbols.readers.rtti import Memory, extract_rtti, itanium_class_name
from symbols.unit_image import image_from_unit

_RTC_NAME = "_RTC_CheckStackVars"
_MAX_VARIABLES, _MAX_FRAME = 1024, 0x100000
_IDENTIFIER = re.compile(r"[A-Za-z_$?][\w$?]{0,254}\Z")
_CALL_32 = re.compile(rb"\x8d\x15(....)\xe8(....)", re.S)  # lea edx,[desc]; call
_CALL_64 = re.compile(rb"\x48\x8d\x15(....)(?:.{0,8}?)\xe8(....)", re.S)
_STRING = re.compile(rb"(?<![\x20-\x7e])[\x09\x0a\x20-\x7e]{3,600}(?=\x00)")
_SOURCE = re.compile(
    r"(?:[A-Za-z]:)?[\w .\-()+\\/]*[\\/][\w .\-()+]+\.(?:cpp|cxx|cc|c|hpp|hxx|h|inl|mm)\Z", re.I
)
_QUALIFIED = r"[A-Za-z_]\w*(?:::~?[A-Za-z_]\w*)+"
_NAMING = re.compile(rf"[\[\s]*({_QUALIFIED})\s*(?:\(|\]|:(?!:)| - )")


@dataclass(frozen=True, slots=True)
class RtcFrame:
    function_va: int
    call_va: int
    descriptor_va: int
    locals_info: tuple[DebugLocal, ...]


@dataclass(frozen=True, slots=True)
class SourceRef:
    function_va: int
    reference_va: int
    source_file: str = ""
    line: int = 0
    function_name: str = ""


def _framedesc(memory: Memory, va: int) -> tuple[DebugLocal, ...] | None:
    """`_RTC_framedesc` and its `_RTC_vardesc` rows; None if anything about them is wrong."""
    count = memory.number(va, signed=True)
    rows = memory.word(va + memory.pointer)
    if count is None or rows is None or not 0 < count <= _MAX_VARIABLES:
        return None
    stride = 8 + memory.pointer
    found = []
    for index in range(count):
        at = rows + stride * index
        address, size = memory.number(at, signed=True), memory.number(at + 4, signed=True)
        name_at = memory.word(at + 8)
        name = memory.string(name_at, 256) if name_at else None
        if address is None or size is None or name is None or not _IDENTIFIER.match(name):
            return None
        if not 0 < size <= _MAX_FRAME or not -_MAX_FRAME <= address <= _MAX_FRAME:
            return None
        found.append(DebugLocal(name, f"unsigned char[{size}]", address, size, "stack"))
    return tuple(found)


def rtc_frames(image: BinaryImage, starts: list[int] | None = None) -> list[RtcFrame]:
    """Each call of `_RTC_CheckStackVars` with its descriptor, by the function that makes it."""
    if not image.arch.startswith("x86"):
        return []
    memory = Memory(image)
    starts = function_starts(image) if starts is None else starts
    named = {s.va: s.name for s in image.symbols if s.name}
    wide = memory.pointer == 8
    found = []
    for section in memory.code:
        for match in (_CALL_64 if wide else _CALL_32).finditer(section.data):
            call = section.va + match.start(2) - 1
            operand = struct.unpack("<i" if wide else "<I", match[1])[0]
            descriptor = section.va + match.end(1) + operand if wide else operand
            target = call + 5 + struct.unpack("<i", match[2])[0]
            if target in named and _RTC_NAME not in named[target]:
                continue
            locals_info = _framedesc(memory, descriptor)
            index = bisect.bisect_right(starts, call)
            if locals_info and index:
                found.append(RtcFrame(starts[index - 1], call, descriptor, locals_info))
    return found


def _strings(memory: Memory) -> dict[int, str]:
    """Source paths and messages that name a function, by address."""
    found = {}
    for section in memory.data:
        for match in _STRING.finditer(section.data):
            text = match[0].decode("ascii")
            if _SOURCE.match(text) or _NAMING.match(text):
                found[section.va + match.start()] = text
    return found


def _line_before(data: bytes, at: int) -> int:
    """`assert(expr, file, line)` pushes the line just before the file: `push N; push file`."""
    if at < 1 or data[at - 1] != 0x68:
        return 0
    if at >= 3 and data[at - 3] == 0x6A:
        return data[at - 2]
    if at >= 6 and data[at - 6] == 0x68:
        value = int.from_bytes(data[at - 5 : at - 1], "little")
        return value if value < 1_000_000 else 0
    return 0


def source_references(image: BinaryImage, starts: list[int] | None = None) -> list[SourceRef]:
    """Every place where code takes the address of a source path or a naming message."""
    memory = Memory(image)
    strings = _strings(memory)
    starts = function_starts(image) if starts is None else starts
    found = []
    for reference, target in code_references(image, set(strings)):
        index = bisect.bisect_right(starts, reference)
        if not index:
            continue
        text = strings[target]
        path = bool(_SOURCE.match(text))
        line = 0
        if path and image.arch == "x86_32":
            section = image.section_at(reference)
            line = _line_before(section.data, reference - section.va)
        naming = None if path else _NAMING.match(text)
        found.append(
            SourceRef(starts[index - 1], reference, text if path else "", line,
                      naming[1] if naming else "")  # fmt: skip
        )
    return found


def _functions(image: BinaryImage, found: Collector) -> None:
    """One symbol for each function that any evidence speaks of."""
    starts = function_starts(image)
    named = {s.va: s.name for s in image.symbols if s.name and s.is_function}
    facts: dict[int, dict] = {}
    for frame in rtc_frames(image, starts):
        facts.setdefault(frame.function_va, {})["locals"] = frame.locals_info
    messages: dict[int, set[str]] = {}
    for ref in source_references(image, starts):
        fact = facts.setdefault(ref.function_va, {})
        if ref.source_file:
            found.unit(ref.source_file)
            header = ref.source_file.lower().endswith((".h", ".hpp", ".hxx", ".inl"))
            if not header and "file" not in fact:  # a header's assert is an inlined function's
                fact["file"], fact["line"] = ref.source_file, ref.line
        elif ref.function_name:
            messages.setdefault(ref.function_va, set()).add(ref.function_name)
    claimed: dict[str, list[int]] = {}
    for va, names in messages.items():
        if len(names) == 1 and va not in named:
            claimed.setdefault(next(iter(names)), []).append(va)
    for name, addresses in claimed.items():
        if len(addresses) == 1:
            facts[addresses[0]]["name"] = name
            found.warn("some function names are inferred from assert and log strings")
    for va, fact in facts.items():
        if not fact:
            continue
        found.symbol(
            DebugSymbol(named.get(va) or fact.get("name", ""), va, 0, "func", ".text",
                        fact.get("file", ""), fact.get("locals", ()), fact.get("file", ""),
                        fact.get("line", 0))  # fmt: skip
        )


def _type_symbol(mangled: str) -> str:
    """The linker's name for a class's type record."""
    if mangled.startswith(".?A"):
        return f"??_R0{mangled[1:]}@8"
    if itanium_class_name(mangled):
        return f"_ZTI{mangled}"
    return f"__RTTI__{mangled}"


def _classes(image: BinaryImage, found: Collector) -> None:
    """Each class with its bases, and each vtable as a symbol and a structure of its slots."""
    rtti = extract_rtti(image)
    step = Memory(image).pointer
    for record in rtti.classes:
        bases = tuple(DebugField(name, name, offset, 0) for name, offset in record.bases)
        found.type(DebugType(record.name, record.kind, 0, base_types=bases))
        name = _type_symbol(record.mangled)
        found.symbol(DebugSymbol(name, record.type_va, 0, "rtti"))
    for table in rtti.vtables:
        size = step * len(table.slots)
        slots = tuple(
            DebugField(f"slot_{i}", f"0x{address:08X}", step * i, step)
            for i, address in enumerate(table.slots)
        )
        found.symbol(DebugSymbol(table.symbol, table.va, size, "vtable"))
        found.type(DebugType(table.symbol, "struct", size, slots))


def extract_metadata(binary: BinaryImage | ObjectUnit) -> DebugExtraction:
    """Locals, classes, vtables and source files of a program or an object file.

    The type named after a vtable's symbol has one field per slot; its `type_name` is the
    address of the function there.
    """
    image = image_from_unit(binary) if isinstance(binary, ObjectUnit) else binary
    found = Collector()
    _functions(image, found)
    _classes(image, found)
    if isinstance(binary, ObjectUnit):
        found.warn("addresses are those of a layout made for the scan, not of a linked program")
    return found.result("embedded_metadata", image.binary_id)


def extract_file_metadata(path: str) -> DebugExtraction:
    """`extract_metadata` of a program or object file on disk."""
    from formats import load_binary, load_object

    source = assert_clean_room_path(path)
    with open(source, "rb") as handle:
        head = handle.read(20)
    coff = head[:2] in (b"\x4c\x01", b"\x64\x86") or head[:4] == b"\x00\x00\xff\xff"
    relocatable = head[:4] == b"\x7fELF" and 1 in (head[16], head[17])
    return extract_metadata((load_object if coff or relocatable else load_binary)(source))


def run_debug_rtc_plants() -> list[tuple[str, bool]]:
    """Every planted fault and whether it was rejected. A survivor is a bug."""
    from symbols.readers.debug_plants import run_plants

    return run_plants()
