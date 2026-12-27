"""Classic PowerPC Mac PEF containers: sections, the loader section and an image view.

PEF leaves its sections' addresses to the Mac's loader. Where the file's own addresses overlap,
the instantiated sections are placed from 0x01000000, each a page after the one before it; for
`BW1M119` these are the addresses in decomp-toolkit's symbols. Words in data sections that the
loader would relocate still hold their offsets into the section they point at.
"""
from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from formats.apple_traceback import traceback_functions
from formats.base import BinaryImage, FormatError, SectionView, SymbolDef, c_string, take

MAGIC = b"Joy!peff"
LOAD_BASE = 0x01000000
_PAGE = 0x1000
_MAX_SECTION = 1 << 29
_CODE, _UNPACKED, _PIDATA, _CONSTANT, _LOADER, _EXECUTABLE_DATA = 0, 1, 2, 3, 4, 6
_KIND_NAMES = {
    _CODE: "code", _UNPACKED: "data", _PIDATA: "pidata", _CONSTANT: "rodata",
    _EXECUTABLE_DATA: "xdata",
}  # fmt: skip
CLASS_CODE, CLASS_TVECTOR, CLASS_GLUE = 0, 2, 4
_ABSOLUTE, _REEXPORT = -2, -3


@dataclass(frozen=True, slots=True)
class PefSection:
    index: int
    name: str
    default_address: int
    total_size: int
    unpacked_size: int
    packed_size: int
    container_offset: int
    kind: int


@dataclass(frozen=True, slots=True)
class PefLibrary:
    name: str
    current_version: int
    first_import: int
    import_count: int


@dataclass(frozen=True, slots=True)
class PefImport:
    name: str
    library: str
    symbol_class: int
    weak: bool


@dataclass(frozen=True, slots=True)
class PefExport:
    name: str
    symbol_class: int
    section_index: int  # -2 absolute, -3 passed on from an import
    value: int


@dataclass(frozen=True, slots=True)
class PefRelocHeader:
    section_index: int
    instruction_count: int
    first_offset: int  # from the start of the relocation instructions


@dataclass(frozen=True, slots=True)
class PefLoader:
    main: tuple[int, int] | None  # (section, offset) of the entry point's transition vector
    init: tuple[int, int] | None
    term: tuple[int, int] | None
    libraries: tuple[PefLibrary, ...]
    imports: tuple[PefImport, ...]
    exports: tuple[PefExport, ...]
    relocations: tuple[PefRelocHeader, ...]


@dataclass(frozen=True, slots=True)
class PefContainer:
    sections: tuple[PefSection, ...]
    instantiated: int  # the first this many sections are loaded into memory
    loader: PefLoader | None


def is_pef(data: bytes) -> bool:
    return data[:8] == MAGIC


def read_pef(data: bytes) -> PefContainer:
    header = take(data, 0, 40, "PEF header")
    if not is_pef(header):
        raise FormatError("not a PEF container")
    if header[8:12] != b"pwpc":
        raise FormatError(f"PEF architecture {header[8:12]!r} is not supported")
    (version,) = struct.unpack_from(">I", header, 12)
    if version != 1:
        raise FormatError(f"PEF format version {version} is not supported")
    count, instantiated = struct.unpack_from(">HH", header, 32)
    if instantiated > count:
        raise FormatError(f"PEF loads {instantiated} of its {count} sections")
    names = 40 + 28 * count
    sections = []
    for index in range(count):
        row = take(data, 40 + 28 * index, 28, "PEF section header")
        name_at, address, total, unpacked, packed, offset, kind = struct.unpack_from(">iIIIIIB", row)
        take(data, offset, packed, f"PEF section {index}")
        name = c_string(data, names + name_at, "section name") if name_at >= 0 else ""
        name = name or f".{_KIND_NAMES.get(kind, 'sect')}{index}"
        sections.append(PefSection(index, name, address, total, unpacked, packed, offset, kind))
    loaders = [s for s in sections if s.kind == _LOADER]
    if len(loaders) > 1:
        raise FormatError("PEF has more than one loader section")
    loader = None
    if loaders:
        loader = _read_loader(data[loaders[0].container_offset :][: loaders[0].packed_size])
    return PefContainer(tuple(sections), instantiated, loader)


def unpack_pidata(packed: bytes, size: int) -> bytes:
    """Expand pattern-initialised data, which must not grow past `size`."""
    out, position = bytearray(), 0

    def argument() -> int:
        nonlocal position
        value = 0
        for _ in range(5):
            byte = take(packed, position, 1, "pattern argument")[0]
            position += 1
            value = value << 7 | byte & 0x7F
            if not byte & 0x80:
                return value
        raise FormatError("pattern argument is too long")

    def block(length: int) -> bytes:
        nonlocal position
        found = take(packed, position, length, "pattern data")
        position += length
        return found

    def room(length: int) -> None:
        if len(out) + length > size:
            raise FormatError(f"pattern data grows past {size:#x} bytes")

    while position < len(packed):
        opcode, count = packed[position] >> 5, packed[position] & 0x1F
        position += 1
        count = count or argument()
        if opcode == 0:
            room(count)
            out += bytes(count)
        elif opcode == 1:
            room(count)
            out += block(count)
        elif opcode == 2:
            repeats = argument() + 1
            room(count * repeats)
            out += block(count) * repeats
        elif opcode in (3, 4):
            custom, repeats = argument(), argument()
            total = count * (repeats + 1) + custom * repeats
            room(total)
            common = block(count) if opcode == 3 else bytes(count)
            if total:
                for _ in range(repeats):
                    out += common
                    out += block(custom)
                out += common
        else:
            raise FormatError(f"unknown pattern opcode {opcode}")
    return bytes(out)


def _read_loader(data: bytes) -> PefLoader:
    fields = struct.unpack(">iIiIiI8I", take(data, 0, 56, "PEF loader header"))
    libraries_count, imports_count, reloc_count, reloc_at = fields[6:10]
    strings, hash_at, hash_power, exports_count = fields[10:14]
    symbol_table = 56 + 24 * libraries_count
    reloc_table = symbol_table + 4 * imports_count
    take(data, 56, reloc_table - 56 + 12 * reloc_count, "PEF import tables")

    def name_at(offset: int) -> str:
        return c_string(data, strings + offset, "PEF symbol name")

    libraries, owners = [], [""] * imports_count
    for index in range(libraries_count):
        name, _, current, count, first = struct.unpack_from(">5I", data, 56 + 24 * index)
        if first + count > imports_count:
            raise FormatError(f"PEF library {index} imports past the symbol table")
        library = PefLibrary(name_at(name), current, first, count)
        libraries.append(library)
        owners[first : first + count] = [library.name] * count
    imports = []
    for index in range(imports_count):
        (word,) = struct.unpack_from(">I", data, symbol_table + 4 * index)
        flags = word >> 24
        imports.append(
            PefImport(name_at(word & 0xFFFFFF), owners[index], flags & 0x0F, bool(flags & 0x80))
        )
    relocations = []
    for index in range(reloc_count):
        section, _, count, first = struct.unpack_from(">HHII", data, reloc_table + 12 * index)
        take(data, reloc_at + first, 2 * count, "PEF relocation instructions")
        relocations.append(PefRelocHeader(section, count, first))
    exports = _read_exports(data, strings, hash_at, hash_power, exports_count)
    main, init, term = (
        None if fields[i] < 0 else (fields[i], fields[i + 1]) for i in (0, 2, 4)
    )
    return PefLoader(
        main, init, term, tuple(libraries), tuple(imports), exports, tuple(relocations)
    )


def _read_exports(
    data: bytes, strings: int, hash_at: int, power: int, count: int
) -> tuple[PefExport, ...]:
    """Export names have no terminator: the hash key holds each one's length."""
    if not count:
        return ()
    if power > 24:
        raise FormatError(f"PEF export hash table of 2^{power} entries")
    keys = hash_at + (4 << power)
    symbols = keys + 4 * count
    take(data, hash_at, symbols + 10 * count - hash_at, "PEF export tables")
    exports = []
    for index in range(count):
        (length,) = struct.unpack_from(">H", data, keys + 4 * index)
        word, value, section = struct.unpack_from(">IIh", data, symbols + 10 * index)
        name = take(data, strings + (word & 0xFFFFFF), length, "PEF export name")
        decoded = name.decode("utf-8", "surrogateescape")
        exports.append(PefExport(decoded, word >> 24 & 0x0F, section, value))
    return tuple(exports)


def _section_bytes(data: bytes, section: PefSection) -> bytes:
    stored = data[section.container_offset :][: section.packed_size]
    if max(section.total_size, section.unpacked_size) > _MAX_SECTION:
        raise FormatError(f"section {section.name} claims {section.total_size:#x} bytes")
    if section.unpacked_size > section.total_size:
        raise FormatError(f"section {section.name} unpacks to more than its size")
    if section.kind == _PIDATA:
        return unpack_pidata(stored, section.unpacked_size)
    return stored[: section.unpacked_size]


def _addresses(sections: tuple[PefSection, ...]) -> list[int]:
    """The file's addresses if its sections can coexist there, else a layout from LOAD_BASE."""
    spans = sorted((s.default_address, s.default_address + s.total_size) for s in sections)
    if all(end <= start for (_, end), (start, _) in zip(spans, spans[1:])):
        return [s.default_address for s in sections]
    addresses, following = [], LOAD_BASE
    for section in sections:
        addresses.append(following)
        following = (following + section.total_size + _PAGE + 15) & ~15
    return addresses


def _view(data: bytes, section: PefSection, va: int) -> SectionView:
    content = _section_bytes(data, section)
    return SectionView(
        index=section.index,
        name=section.name,
        va=va,
        size=section.total_size,
        file_offset=section.container_offset,
        data=content,
        executable=section.kind in (_CODE, _EXECUTABLE_DATA),
        readonly=section.kind in (_CODE, _CONSTANT),
        bss=not content,
    )


def _traceback_symbols(view: SectionView) -> list[SymbolDef]:
    return [
        SymbolDef(
            f.name, view.name, view.index, f.offset, view.va + f.offset, f.size, "static",
            is_function=True,
        )  # fmt: skip
        for f in traceback_functions(view.data)
        if f.name
    ]


def _loader_symbols(loader: PefLoader, views: dict[int, SectionView]) -> list[SymbolDef]:
    functions = (CLASS_CODE, CLASS_TVECTOR, CLASS_GLUE)
    symbols = [
        SymbolDef(
            i.name, None, None, 0, 0, 0, "import",
            is_function=i.symbol_class in functions, is_weak=i.weak,
        )  # fmt: skip
        for i in loader.imports
    ]
    for export in loader.exports:
        view = views.get(export.section_index)
        if view is None:
            if export.section_index == _REEXPORT:
                continue  # already listed as an import
            if export.section_index != _ABSOLUTE:
                raise FormatError(f"export {export.name} is in no loaded section")
            symbols.append(
                SymbolDef(export.name, None, None, export.value, export.value, 0, "absolute")
            )
            continue
        width = 8 if export.symbol_class == CLASS_TVECTOR else 0
        if export.value + width > view.size:
            raise FormatError(f"export {export.name} is outside section {view.name}")
        symbols.append(
            SymbolDef(
                export.name, view.name, view.index, export.value, view.va + export.value, width,
                "external",
                is_function=export.symbol_class == CLASS_CODE and view.executable,
            )  # fmt: skip
        )
    return symbols


def _entry_point(loader: PefLoader, views: dict[int, SectionView]) -> int | None:
    """The code that the main transition vector names, if the main symbol is one in code."""
    if loader.main is None:
        return None
    section, offset = loader.main
    view = views.get(section)
    if view is None:
        raise FormatError(f"PEF entry point is in section {section}, which is not loaded")
    target = int.from_bytes(view.read(offset, 4), "big")
    for code in views.values():
        if code.executable and target < code.size:
            return code.va + target
    return None


def parse_pef(data: bytes, binary_id: str = "", build_id: str = "") -> BinaryImage:
    """The loaded sections; symbols from traceback tables, exports and imports."""
    container = read_pef(data)
    loaded = container.sections[: container.instantiated]
    views = {s.index: _view(data, s, va) for s, va in zip(loaded, _addresses(loaded))}
    symbols = [s for view in views.values() if view.executable for s in _traceback_symbols(view)]
    entry = None
    if container.loader:
        symbols += _loader_symbols(container.loader, views)
        entry = _entry_point(container.loader, views)
    return BinaryImage(
        format_name="apple_pef",
        arch="ppc_32_be",
        endianness="big",
        sections=tuple(views.values()),
        entry_point=entry,
        symbols=tuple(symbols),
        build_id=build_id,
        binary_id=binary_id,
    )


def pef_member(data: bytes, sha1: str | None) -> bytes:
    """Find an embedded PEF by its configured hash, never by module order or size alone."""
    at = data.find(MAGIC, len(MAGIC))
    while at >= 0:
        candidate = data[at:]
        try:
            sections = read_pef(candidate).sections
        except FormatError:
            sections = ()
        if sections:
            end = max(s.container_offset + s.packed_size for s in sections)
            if hashlib.sha1(candidate[:end]).hexdigest() == sha1:
                return candidate[:end]
        at = data.find(MAGIC, at + len(MAGIC))
    raise FormatError(f"no embedded PEF with sha1 {sha1}")
