"""Original Xbox .xbe and Xbox 360 .xex programs.

An .xex is usually encrypted or LZX-compressed; neither is undone here. `read_xex` describes any
.xex, and `parse_xex` needs one whose program is stored plain or with its zero runs removed.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, replace

from formats.base import BinaryImage, FormatError, SectionView, c_string, take
from formats.xenon_pe import XenonImage, parse_xenon_pe

XBE_MAGIC, XEX_MAGIC = b"XBEH", b"XEX2"
_MAX_IMAGE = 1 << 29
# What the entry point and kernel thunk addresses are XORed with: (entry, thunk)
_XBE_KEYS = {"retail": (0xA8FC57AB, 0x5B6D40B6), "debug": (0x94859D4B, 0xEFB1F152)}
_XBE_WRITABLE, _XBE_EXECUTABLE = 0x1, 0x4

_FILE_FORMAT, _ENTRY_POINT, _IMAGE_BASE = 0x000003FF, 0x00010100, 0x00010201
_IMPORTS, _PE_NAME = 0x000103FF, 0x000183FF
_EXECUTION_ID, _TLS_INFO, _STATIC_LIBRARIES = 0x00040006, 0x00020104, 0x000200FF
_COMPRESSION = {0: "none", 1: "basic", 2: "lzx", 3: "delta"}


@dataclass(frozen=True, slots=True)
class XbeMetadata:
    base_address: int
    headers_size: int
    image_size: int
    entry_point: int
    kernel_thunk_address: int | None
    key_kind: str  # "retail" or "debug"
    title_id: int
    title_name: str


@dataclass(frozen=True, slots=True)
class XexImportLibrary:
    name: str
    version: int
    records: tuple[int, ...]  # addresses in the image of the slots and thunks to fill


@dataclass(frozen=True, slots=True)
class XexStaticLibrary:
    """A library, or a tool of Visual C++ 10, that the program was built with."""

    name: str  # of at most eight letters
    major: int
    minor: int
    build: int


@dataclass(frozen=True, slots=True)
class XexMetadata:
    module_flags: int
    pe_data_offset: int
    image_size: int
    image_base: int
    entry_point: int | None
    encrypted: bool
    compression: str
    blocks: tuple[tuple[int, int], ...]  # (stored bytes, following zeros), for "basic"
    original_name: str | None
    libraries: tuple[XexImportLibrary, ...]
    title_id: int | None = None
    media_id: int | None = None
    version: tuple[int, int, int, int] | None = None  # major, minor, build, revision
    tls: tuple[int, int, int, int] | None = None  # slots, address and size of the data, raw size
    static_libraries: tuple[XexStaticLibrary, ...] = ()


class XexUnsupportedError(FormatError):
    """The program inside is encrypted or LZX-compressed; `metadata` still describes the file."""

    def __init__(self, message: str, metadata: XexMetadata) -> None:
        super().__init__(message)
        self.metadata = metadata


def is_xbe(data: bytes) -> bool:
    return data[:4] == XBE_MAGIC


def is_xex(data: bytes) -> bool:
    return data[:4] == XEX_MAGIC


def _xbe(data: bytes) -> tuple[XbeMetadata, tuple[SectionView, ...]]:
    header = take(data, 0, 0x178, "XBE header")
    if not is_xbe(header):
        raise FormatError("not an .xbe")
    base, headers_size, image_size = struct.unpack_from("<3I", header, 0x104)
    certificate_va, count, table_va = struct.unpack_from("<I", header, 0x118)[0], *struct.unpack_from(
        "<II", header, 0x11C
    )
    if headers_size > len(data):
        raise FormatError(f"XBE headers of {headers_size:#x} bytes run past the file")
    headers = data[:headers_size]

    def offset_of(va: int, size: int, what: str) -> int:
        take(headers, va - base, size, what)
        return va - base

    at = offset_of(table_va, 0x38 * count, "XBE section headers")
    sections = []
    for index in range(count):
        flags, va, size, raw, raw_size, name_va = struct.unpack_from("<6I", data, at + 0x38 * index)
        name = c_string(headers, name_va - base, "XBE section name")
        take(data, raw, raw_size, f"XBE section {name}")
        if size > _MAX_IMAGE or va < base or va + size > base + image_size:
            raise FormatError(f"XBE section {name} is outside the image")
        content = data[raw : raw + min(size, raw_size)]
        sections.append(
            SectionView(
                index=index,
                name=name,
                va=va,
                size=size,
                file_offset=raw,
                data=content,
                executable=bool(flags & _XBE_EXECUTABLE),
                readonly=not flags & _XBE_WRITABLE,
                bss=not content,
            )
        )
    certificate = offset_of(certificate_va, 0x5C, "XBE certificate")
    title_id = struct.unpack_from("<I", data, certificate + 8)[0]
    title = data[certificate + 0x0C : certificate + 0x5C].decode("utf-16-le", "replace")
    (entry_word,), (thunk_word,) = (struct.unpack_from("<I", header, i) for i in (0x128, 0x158))
    entry, kind = _decode(entry_word, 0, sections)
    if kind is None:
        raise FormatError("XBE entry point is in no section with either key")
    thunk, thunk_kind = _decode(thunk_word, 1, sections, preferred=kind)
    metadata = XbeMetadata(
        base, headers_size, image_size, entry, thunk if thunk_kind else None, kind,
        title_id, title.split("\0", 1)[0],
    )  # fmt: skip
    return metadata, tuple(sections)


def _decode(
    word: int, which: int, sections: list[SectionView], preferred: str = "retail"
) -> tuple[int, str | None]:
    """XOR with the key that lands in a section: code before data, then the preferred key."""
    found = []
    for kind, keys in _XBE_KEYS.items():
        value = word ^ keys[which]
        for section in sections:
            if section.va <= value < section.va + section.size:
                code = which == 0 and section.executable
                found.append(((code, kind == preferred), value, kind))
                break
    if not found:
        return word, None
    _, value, kind = max(found)
    return value, kind


def read_xbe(data: bytes) -> XbeMetadata:
    return _xbe(data)[0]


def parse_xbe(data: bytes, binary_id: str = "", build_id: str = "") -> BinaryImage:
    metadata, sections = _xbe(data)
    return BinaryImage(
        format_name="xbox_xbe",
        arch="x86_32",
        endianness="little",
        sections=sections,
        entry_point=metadata.entry_point,
        build_id=build_id,
        binary_id=binary_id,
    )


def _optional_headers(data: bytes, count: int) -> dict[int, int | bytes]:
    """A key's low byte says where its value is: inline, or so many words at an offset."""
    table = take(data, 0x18, 8 * count, "XEX optional headers")
    found: dict[int, int | bytes] = {}
    for key, value in struct.iter_unpack(">II", table):
        if key in found:
            raise FormatError(f"XEX optional header {key:#010x} appears twice")
        length = key & 0xFF
        if length <= 1:
            found[key] = value
        elif length == 0xFF:
            size = int.from_bytes(take(data, value, 4, "XEX header size"), "big")
            if size < 4:
                raise FormatError(f"XEX optional header {key:#010x} has size {size}")
            found[key] = take(data, value, size, f"XEX optional header {key:#010x}")
        else:
            found[key] = take(data, value, 4 * length, f"XEX optional header {key:#010x}")
    return found


def _libraries(block: bytes) -> tuple[XexImportLibrary, ...]:
    head = take(block, 0, 12, "XEX import header")
    _, strings_size, count = struct.unpack(">III", head)
    strings = take(block, 12, strings_size, "XEX import names")
    names = [part.decode("utf-8", "surrogateescape") for part in strings.split(b"\0") if part]
    if len(names) < count:
        raise FormatError(f"XEX imports name {len(names)} of {count} libraries")
    libraries, position = [], 12 + strings_size
    while position < len(block):
        fields = take(block, position, 40, "XEX import library")
        size, version = struct.unpack_from(">I", fields)[0], struct.unpack_from(">I", fields, 28)[0]
        name_index, records = struct.unpack_from(">HH", fields, 36)
        if size < 40 + 4 * records or (name_index & 0xFF) >= len(names):
            raise FormatError(f"damaged XEX import library at {position:#x}")
        addresses = take(block, position + 40, 4 * records, "XEX import records")
        libraries.append(
            XexImportLibrary(
                names[name_index & 0xFF], version, struct.unpack(f">{records}I", addresses)
            )
        )
        position += size
    return tuple(libraries)


def _static_libraries(block: object) -> tuple[XexStaticLibrary, ...]:
    if not isinstance(block, bytes):
        return ()
    if (len(block) - 4) % 16:
        raise FormatError("the XEX list of static libraries is not whole")
    return tuple(
        XexStaticLibrary(name.rstrip(b"\0").decode("ascii", "replace"), major, minor, build)
        for name, major, minor, build, _ in struct.iter_unpack(">8s4H", block[4:])
    )


def read_xex(data: bytes) -> XexMetadata:
    header = take(data, 0, 0x18, "XEX header")
    if not is_xex(header):
        raise FormatError("not an .xex")
    flags, pe_offset, _, security, count = struct.unpack_from(">5I", header, 4)
    info = take(data, security, 0x114, "XEX security info")
    image_size, load_address = struct.unpack_from(">I", info, 4)[0], struct.unpack_from(
        ">I", info, 0x110
    )[0]
    optional = _optional_headers(data, count)
    layout = optional.get(_FILE_FORMAT)
    if not isinstance(layout, bytes) or len(layout) < 8:
        raise FormatError("XEX does not say how its program is stored")
    encryption, compression = struct.unpack_from(">HH", layout, 4)
    if encryption > 1 or compression not in _COMPRESSION:
        raise FormatError(f"XEX encryption {encryption}, compression {compression} is unknown")
    blocks = ()
    if _COMPRESSION[compression] == "basic":
        if (len(layout) - 8) % 8:
            raise FormatError("XEX block table is not a whole number of blocks")
        blocks = tuple(struct.iter_unpack(">II", layout[8:]))
    name = optional.get(_PE_NAME)
    imports = optional.get(_IMPORTS)
    media = title = version = None
    execution = optional.get(_EXECUTION_ID)
    if isinstance(execution, bytes):
        media, packed, _, title = struct.unpack_from(">4I", execution)
        version = packed >> 28, packed >> 24 & 15, packed >> 8 & 0xFFFF, packed & 0xFF
    tls = optional.get(_TLS_INFO)
    return XexMetadata(
        module_flags=flags,
        pe_data_offset=pe_offset,
        image_size=image_size,
        image_base=optional.get(_IMAGE_BASE, load_address),
        entry_point=optional.get(_ENTRY_POINT),
        encrypted=bool(encryption),
        compression=_COMPRESSION[compression],
        blocks=blocks,
        original_name=(
            name[4:].split(b"\0", 1)[0].decode("utf-8", "surrogateescape") if name else None
        ),
        libraries=_libraries(imports) if imports else (),
        title_id=title,
        media_id=media,
        version=version,
        tls=struct.unpack_from(">4I", tls) if isinstance(tls, bytes) else None,
        static_libraries=_static_libraries(optional.get(_STATIC_LIBRARIES)),
    )


def xex_program(data: bytes, metadata: XexMetadata | None = None) -> bytes:
    """The program as it lies in memory."""
    metadata = metadata or read_xex(data)
    if metadata.encrypted or metadata.compression not in ("none", "basic"):
        state = "encrypted" if metadata.encrypted else f"{metadata.compression}-compressed"
        raise XexUnsupportedError(f"the XEX program is {state}; unpack it first", metadata)
    start = metadata.pe_data_offset
    if metadata.compression == "none":
        return take(data, start, len(data) - start, "XEX program")
    if sum(stored + zeros for stored, zeros in metadata.blocks) > _MAX_IMAGE:
        raise FormatError("XEX blocks expand past any real program")
    out = bytearray()
    for stored, zeros in metadata.blocks:
        out += take(data, start, stored, "XEX block")
        out += bytes(zeros)
        start += stored
    return bytes(out)


def parse_xex(data: bytes, binary_id: str = "", build_id: str = "") -> XenonImage:
    metadata = read_xex(data)
    image = parse_xenon_pe(
        xex_program(data, metadata),
        binary_id,
        build_id,
        format_name="xbox_xex",
        image_base=metadata.image_base,
        entry_point=metadata.entry_point,
    )
    if not metadata.blocks:
        return image
    va, gaps = metadata.image_base, []
    for stored, zeros in metadata.blocks:
        va += stored
        if zeros:
            gaps.append((va, va + zeros))
        va += zeros
    return replace(image, zero_fill=tuple(gaps))
