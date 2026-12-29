"""Read unit ownership from explicit contributions, never from address proximity."""
from __future__ import annotations

import re
import struct
from bisect import bisect_right
from collections import defaultdict
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from formats.base import FormatError, take
from projects.dtk.files import symbol_rows
from projects.sh2.manifest import ManifestError, load_manifest
from symbols.readers.debug_model import Collector
from symbols.readers.map import _PARSERS, parse_map
from symbols.readers.pdb import _Symbols, _modules, _old_or_new_dbi, _section_headers, parse_pdb
from symbols.readers.pdb_msf import MsfFile
from symbols.readers.pdb_types import TypeTable

from .model import ProvenanceError, ProvenTu, TuDataItem, TuFunction, TuSectionSpan


def _span(section, start, end, flags=0):
    return TuSectionSpan(
        section, start, end,
        readonly=section.startswith((".rodata", ".rdata", ".sdata2")) or
        bool(flags & 0x40000000 and not flags & 0x80000000),
        executable=section.startswith((".text", ".init.", ".code")) or
        section in (".init", "text", "code") or bool(flags & 0x20000020),
        bss=section in (".bss", ".sbss", ".sbss2") or bool(flags & 0x80 and not flags & 0x40),
    )


def _index(groups):
    """Keep separate address spaces for section-relative records."""
    rows = defaultdict(list)
    for unit, spans in groups.items():
        for s in spans:
            if s.start_va != s.end_va:
                rows[s.section].append((s.start_va, s.end_va, unit))
    for section, entries in rows.items():
        entries.sort()
        for (_, end, left), (start, _, right) in zip(entries, entries[1:]):
            if end > start:
                raise ProvenanceError(f"overlapping {section} contributions: {left}, {right}")
    return rows


def _make(groups, items, kind, path, arch, base=0):
    result = {}
    for unit, spans in groups.items():
        ordered = sorted(items[unit], key=lambda x: x.va)
        functions = tuple(f for f in ordered if isinstance(f, TuFunction))
        if functions:  # data-only contributions still participate in the ownership checks
            data = tuple(d for d in ordered if isinstance(d, TuDataItem))
            result[unit] = ProvenTu(unit, kind, str(path), arch, tuple(spans), functions,
                                    data, image_base=base)
    if not result:
        raise ProvenanceError("no attributed functions")
    return result


def _item(name, va, size, section, function, local=False):
    if function:
        return TuFunction(name, va, size, section, is_static=local)
    span = _span(section, va, va + size)
    return TuDataItem(name, va, size, section, is_static=local, readonly=span.readonly, bss=span.bss)


_SPLIT = re.compile(r"(\S+)\s+start:(0x[\da-f]+)\s+end:(0x[\da-f]+)(?:\s+.*)?", re.I)


def load_dtk_tus(splits_path: Path, symbols_path: Path, *, arch: str) -> dict[str, ProvenTu]:
    path = assert_clean_room_path(splits_path)
    symbols = assert_clean_room_path(symbols_path)
    groups, items = defaultdict(list), defaultdict(list)
    unit = None
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.partition("#")[0].strip()
        if not line:
            continue
        if not raw[0].isspace() and line.endswith(":"):
            unit = line[:-1].strip()
        elif unit == "Sections":
            continue
        elif unit and raw[0].isspace() and (m := _SPLIT.fullmatch(line)):
            groups[unit].append(_span(m[1], int(m[2], 16), int(m[3], 16)))
        else:
            raise ProvenanceError(f"invalid split: {line}")
    index = _index(groups)
    for m in symbol_rows(symbols):
        if m["type"] in ("label", "jtbl_label", "code"):
            continue
        va, size = int(m["va"], 16), int(m["size"] or "0", 16)
        entries = index[m["section"]]
        at = bisect_right(entries, va, key=lambda row: row[0]) - 1
        if at < 0 or va + size > entries[at][1]:
            raise ProvenanceError(f"no covering split for {m['name']}")
        owner = entries[at][2]
        if not size and at and entries[at-1][1] == va and entries[at-1][2] != owner:
            raise ProvenanceError(f"ambiguous boundary for {m['name']}")
        local = bool(re.search(r"\bscope:(?:local|static)\b", m["attributes"]))
        items[owner].append(_item(m["name"], va, size, m["section"],
                                  m["type"] in ("function", "func"), local))
    return _make(groups, items, "dtk_splits", path, arch)


class _Ownership(Collector):
    """The general reader deduplicates by VA, section and name, ignoring the owner."""

    def symbol(self, symbol):
        prior = self.symbols.get((symbol.va, symbol.section, symbol.name))
        if not symbol.unit.strip() or prior and prior.unit != symbol.unit:
            raise ProvenanceError(f"unattributed or conflicting map symbol {symbol.name}")
        super().symbol(symbol)


def load_map_tus(map_path: Path, *, arch: str, image_base: int = 0) -> dict[str, ProvenTu]:
    """Map addresses are already VAs. Never fill a hole between two symbols."""
    path = assert_clean_room_path(map_path)
    try:
        raw = path.read_bytes()
        parsed = parse_map(raw, str(path))
        if parsed.format_name in _PARSERS:
            lines = raw.decode("utf-8", "surrogateescape").splitlines()
            if parsed.format_name == "msvc_map":
                # Make a missing last column visible even after trailing spaces were stripped.
                lines = [line + " " for line in lines]
            _PARSERS[parsed.format_name](lines, _Ownership())
    except FormatError as error:
        raise ProvenanceError(str(error)) from error
    groups, items = defaultdict(list), defaultdict(list)
    for s in sorted(parsed.symbols, key=lambda s: (s.section, s.va)):
        if not s.unit.strip():
            raise ProvenanceError(f"unattributed map symbol {s.name}")
        items[s.unit].append(_item(s.name, s.va, s.size, s.section, s.kind == "func"))
        spans = groups[s.unit]
        start = s.va
        if spans and spans[-1].section == s.section and spans[-1].end_va == start:
            start = spans.pop().start_va
        spans.append(_span(s.section, start, s.va + s.size))
    _index(groups)
    return _make(groups, items, "linker_map", path, arch, image_base)


# DBI Ver60 and V2. The latter appends the COFF section index to each record.
_SC_WIDTH = {0xEFFE0000 + 19970605: 28, 0xEFFE0000 + 20140516: 32}


def _contributions(msf, base):
    dbi = msf.stream(3)
    _, count, layout, _, debug = _old_or_new_dbi(dbi)
    start, fixed, length = layout[:3]
    modules = list(_modules(msf, dbi, start, count, fixed))
    headers = _section_headers(msf, debug)
    if not headers:
        raise ProvenanceError("no PDB section RVAs")
    sc = take(dbi, start + count, length, "DBI section contributions")
    width = _SC_WIDTH.get(int.from_bytes(sc[:4], "little"))
    if not width or (len(sc) - 4) % width:
        raise ProvenanceError("missing or invalid DBI contributions")
    groups = defaultdict(list)
    for at in range(4, len(sc), width):
        segment, offset, size, flags, module = struct.unpack_from("<H2xiiIH", sc, at)
        if not size:
            continue
        if not 1 <= segment <= len(headers) or module >= len(modules):
            raise ProvenanceError("invalid DBI contribution index")
        section, rva, extent = headers[segment - 1]
        if min(offset, size) < 0 or offset + size > extent:
            raise ProvenanceError("DBI contribution outside image section")
        va = base + rva + offset
        groups[modules[module][0]].append(_span(section, va, va + size, flags))
    seen, types = set(), TypeTable(msf.stream(2))
    for name, stream, size in modules:
        if size > 4 and (stream is None or not name.strip() or name not in groups
                         or size > len(msf.stream(stream))):
            raise ProvenanceError(f"missing stream or contributions for {name}")
        if name in seen:
            raise ProvenanceError(f"ambiguous DBI module {name}")
        seen.add(name)
        if size > 4:
            # parse_pdb joins publics and procedures by address. Check each module
            # before that join can hide a second claimant at the same address.
            symbols = _Symbols(types)
            symbols.read(msf.stream(stream)[:size], 4, name)
            for segment, offset in symbols.procs.keys() | symbols.data.keys():
                if not 1 <= segment <= len(headers):
                    raise ProvenanceError(f"unknown segment for {name}")
                section, rva, _ = headers[segment - 1]
                va = base + rva + offset
                if not any(p.section == section and p.start_va <= va < p.end_va
                           for p in groups[name]):
                    raise ProvenanceError(f"symbol outside DBI contribution of {name}")
    _index(groups)
    return groups


def load_pdb_tus(pdb_path: Path, *, arch: str, image_base: int) -> dict[str, ProvenTu]:
    path = assert_clean_room_path(pdb_path)
    raw = path.read_bytes()
    try:
        parsed = parse_pdb(raw, str(path))
        groups = _contributions(MsfFile(raw), image_base)
    except (FormatError, struct.error, IndexError) as error:
        raise ProvenanceError(str(error)) from error
    items = defaultdict(list)
    for s in parsed.symbols:
        if not s.unit:  # public stream alone proves no owner
            continue
        va = image_base + s.va
        if not any(p.section == s.section and p.start_va <= va and va + s.size <= p.end_va
                   for p in groups.get(s.unit, ())):
            raise ProvenanceError(f"{s.name} outside DBI contribution of {s.unit}")
        items[s.unit].append(_item(s.name, va, s.size, s.section, s.kind == "func"))
    return _make(groups, items, "pdb_dbi", path, arch, image_base)


def load_sh_manifest_tus(manifest_path: Path) -> dict[str, ProvenTu]:
    path = assert_clean_room_path(manifest_path)
    try:
        manifest = load_manifest(path)
    except ManifestError as error:
        raise ProvenanceError(str(error)) from error
    groups, items = {}, defaultdict(list)
    for unit in manifest.units:
        tu = unit.tu
        if unit.source in groups:
            raise ProvenanceError(f"duplicate unit {unit.source}")
        spans = groups[unit.source] = [_span(".text", tu.va_start, tu.va_end)]
        for section, va in tu.places.items():
            size = tu.bss_size if section == ".bss" else tu.size_of(section)
            if size is None:
                raise ProvenanceError(f"no size for {section}")
            spans.append(_span(section, va, va + size))
        ends = [f.va for f in tu.functions[1:]] + [tu.va_end]
        items[unit.source] = [TuFunction(f.name, f.va, f.size or end - f.va)
                              for f, end in zip(tu.functions, ends)]
    _index(groups)
    return _make(groups, items, "sh_manifest", path, manifest.image.arch)
