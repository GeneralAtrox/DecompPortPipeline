"""Read unit ownership from explicit contributions, never from address proximity."""
from __future__ import annotations

import re
import struct
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from formats.base import FormatError, take
from projects.sh2.manifest import ManifestError, load_manifest
from symbols.readers.debug_model import Collector
from symbols.readers.map import _MSVC_CHUNK, _MSVC_SYMBOL, _PARSERS, parse_map
from symbols.readers.pdb import _Symbols, _join, _modules, _old_or_new_dbi, _section_headers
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
    seen = set()
    unit = None
    for raw in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.partition("#")[0].strip()
        if not line:
            continue
        if not raw[0].isspace() and line.endswith(":"):
            unit = line[:-1].strip()
            if not unit or unit in seen:
                raise ProvenanceError(f"duplicate or empty unit {unit}")
            seen.add(unit)
        elif unit == "Sections":
            continue
        elif unit and raw[0].isspace() and (m := _SPLIT.fullmatch(line)):
            groups[unit].append(_span(m[1], int(m[2], 16), int(m[3], 16)))
        else:
            raise ProvenanceError(f"invalid split: {line}")
    index = _index(groups)
    for raw in symbols.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", "//")):
            continue
        m = re.fullmatch(r"(\S+)\s*=\s*([^:\s]+):(0x[\da-fA-F]+);\s*//\s*(.+)", line)
        if not m:
            raise ProvenanceError(f"invalid symbol: {line}")
        name, section, address, attributes = m.groups()
        attrs = {}
        for token in attributes.split():
            key, _, value = token.partition(":")
            if not key or not value or key in attrs:
                raise ProvenanceError(f"invalid attribute: {token}")
            attrs[key] = value
        kind = attrs.get("type")
        if not kind or not re.fullmatch(r"0x[\da-fA-F]+", attrs.get("size", "0x0")):
            raise ProvenanceError(f"invalid symbol attributes: {line}")
        if kind in ("label", "jtbl_label", "code"):
            continue
        va, size = int(address, 16), int(attrs.get("size", "0x0"), 16)
        if not size and kind != "marker":
            raise ProvenanceError(f"missing positive size for {name}")
        entries = index[section]
        at = bisect_right(entries, va, key=lambda row: row[0]) - 1
        if at < 0 or va + size > entries[at][1]:
            raise ProvenanceError(f"no covering split for {name}")
        owner = entries[at][2]
        if not size and at and entries[at-1][1] == va and entries[at-1][2] != owner:
            raise ProvenanceError(f"ambiguous boundary for {name}")
        local = attrs.get("scope") in ("local", "static")
        items[owner].append(_item(name, va, size, section, kind in ("function", "func"), local))
    return _make(groups, items, "dtk_splits", path, arch)


class _Ownership(Collector):
    """The general reader deduplicates by VA, section and name, ignoring the owner."""

    def symbol(self, symbol):
        prior = self.symbols.get((symbol.va, symbol.section, symbol.name))
        if not symbol.unit.strip() or prior and prior.unit != symbol.unit:
            raise ProvenanceError(f"unattributed or conflicting map symbol {symbol.name}")
        super().symbol(symbol)


def _check_map(lines, symbols):
    # A section-wide length cannot establish a boundary between two objects.
    chunks, owners, bases = [], defaultdict(set), {}
    starts = set()
    static = seen = False
    for line in lines:
        if line.strip().lower() == "static symbols":
            static = True
        if m := _MSVC_CHUNK.match(line):
            start = int(m[2], 16)
            chunks.append((m[1], start, start + int(m[3], 16), m[4]))
        elif (m := _MSVC_SYMBOL.match(line)) and int(m[1], 16):
            seen |= static
            off, base = int(m[2], 16), int(m[4], 16) - int(m[2], 16)
            if bases.setdefault(m[1], base) != base:
                raise ProvenanceError("inconsistent map segment base")
            candidates = [c for c in chunks if c[0] == m[1] and c[1] <= off < c[2]]
            if len(candidates) != 1:
                raise ProvenanceError("missing or ambiguous map contribution")
            owners[candidates[0]].add(m[6].strip())
            if off == candidates[0][1]:
                starts.add(candidates[0])
    if not seen or starts != owners.keys() or any(len(names) != 1 for names in owners.values()):
        raise ProvenanceError("need static symbols and per-object contribution bounds")
    for seg, start, end, section in chunks:
        if start == end or section.startswith((".debug", ".stab", ".zdebug")):
            continue
        if (seg, start, end, section) not in owners:
            raise ProvenanceError(f"unattributed map chunk {section}")
        base = bases[seg]
        cursor = base + start
        for row in sorted((s for s in symbols if s.section == section and
                           cursor <= s.va < base + end), key=lambda s: s.va):
            if row.va != cursor:
                raise ProvenanceError(f"ambiguous map coverage in {section}")
            cursor += row.size
        if cursor != base + end:
            raise ProvenanceError(f"incomplete map coverage in {section}")
    for s in symbols:
        if not any(s.unit in names and s.section == section and
                   bases[seg] + start <= s.va < s.va + s.size <= bases[seg] + end
                   for (seg, start, end, section), names in owners.items()):
            raise ProvenanceError(f"unbounded map symbol {s.name}")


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
                _check_map(lines, parsed.symbols)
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
    records, count, layout, _, debug = _old_or_new_dbi(dbi)
    start, fixed, length = layout[:3]
    if len(debug) >= 10 and debug[8:10] != b"\xff\xff":
        raise ProvenanceError("OMAP source addresses are unsupported")
    modules = []
    at = start
    for name, stream, size in _modules(msf, dbi, start, count, fixed):
        obj = dbi.index(b"\0", at + fixed) + 1
        end = dbi.index(b"\0", obj)
        modules.append((name, stream, size, dbi[obj:end].decode("utf8", "surrogateescape")))
        at = start + ((end + 4 - start) & ~3)
    headers = _section_headers(msf, debug)
    if not headers:
        raise ProvenanceError("no PDB section RVAs")
    sc = take(dbi, start + count, length, "DBI section contributions")
    width = _SC_WIDTH.get(int.from_bytes(sc[:4], "little"))
    if not width or (len(sc) - 4) % width:
        raise ProvenanceError("missing or invalid DBI contributions")
    groups = defaultdict(list)
    comdats = {}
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
        span = _span(section, va, va + size, flags)
        groups[module].append(span)
        if span.executable and flags & 0x1000:
            comdats[segment, offset] = size
    contributions, groups = groups, {}
    names = Counter(modules[i][0] for i in contributions)
    types = TypeTable(msf.stream(2))
    joined = _Symbols(types)
    folded = []
    pooled = [p for i, spans in contributions.items() if modules[i][0] in ("* CIL *", "* Linker *")
              for p in spans if not p.executable]
    for i, spans in contributions.items():
        name, stream, size, obj = modules[i]
        if names[name] > 1:
            name = f"{obj}({name})"
        if name in groups:
            raise ProvenanceError(f"ambiguous DBI module {name}")
        groups[name] = spans
        if size > 4 and (stream is None or not name.strip()
                         or size > len(msf.stream(stream))):
            raise ProvenanceError(f"missing stream or contributions for {name}")
        if size > 4:
            # parse_pdb joins publics and procedures by address. Check each module
            # before that join can hide a second claimant at the same address.
            symbols = _Symbols(types)
            symbols.read(msf.stream(stream)[:size], 4, name)
            joined.publics.update(symbols.publics)
            for segment, offset in symbols.procs.keys() | symbols.data.keys():
                if not 1 <= segment <= len(headers):
                    raise ProvenanceError(f"unknown segment for {name}")
                section, rva, _ = headers[segment - 1]
                va = base + rva + offset
                if not any(p.section == section and p.start_va <= va < p.end_va
                           for p in groups[name]):
                    key = segment, offset
                    if key in comdats and key in symbols.procs and key not in symbols.data:
                        folded.append((key, symbols.procs.pop(key)))
                        continue
                    if key in symbols.data and key not in symbols.procs:
                        label, length, _ = symbols.data[key]
                        if any(p.section == section and p.start_va <= va < p.end_va
                               and va + length <= p.end_va for p in pooled):
                            symbols.data[key] = (label, length, "")
                            continue
                    raise ProvenanceError(f"symbol outside DBI contribution of {name}")
            joined.procs.update(symbols.procs)
            joined.data.update(symbols.data)
    # ICF aliases require a real claimant of exactly the same extent.
    for key, alias in folded:
        if key not in joined.procs or not joined.procs[key].size == alias.size == comdats[key]:
            raise ProvenanceError(f"{alias.name} outside DBI contribution of {alias.unit}")
    if records < len(msf):
        joined.read(msf.stream(records), 0, "")
    index = _index(groups)
    # The PE linker merges uninitialized input sections into .data.
    bss = {p.start_va for spans in groups.values() for p in spans if p.bss}
    if bss:
        groups = {name: [replace(p, section=".bss") if p.bss and p.section == ".data" else p
                         for p in spans] for name, spans in groups.items()}
    items, covered = defaultdict(list), set()
    # Public-only records have no size. Bound the reader's next-address
    # estimate by the contribution, never truncate a typed data or procedure record.
    public_only = {(headers[seg-1][0], base + headers[seg-1][1] + offset)
                   for seg, offset in joined.publics.keys() - joined.procs.keys() - joined.data.keys()
                   if 1 <= seg <= len(headers)}
    # Anonymous, unsized inline tables cannot bind a COFF definition. Do not
    # let the next-symbol heuristic invent an extent across a COMDAT boundary.
    anonymous = {base + headers[seg-1][1] + off
                 for (seg, off), (name, size, unit) in joined.data.items()
                 if unit and not name and not size and headers[seg-1][0] == ".text"}
    for s in _join(joined, headers):
        if not s.name and s.kind == "data" and base + s.va in anonymous:
            continue
        va = base + s.va
        entries = index[s.section]
        at = bisect_right(entries, va, key=lambda row: row[0]) - 1
        if at < 0 or va >= entries[at][1]:
            if s.unit:
                raise ProvenanceError(f"{s.name} outside DBI contribution")
            continue
        start, end, owner = entries[at]
        size = min(s.size, end-va) if (s.section, va) in public_only else s.size
        if (s.unit and s.unit != owner) or va + size > end:
            raise ProvenanceError(f"{s.name} outside DBI contribution of {owner}")
        section = ".bss" if s.section == ".data" and start in bss else s.section
        items[owner].append(_item(s.name, va, size, section, s.kind == "func"))
        if s.kind == "func":
            covered.add((owner, s.section, start))
    for owner, spans in groups.items():
        for span in spans:
            if span.executable and (owner, span.section, span.start_va) not in covered:
                if owner == "* Linker *" or span.section in (".text$x", ".text$y"):
                    # Never offer a partially attributed module to the stitcher.
                    items.pop(owner, None)
                    break
                raise ProvenanceError(f"no attributed function in DBI contribution of {owner}")
    return groups, items


def load_pdb_tus(pdb_path: Path, *, arch: str, image_base: int) -> dict[str, ProvenTu]:
    path = assert_clean_room_path(pdb_path)
    try:
        groups, items = _contributions(MsfFile(path.read_bytes()), image_base)
    except (FormatError, struct.error, IndexError) as error:
        raise ProvenanceError(str(error)) from error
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
        for span in spans[1:]:
            rows = sorted((va, name) for name, va in manifest.symbols.items()
                          if span.start_va <= va < span.end_va)
            for (va, name), end in zip(rows, [v for v, _ in rows[1:]] + [span.end_va]):
                size = tu.symbol_sizes.get(name, end - va)
                items[unit.source].append(_item(name, va, size, span.section, False))
    _index(groups)
    return _make(groups, items, "sh_manifest", path, manifest.image.arch)
