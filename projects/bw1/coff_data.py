"""Check the writable definitions a BW1 compiler actually emitted, including optimized and local statics."""
from __future__ import annotations

import re
from collections.abc import Callable, Collection, Iterator
from dataclasses import dataclass, replace
from difflib import SequenceMatcher
from pathlib import Path

from core.c_phases import replace_trigraphs
from formats import FormatError, ObjectUnit, load_object
from modes.lint_text import Finding, blanked
from projects.bw1.data_lint import (
    HeaderPlaces,
    active_source,
    addressed,
    extern_declaration,
    internal,
    is_variable,
    null_guarded_builds,
)
from projects.bw1.labels import label_pairs
from projects.bw1.layout import WINDOWS_BUILDS, module_lists
from projects.bw1.mac_source import Decl, Source
from projects.bw1.mac_symbols import MsvcName
from projects.bw1.mac_types import Mangled
from projects.bw1.modules import Lists
from projects.dtk_files import symbol_rows
from projects.msvc_names import convention

# RTTI, pooled strings and MSVC initialization guards (including label-objects' hex spelling).
_BLOCK = r"@\?(?:[0-9]|[A-P]+@)\?\?"
_GENERATED = re.compile(r"^_?\?\?_(?:R[0-4]|C@)")
_BARE_GUARD = re.compile(r"_?\$S(?:[0-9]+|_[0-9a-fA-F]+)")
_LOCAL_GUARD = re.compile(rf"_?\?\$S[0-9]+{_BLOCK}(.+)@4(?:EA|IA|KA)")
_LOCAL = re.compile(rf"^\?(\w+){_BLOCK}(.+)")
_ANONYMOUS = re.compile(r"@\?A(?:0x)?[0-9a-fA-F]+@")
_C_LOCAL = re.compile(r"^_?(\w+)\$\d+$")
_IMAGE_COMDAT_SELECT_ANY = 2
_IOS = {"__Wios_init", "__Ios_init"}
_BSS = re.compile(r"\s+\.bss\s+start:0x([\da-fA-F]+)\s+end:0x([\da-fA-F]+)\b")


@dataclass(frozen=True)
class Placements:
    names: Collection[str] | None = None
    shared: Collection[str] = ()
    ios_pairs: Collection[int] = ()
    objects: Collection[str] | None = None


def _module_of(root: Path, build: str, path: str, lists: dict[str | None, Lists]) -> str:
    """The DLL's folder below the build's config that lists the unit, or "" for the game itself."""
    owner = path.replace("\\", "/").removeprefix("src/").casefold() + ":"
    owners = []
    for module, row in lists.items():
        splits = root / row.splits
        if splits.is_file() and owner in map(str.rstrip, splits.read_text(encoding="utf-8").casefold().splitlines()):
            owners.append(module or "")
    if len(owners) > 1:
        raise FormatError(f"{build}/{path}: ambiguous module placement")
    return owners[0] if owners else ""


def read_placements(root: Path, build: str, module: str = "") -> Placements:
    """Only global writable objects can place another unit's copy. DTK need not mark the winner 'comdat'."""
    names, shared, wide, narrow, objects = set(), set(), set(), set(), set()
    for row in symbol_rows(root / module_lists(root, build)[module or None].symbols):
        name = row["name"]
        names.add(name)
        section = row["section"].partition("$")[0]
        va = int(row["va"], 16)
        if va and row["type"] == "object" and section in (".data", ".bss", ".rdata"):
            objects.add(name)
        if row["type"] != "object" or section not in (".data", ".bss"):
            continue
        if not va:
            continue
        attrs = row["attributes"].split()
        if "scope:local" in attrs:
            if int(row["size"] or "0", 16) != 1:
                continue
            if name == "__Wios_init":
                wide.add(va)
            elif name == "__Ios_init" or name == "data_0x" + row["va"].lower():
                narrow.add(va)
        elif "scope:global" in attrs or "comdat" in attrs:
            shared.add(name)
    return Placements(names, shared, {va for va in wide if va + 1 in narrow}, objects)


def _placed_ios(unit: ObjectUnit, path: str, splits: Path, places: Placements) -> bool:
    """VC6 <iostream> declares two ordinary statics. DTK often names the second byte by address.

    Neither name alone identifies a local. Require the adjacent bytes at this unit's actual BSS offsets.
    """
    if not places.ios_pairs:
        return False
    pair = {s.name: s for s in unit.symbols if s.name in _IOS and s.storage_class == "static"
            and s.section == ".bss" and not s.is_comdat}
    if pair.keys() != _IOS or not splits.is_file():
        return False
    wide, narrow = pair["__Wios_init"], pair["__Ios_init"]
    if wide.section_index != narrow.section_index or wide.offset + 1 != narrow.offset:
        return False
    # COFF infers sizes up to the next symbol, including padding. DTK supplies the byte widths.
    section = next((s for s in unit.sections if s.index == wide.section_index), None)
    if section is None or not section.bss or not 0 <= wide.offset < narrow.offset < section.size:
        return False
    owner = path.removeprefix("src/") + ":"
    inside = False
    for line in splits.read_text(encoding="utf-8").splitlines():
        if line and not line[0].isspace():
            inside = line.rstrip() == owner
        elif inside and (match := _BSS.match(line)):
            start, end = int(match[1], 16), int(match[2], 16)
            return start + narrow.offset + 1 <= end and start + wide.offset in places.ios_pairs
    return False


def _guard(raw: str) -> bool:
    if _BARE_GUARD.fullmatch(raw):
        return True
    # The block consumes the owner's leading '?'. Read its entire function signature.
    match = _LOCAL_GUARD.fullmatch(raw)
    return match is not None and convention("?" + match[1]) is not None


def _identity(raw: str) -> tuple[str, bool, bool]:
    """Qualified source name, block scope, anonymous namespace. Keep unreadable names for the refusal."""
    raw = re.sub(r"#\d+$", "", raw)
    if raw.startswith("_?"):
        raw = raw[1:]
    # An encoded block number like ?AB@ can also look like an anonymous namespace.
    local = _LOCAL.match(raw)
    if local:
        raw = "?" + local[2]
    anonymous = bool(_ANONYMOUS.search(raw))
    raw = _ANONYMOUS.sub("@", raw)
    try:
        if local:
            owner = MsvcName(raw)
            return "::".join((*owner.scope, owner.name, local[1])), True, anonymous
        if local := _C_LOCAL.fullmatch(raw):
            return local[1], True, anonymous
        name = MsvcName(raw)
        return "::".join((*name.scope, name.name)), False, anonymous
    except Mangled:
        return raw, False, anonymous


def _span(source: Source, physical: list[str], decl: Decl) -> range:
    """The shared statement through its semicolon, including lines folded by joined()."""
    end = decl.end
    while end < len(physical) and replace_trigraphs(physical[end - 1]).rstrip(" \t\r").endswith("\\"):
        end += 1
    return range(source.line_of(decl.offset), end + 1)


def coff_findings(unit: ObjectUnit, source: Source, headers: HeaderPlaces,
                  versioned_symbols: Collection[str] | None = None, *, target: ObjectUnit | None = None) -> tuple[Finding, ...]:
    """Check emitted slots. A supplied name set represents placements in this build's data."""
    places = Placements(versioned_symbols, versioned_symbols or (), (), versioned_symbols)
    pairs = label_pairs(target, unit) if target is not None else None
    return tuple(one for one, _ in _checks(unit, source, headers, places, pairs=pairs))


def _checks(unit: ObjectUnit, source: Source, headers: HeaderPlaces, places: Placements,
            ios: bool = False, pairs: Collection[str] | None = None) -> Iterator[tuple[Finding, tuple[tuple[int, str], ...]]]:
    """Pair a refusal with its declaration lines. An unlocated symbol has no baseline evidence."""
    if unit.format_name != "coff":
        raise FormatError("expected a BW1 COFF object")
    raw_source = source
    raw_by_line = {(d.start, d.qualified()): d for d in raw_source.decls}
    physical = source.lines
    source = active_source(source, unit.build_id)
    shared = {s.index for s in unit.sections if s.is_comdat and s.coff_selection == _IMAGE_COMDAT_SELECT_ANY}
    ios = ios and re.search(r"(?m)^[ \t]*#[ \t]*include[ \t]*<iostream>", blanked(source.whole)) is not None
    used = set()
    for symbol in unit.symbols:
        section = (symbol.section or "").partition("$")[0]
        if section not in (".data", ".bss") or symbol.storage_class not in ("static", "external"):
            continue
        if _GENERATED.match(symbol.name):
            continue
        if (symbol.section == ".bss" and symbol.storage_class == "static" and _guard(symbol.name)
                and (symbol.name in pairs if pairs is not None else 0 < symbol.size <= 4)):
            continue
        name, local, anonymous = _identity(symbol.name)
        private = local or anonymous or symbol.storage_class == "static"
        candidates = [d for d in source.declared.get(name.split("::")[-1], ()) if is_variable(d)
                      and not extern_declaration(d)
                      and (d.qualified() == name or "::" not in name and private and internal(d))
                      and (not local or d.local) and (not anonymous or d.anonymous)]
        # An inline function's local static can itself be an external COMDAT (std::use_facet).
        # Use the exact linker name before treating block scope as private. Never excuse a source definition.
        if (not candidates and not anonymous and symbol.storage_class == "external" and not symbol.offset
                and symbol.section_index in shared and symbol.name in places.shared):
            continue
        if ios and symbol.name in _IOS and not source.declared.get(name):
            continue
        # VC6 also emits plain _Name for a static. Never borrow a global annotation for a hidden local.
        if private:
            if (not candidates and not local and name in headers.internal_for(unit.build_id)
                    and (places.names is None or symbol.name in places.names)):
                continue
            candidates = [d for d in candidates if internal(d)]
        definitions = [d for d in candidates if not d.in_class]
        lines = tuple((n, source.lines[n - 1]) for d in candidates for n in _span(source, physical, d))
        if len(definitions) > 1:
            yield Finding("unplaced-coff-data", definitions[1].start,
                          f"{unit.build_id} {symbol.section} {symbol.name}: multiple definitions"), lines
            continue

        def _placed(d: Decl) -> bool:
            if addressed(source, d, active_only=True):
                return True
            raw_d = raw_by_line.get((d.start, d.qualified()))
            return (
                raw_d is not None
                and unit.build_id in null_guarded_builds(raw_source, raw_d, active_only=True)
                and places.objects is not None
                and symbol.name in places.objects
            )

        if candidates and all(_placed(d) for d in candidates):
            if placed := next((d for d in candidates if d not in used), None):
                used.add(placed)
                continue
        if not private and not any(internal(d) for d in candidates) and name in headers.names:
            continue
        line = candidates[0].start if candidates else 1
        yield Finding("unplaced-coff-data", line, f"{unit.build_id} {symbol.section} {symbol.name}: no explicit BW1 address"), lines


def built_findings(root: Path, path: str, text: str, headers: HeaderPlaces, *, before: str | None = None,
                   symbols: Callable[[Path, str, str], Placements] = read_placements) -> tuple[Finding, ...]:
    """Inspect available working-tree objects only. A revision must never borrow the checkout's build."""
    source = old = None
    unchanged = {}
    found = []
    for build in WINDOWS_BUILDS:
        for suffix in (".o", ".obj"):
            file = (root / "build" / build / path).with_suffix(suffix)
            if not file.is_file():
                continue
            if source is None:
                source = Source(path, text)
                if before is not None:
                    old = Source(path, before)
                    blocks = SequenceMatcher(None, old.lines, source.lines).get_matching_blocks()
                    unchanged = {b + i: a + i for a, b, size in blocks for i in range(1, size + 1)}
            try:
                unit = load_object(file, build)
                lists = module_lists(root, build)
                module = _module_of(root, build, path, lists)
                row = lists[module or None]
                places = symbols(root, build, module) if (root / row.symbols).is_file() else Placements()
                ios = _placed_ios(unit, path, root / row.splits, places)
                split = (root / "build" / build / module / "obj" / path.removeprefix("src/")).with_suffix(".o")
                pairs = label_pairs(load_object(split, build), unit) if split.is_file() else None
                checks = list(_checks(unit, source, headers, places, ios, pairs))
                # Match the same refusal on the same declarations, even if edits shifted their lines.
                prior = set()
                if old and checks:
                    prior = {(one.text, lines) for one, lines in _checks(unit, old, headers, places, ios, pairs) if lines}
                for one, lines in checks:
                    if (one.text, tuple((unchanged.get(n), line) for n, line in lines)) in prior:
                        one = replace(one, severity="review")
                    found.append(one)
            except (FormatError, OSError) as error:
                found.append(Finding("unreadable-coff", 1, f"{file}: {error}"))
    return tuple(found)
