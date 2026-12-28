"""Pair compiler-local COFF labels in memory. Never change a linker input or a public symbol."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import replace

from formats import ObjectUnit
from formats.base import SymbolDef
from modes.mode_a.matched_items import matched_items

_NUMBER = r"(?:\d+|_[\da-fA-F]{8})"
_INIT = re.compile(rf"_\$E{_NUMBER}")
_SLOT = re.compile(rf"_?\$S{_NUMBER}")
_SCOPED = re.compile(r"_?\?\$S\d+(@.+)")
_LABEL = re.compile(r"\$L\d+")
_TABLE = re.compile(r"\$T\d+")


def _role(symbol: SymbolDef) -> str:
    name, section = symbol.name, symbol.section or ""
    if symbol.storage_class not in ("static", "label") or not symbol.size:
        return ""
    if section.partition("$")[0] == ".text":
        if _INIT.fullmatch(name) and symbol.storage_class == "static":
            return "initializer"
        if _LABEL.fullmatch(name):
            return "label"
    if section == ".xdata$x" and _TABLE.fullmatch(name):
        return "table"
    if symbol.storage_class == "static":
        if section == ".CRT$XCU" and symbol.size == 4 and _SLOT.fullmatch(name):
            return "slot"
        if section == ".bss":
            if _SLOT.fullmatch(name):
                return "guard"
            if match := _SCOPED.fullmatch(name):
                return "guard" + match[1]
    return ""


class _Labels:
    def __init__(self, unit: ObjectUnit):
        self.sections = {s.index: s for s in unit.sections}
        self.symbols = {s.name: s for s in unit.symbols if s.section_index and s.storage_class != "section"}
        self.roles = {n: role for n, s in self.symbols.items() if (role := _role(s))}
        self.sites = unit.relocs_by_section
        self.slots = []
        self.owners = defaultdict(dict)
        for section in unit.sections:
            if section.name == ".CRT$XCU":
                slots = {s.offset: n for n, s in self.symbols.items()
                         if s.section_index == section.index and self.roles.get(n) == "slot"}
                for r in sorted(self.sites.get(section.index, ()), key=lambda site: site.offset):
                    self.slots.append((slots.get(r.offset), r))
        for name, symbol in self.symbols.items():
            if name not in self.roles and symbol.is_function and not name.startswith(("gap_", "pad_")):
                for key, dest in self.refs(symbol).items():
                    if dest in self.roles:
                        self.owners[name][key] = dest

    def refs(self, symbol: SymbolDef) -> dict[tuple, str]:
        return {(r.offset - symbol.offset, r.kind, r.addend): r.target_name
                for r in self.sites.get(symbol.section_index, ())
                if symbol.offset <= r.offset < symbol.offset + symbol.size}

    def content(self, symbol: SymbolDef) -> bytes:
        data = self.sections[symbol.section_index].read(symbol.offset, symbol.size)
        if symbol.section.startswith(".text") and symbol.alignment_nops:
            return data[:-symbol.alignment_nops]
        return data


def label_pairs(target: ObjectUnit, compiled: ObjectUnit) -> dict[str, str]:
    """Compiled -> split names. Start with ordered CRT entries and common function references.

    A label graph must agree in bytes, sections, relocation fields, addends and
    ordinary destinations. Reject inconsistent or many-to-one correspondences.
    """
    if target.build_id != compiled.build_id or target.arch != compiled.arch:
        return {}
    left, right = _Labels(compiled), _Labels(target)
    roots = []
    if len(left.slots) == len(right.slots):
        for (a, x), (b, y) in zip(left.slots, right.slots):
            if (x.kind == y.kind == "IMAGE_REL_I386_DIR32" and x.addend == y.addend == 0
                    and left.roles.get(x.target_name) == right.roles.get(y.target_name) == "initializer"):
                roots.append((a, b) if a and b else (x.target_name, y.target_name))
    for name in left.owners.keys() & right.owners.keys():
        if left.content(left.symbols[name]) != right.content(right.symbols[name]):
            continue
        mine, theirs = left.owners[name], right.owners[name]
        roots.extend((mine[key], theirs[key]) for key in mine.keys() & theirs.keys())

    def graph(a: str, b: str) -> dict[str, str]:
        todo, seen = [(a, b)], {}
        while todo:
            x, y = todo.pop()
            if x in seen:
                if seen[x] != y:
                    return {}
                continue
            role = left.roles.get(x)
            if not role or role != right.roles.get(y):
                return {}
            one, other = left.symbols[x], right.symbols[y]
            if one.section != other.section:
                return {}
            seen[x] = y
            if role.startswith("guard"):
                if not (left.sections[one.section_index].bss and right.sections[other.section_index].bss
                        and one.size == other.size and 0 < one.size <= 8):
                    return {}
                continue
            if left.content(one) != right.content(other):
                return {}
            refs, expected = left.refs(one), right.refs(other)
            if refs.keys() != expected.keys():
                return {}
            for key, dest in refs.items():
                if dest in left.roles or expected[key] in right.roles:
                    todo.append((dest, expected[key]))
                elif dest != expected[key]:
                    return {}
        return seen

    groups = [pairs for root in set(roots) if (pairs := graph(*root))]
    edges = {item for pairs in groups for item in pairs.items()}
    sources, targets = Counter(x for x, _ in edges), Counter(y for _, y in edges)
    pairs = {x: y for group in groups
             if all(sources[a] == targets[b] == 1 for a, b in group.items())
             for x, y in group.items()}
    occupied = {s.name for s in compiled.symbols}
    while any(y in occupied and y not in pairs for y in pairs.values()):
        pairs = {x: y for group in groups if all(a in pairs and (b not in occupied or b in pairs)
                                               for a, b in group.items()) for x, y in group.items()}
    return pairs


def paired_object(target: ObjectUnit, compiled: ObjectUnit) -> ObjectUnit:
    """Apply only bijective local renames, including all references to them."""
    return _renamed(compiled, label_pairs(target, compiled))


def paired_items(target: ObjectUnit, compiled: ObjectUnit) -> frozenset[str]:
    """Count numbered locals only with an independently established correspondence."""
    pairs = label_pairs(target, compiled)
    ordinary = matched_items(target, _renamed(compiled, pairs))
    labels = {s.name: f"{s.section} {s.name}" for s in target.symbols if _role(s)}
    return ordinary.difference(labels.values()).union(labels[y] for y in pairs.values())


def _renamed(compiled: ObjectUnit, pairs: dict[str, str]) -> ObjectUnit:
    if not any(x != y for x, y in pairs.items()):
        return compiled
    symbols = tuple(replace(s, name=pairs[s.name]) if s.name in pairs else s for s in compiled.symbols)
    relocs = {i: tuple(replace(r, target_name=pairs[r.target_name]) if r.target_name in pairs else r
                       for r in rows) for i, rows in compiled.relocs_by_section.items()}
    return replace(compiled, symbols=symbols, relocs_by_section=relocs)
