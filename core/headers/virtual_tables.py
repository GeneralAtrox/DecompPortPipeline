"""Read the virtual tables that a compiler makes for classes, place by place.

A class of the probe derives from the one that is asked about, and copies it: every class has a
copy constructor, but not every one has a constructor without arguments. That makes the compiler
write the table. The names in it tell the class, the access and the parameters of each function.
"""
from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import replace

from core.headers.index import HeaderTree
from core.headers.parse import Decl
from core.headers.type_facts import Fact, TypeFacts
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError

_WORD = 4
_PROBE = "dp_table_"


def has_overloads(tree: HeaderTree, decl: Decl, new: Collection[str] = ()) -> bool:
    """Whether virtual functions of the class share their name with others. The type records don't
    tell those apart. Those with a name in `new` count too: a change of a base may make them
    virtual."""
    if decl.template or not tree.has_virtuals(decl):
        return False
    methods = [m for m in tree.members(decl) if m.kind == "method" and m.name != decl.name]
    names = [method.name for method in methods]
    inherited = {name for base in tree.bases(decl) for name in tree.virtual_names(base)}
    return any(
        names.count(m.name) > 1 and (m.is_virtual or m.name in inherited or m.name in new)
        for m in methods
    )


def table_probes(names: Sequence[str]) -> str:
    rows = (
        f"struct {_PROBE}{i} : public {name} {{ {_PROBE}{i}(const {_PROBE}{i}& other); }};\n"
        f"{_PROBE}{i}::{_PROBE}{i}(const {_PROBE}{i}& other) : {name}(other) {{}}\n"
        for i, name in enumerate(names)
    )
    return "".join(rows)


def with_tables(facts: TypeFacts, unit: ObjectUnit, names: Sequence[str]) -> TypeFacts:
    """The facts, with every place of the tables of these classes among them."""
    classes: dict[str, Mapping[str, Fact]] = dict(facts.classes)
    for index, name in enumerate(names):
        entries = {}
        for symbol in unit.symbols:
            table = re.fullmatch(rf"\?\?_7{_PROBE}{index}@@6B(.*)@", symbol.name)
            if not table or symbol.section_index is None:
                continue
            of = f" for {table[1]}" if table[1] else ""
            for reloc in unit.relocs_by_section.get(symbol.section_index, ()):
                at = reloc.offset - symbol.offset  # what describes the class stands before it
                if at >= 0:
                    text = "~" if _PROBE in reloc.target_name else reloc.target_name
                    entries[f"vtable{of}[{at // _WORD}]"] = Fact("entry", at, text)
        if not entries:
            raise CompileError(f"the object holds no virtual table of {name}")
        classes[facts.roots[name]] = {**classes[facts.roots[name]], **entries}
    return replace(facts, classes=classes)
