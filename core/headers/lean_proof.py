"""Prove that the classes in a lean header are laid out as in the full headers.

First the compiler writes the size and alignment of every class, and the offset and size of every
field, and the value of every enumerator, into a table, with the full headers or their PCH in front. The object is only read, never
run. Then those numbers become assertions that are compiled against the lean header alone.

What an expression can't ask about, such as private members, bit fields and the order of overloaded
functions, comes from the type records that both compiles write into their objects.
"""
from __future__ import annotations

import re
import struct
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from core.headers.compile import ONE_READER, HeaderCompiler, error_lines
from core.headers.index import HeaderTree
from core.headers.sources import HeaderSources
from core.headers.lean_select import LEAN_NAME, LeanContext
from core.headers.lean_text import KeptClass
from core.headers.type_facts import TypeFacts
from core.headers.type_records import read_facts, record_source
from core.headers.virtual_tables import has_overloads, table_probes, with_tables
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError

_TABLE = "_dp_layout"
_END = "<end>"  # stands for the slot behind the last one
_THUNK = re.compile(r"\?\?_9.*\$B(\d|[A-P]+@)A[A-Z]$")


@dataclass(frozen=True)
class Layout:
    """Sizes and offsets by the C expression that gives them, virtual slots by function, and what
    the type records say about every member."""

    values: Mapping[str, int]
    slots: Mapping[str, int] = field(default_factory=dict)
    types: TypeFacts = TypeFacts()

    @property
    def count(self) -> int:
        return len(self.values) + len(self.slots) + self.types.count

    def differences(self, other: Layout) -> tuple[str, ...]:
        """What has another value in `other`, or none."""
        found = []
        for mine, theirs in ((self.values, other.values), (self.slots, other.slots)):
            for name, value in mine.items():
                if theirs.get(name) != value:
                    found.append(f"{name} is {theirs.get(name)}, expected {value}")
        return (*found, *self.types.differences(other.types))


@dataclass(frozen=True)
class LayoutProof:
    build_id: str
    assertions: int
    slots: int
    unproven: tuple[str, ...]  # members that neither an expression nor a type record tells of
    mismatches: tuple[str, ...] = ()
    error: str | None = None
    seconds: float = 0.0

    @property
    def passed(self) -> bool:
        is_whole = bool(self.assertions) and not self.unproven
        return is_whole and not self.mismatches and self.error is None


@dataclass(frozen=True)
class Questions:
    """What to ask the compiler about some classes."""

    expressions: tuple[str, ...]  # sizes, alignments, offsets and the values of enumerators
    functions: tuple[tuple[str, str], ...] = ()  # virtual ones whose name alone tells them apart
    bases: tuple[str, ...] = ()  # classes whose number of slots a derived class shows
    helpers: str = ""  # the classes that show the alignment of others
    described: tuple[str, ...] = ()  # classes whose type records are read
    tables: tuple[str, ...] = ()  # those whose virtual tables are read too

    @property
    def slot_names(self) -> list[str]:
        named = [f"{owner}::{name}" for owner, name in self.functions]
        return named + [f"{base}::{_END}" for base in self.bases]

    @property
    def probes(self) -> str:
        return record_source(self.described) + table_probes(self.tables)

    def read_facts(self, unit: ObjectUnit) -> TypeFacts:
        """What the object of a source with `probes` says."""
        if not self.described:
            return TypeFacts()
        return with_tables(read_facts(unit, self.described), unit, self.tables)


def field_expressions(owner: str, name: str) -> tuple[str, str]:
    """The place and the size of a field that anyone may use."""
    return f"offsetof({owner}, {name})", f"sizeof((({owner}*)0)->{name})"


def _alignment(kept: KeptClass) -> tuple[str, str]:
    """An expression that gives the class's alignment, and the class that it needs. A derived class
    shows it even where there can be no object of the class itself."""
    helper = "dp_align_" + re.sub(r"\W+", "_", kept.name)
    if kept.decl.key == "union":
        return f"offsetof({helper}, it)", f"struct {helper} {{ char first; {kept.name} it; }};\n"
    text = f"sizeof({helper}) - sizeof({kept.name})"
    return text, f"struct {helper} : public {kept.name} {{ char tail; }};\n"


def enumerator_expression(name: str) -> str:
    return f"(unsigned int)({name})"


def questions_about(
    classes: Iterable[KeptClass], tree: HeaderTree, enumerators: Iterable[str] = ()
) -> Questions:
    expressions, functions, bases, helpers, described, tables = [], [], [], "", [], []
    for kept in classes:
        alignment, helper = _alignment(kept)
        helpers += helper
        described.append(kept.name)
        expressions += [f"sizeof({kept.name})", alignment]
        expressions += [text for name in kept.fields for text in field_expressions(kept.name, name)]
        if tree.has_virtuals(kept.decl):
            bases.append(kept.name)
        if has_overloads(tree, kept.decl):
            tables.append(kept.name)
        names = [m.name for m in tree.members(kept.decl) if m.kind == "method"]
        for member in kept.functions:
            is_plain = member.access == "public" and re.fullmatch(r"\w+", member.name)
            if member.is_virtual and is_plain and names.count(member.name) == 1:
                functions.append((kept.name, member.name))
    expressions += map(enumerator_expression, enumerators)
    return Questions(
        tuple(expressions), tuple(functions), tuple(bases), helpers, tuple(described), tuple(tables)
    )  # fmt: skip


# --- what the compiler makes of the headers ---------------------------------------------------


def table_source(expressions: Sequence[str]) -> str:
    rows = ",\n".join(f"  {text}" for text in expressions)
    head = f'#include <stddef.h>\nextern "C" extern const unsigned int {_TABLE}[] = {{\n'
    return f"{head}{rows}\n}};\n"


def slot_source(asked: Questions) -> str:
    """One function for each slot asked about, so that each has relocations of its own."""
    lines = ['extern "C" void dp_sink(int, ...);']
    for index, (owner, name) in enumerate(asked.functions):
        lines.append(f'extern "C" void dp_slot_of_{index}() {{ dp_sink(0, &{owner}::{name}); }}')
    for index, owner in enumerate(asked.bases, len(asked.functions)):
        lines.append(f"struct dp_after_{index} : public {owner} {{ virtual void dp_end(); }};")
        text = f"dp_sink(0, &dp_after_{index}::dp_end);"
        lines.append(f'extern "C" void dp_slot_of_{index}() {{ {text} }}')
    return "\n".join(lines) + "\n"


def read_table(unit: ObjectUnit, expressions: Sequence[str]) -> dict[str, int]:
    name = _TABLE.lstrip("_")
    symbol = next((s for s in unit.symbols if s.name.lstrip("_") == name), None)
    section = next((s for s in unit.sections if symbol and s.index == symbol.section_index), None)
    if section is None:
        raise CompileError(f"the object holds no {_TABLE}")
    data = section.read(symbol.offset, 4 * len(expressions))
    return dict(zip(expressions, struct.unpack(f"<{len(expressions)}I", data)))


def read_slots(unit: ObjectUnit, names: Sequence[str]) -> dict[str, int]:
    """The slot is part of the name of the thunk that a pointer to a virtual function holds."""
    found = {}
    for symbol in unit.symbols:
        match = re.fullmatch(r"_?dp_slot_of_(\d+)", symbol.name)
        if not match or symbol.section_index is None:
            continue
        for reloc in unit.relocs_by_section.get(symbol.section_index, ()):
            inside = symbol.offset <= reloc.offset < symbol.offset + max(symbol.size, 1)
            if inside and (thunk := _THUNK.match(reloc.target_name)):
                found[names[int(match[1])]] = _number(thunk[1]) // 4
    return found


def _number(text: str) -> int:
    """A number as MSVC writes it into names."""
    if text.isdigit():
        return int(text) + 1
    value = 0
    for char in text.rstrip("@"):
        value = value * 16 + ord(char) - ord("A")
    return value


def measure(
    compiler: HeaderCompiler, prologue: str, asked: Questions
) -> Layout:
    """The layout behind `prologue`, which holds the `#include` lines."""
    source = prologue + asked.helpers + table_source(asked.expressions) + slot_source(asked)
    unit = compiler.compile(source)
    slots = read_slots(unit, asked.slot_names)
    if missing := [name for name in asked.slot_names if name not in slots]:
        raise CompileError(f"the object shows no slot for {', '.join(missing[:5])}")
    return Layout(read_table(unit, asked.expressions), slots, describe(compiler, prologue, asked))


def describe(compiler: HeaderCompiler, prologue: str, asked: Questions) -> TypeFacts:
    if not asked.described:
        return TypeFacts()
    unit = compiler.with_type_records().compile(prologue + asked.probes)
    with ONE_READER:
        return asked.read_facts(unit)


# --- the proof --------------------------------------------------------------------------------


def assertion_lines(values: Mapping[str, int], is_modern: bool = False) -> list[str]:
    """One assertion a line: `static_assert` for C++11, an array type for MSVC 6."""
    if is_modern:
        return [f'static_assert({text} == {n}, "{text}");' for text, n in values.items()]
    return [
        f"typedef char _dp_assert_{index}[({text} == {n}) ? 1 : -1];"
        for index, (text, n) in enumerate(values.items())
    ]


def include_lines(context: LeanContext, sources: HeaderSources, with_enums: bool = False) -> str:
    """The `#include` lines of the unit's source file first, because some headers need others
    before them, and then the files of all classes."""
    lines = [f"#include {name}" for name in context.includes]
    files = [*context.files, *(Path(kept.decl.file) for kept in context.classes if kept.decl.file)]
    if with_enums:
        files += context.enum_files
    lines += [f'#include "{sources.relative(path)}"' for path in dict.fromkeys(files)]
    return "\n".join(lines) + "\n"


def prove_lean(
    context: LeanContext, tree: HeaderTree, master: HeaderCompiler, text: str | None = None
) -> LayoutProof:
    """`master` compiles against the full headers, and without its PCH against the lean one.
    `text` replaces the lean header's own text."""
    started = time.perf_counter()
    asked = questions_about(context.classes, tree, context.enumerators)
    proof = LayoutProof(master.build_id, len(asked.expressions), len(asked.slot_names), ())
    if not asked.expressions:
        return replace(proof, error=f"{context.unit} has no class whose layout can be asked for")
    try:
        truth = measure(master, include_lines(context, tree.sources, with_enums=True), asked)
        wrong = check_lean(context.text if text is None else text, truth, master, asked)
        hidden = tuple(
            f"{kept.name}::{name}"
            for kept in context.classes
            for name in kept.unproven
            if name not in truth.types.of(kept.name)
        )
        proof = replace(proof, mismatches=wrong, unproven=hidden)
    except CompileError as error:
        proof = replace(proof, error=str(error))
    return replace(proof, seconds=time.perf_counter() - started)


def check_lean(
    text: str, truth: Layout, compiler: HeaderCompiler, asked: Questions
) -> tuple[str, ...]:
    """Compile the known layout as assertions against the lean header, then compare the slots and
    the type records. Returns what differs."""
    head = f'#include "{LEAN_NAME}"\n#include <stddef.h>\n{asked.helpers}'
    lines = assertion_lines(truth.values, compiler.has_static_assert)
    source = head + "\n".join(lines) + "\n" + slot_source(asked) + asked.probes
    try:
        ready = compiler.without_pch().with_type_records()
        unit = ready.compile(source, {LEAN_NAME: text})
    except CompileError as error:
        first, names = head.count("\n") + 1, list(truth.values)
        lines_told = sorted(error_lines(error))
        wrong = [names[n - first] for n in lines_told if first <= n < first + len(names)]
        if not wrong:
            raise
        return tuple(f"{name} is not {truth.values[name]}" for name in wrong)
    slots = Layout({}, truth.slots).differences(Layout({}, read_slots(unit, asked.slot_names)))
    return (*slots, *truth.types.lean_differences(asked.read_facts(unit), asked.described))
