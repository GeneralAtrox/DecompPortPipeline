"""Prove that the classes in a lean header are laid out as in the full headers.

First the compiler writes the size of every class and the offset of every field into a table, with
the full headers or their PCH in front. The object is only read, never run. Then those numbers
become assertions that are compiled against the lean header alone. Virtual tables are compared by
the slots that both compiles give to the same functions.
"""
from __future__ import annotations

import re
import struct
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from core.header_compile import HeaderCompiler, error_lines
from core.header_index import HeaderTree
from core.header_sources import HeaderSources
from core.lean_select import LEAN_NAME, LeanContext
from core.lean_text import KeptClass
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError

_TABLE = "_dp_layout"
_END = "<end>"  # stands for the slot behind the last one
_THUNK = re.compile(r"\?\?_9.*\$B(\d|[A-P]+@)A[A-Z]$")


@dataclass(frozen=True)
class Layout:
    """Sizes and offsets by the C expression that gives them, and virtual slots by function."""

    values: Mapping[str, int]
    slots: Mapping[str, int] = field(default_factory=dict)

    def differences(self, other: Layout) -> tuple[str, ...]:
        """What has another value in `other`, or none."""
        found = []
        for mine, theirs in ((self.values, other.values), (self.slots, other.slots)):
            for name, value in mine.items():
                if theirs.get(name) != value:
                    found.append(f"{name} is {theirs.get(name)}, expected {value}")
        return tuple(found)


@dataclass(frozen=True)
class LayoutProof:
    build_id: str
    assertions: int
    slots: int
    unproven: tuple[str, ...]  # members that `offsetof` can't be asked about
    mismatches: tuple[str, ...] = ()
    error: str | None = None
    seconds: float = 0.0

    @property
    def passed(self) -> bool:
        return bool(self.assertions) and not self.mismatches and self.error is None


@dataclass(frozen=True)
class Questions:
    """What to ask the compiler about some classes."""

    expressions: tuple[str, ...]  # sizes and offsets
    functions: tuple[tuple[str, str], ...] = ()  # virtual ones whose name alone tells them apart
    bases: tuple[str, ...] = ()  # classes whose number of slots a derived class shows
    aligned: tuple[str, ...] = ()  # classes whose alignment is asked for too

    @property
    def slot_names(self) -> list[str]:
        named = [f"{owner}::{name}" for owner, name in self.functions]
        return named + [f"{base}::{_END}" for base in self.bases]

    @property
    def numbers(self) -> list[str]:
        return [*self.expressions, *(alignment_of(index) for index in range(len(self.aligned)))]

    @property
    def helpers(self) -> str:
        """The classes that show the alignment of others."""
        rows = (f"struct dp_align_{i} {{ char first; {n} it; }};" for i, n in enumerate(self.aligned))
        return "".join(f"{row}\n" for row in rows)


def alignment_of(index: int) -> str:
    return f"offsetof(dp_align_{index}, it)"


def questions_about(classes: Iterable[KeptClass], tree: HeaderTree) -> Questions:
    expressions, functions, bases = [], [], []
    for kept in classes:
        expressions.append(f"sizeof({kept.name})")
        expressions += [f"offsetof({kept.name}, {name})" for name in kept.fields]
        if tree.has_virtuals(kept.decl):
            bases.append(kept.name)
        names = [m.name for m in tree.members(kept.decl) if m.kind == "method"]
        for member in kept.functions:
            is_plain = member.access == "public" and re.fullmatch(r"\w+", member.name)
            if member.is_virtual and is_plain and names.count(member.name) == 1:
                functions.append((kept.name, member.name))
    return Questions(tuple(expressions), tuple(functions), tuple(bases))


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
    compiler: HeaderCompiler, prologue: str, asked: Questions,
    files: Mapping[str, str] | None = None,
) -> Layout:  # fmt: skip
    """The layout behind `prologue`, which holds the `#include` lines."""
    source = prologue + asked.helpers + table_source(asked.numbers) + slot_source(asked)
    unit = compiler.compile(source, files)
    slots = read_slots(unit, asked.slot_names)
    if missing := [name for name in asked.slot_names if name not in slots]:
        raise CompileError(f"the object shows no slot for {', '.join(missing[:5])}")
    return Layout(read_table(unit, asked.numbers), slots)


# --- the proof --------------------------------------------------------------------------------


def assertion_lines(values: Mapping[str, int], is_modern: bool = False) -> list[str]:
    """One assertion a line: `static_assert` for C++11, an array type for MSVC 6."""
    if is_modern:
        return [f'static_assert({text} == {n}, "{text}");' for text, n in values.items()]
    return [
        f"typedef char _dp_assert_{index}[({text} == {n}) ? 1 : -1];"
        for index, (text, n) in enumerate(values.items())
    ]


def include_lines(context: LeanContext, sources: HeaderSources) -> str:
    """The `#include` lines of the unit's source file first, because some headers need others
    before them, and then the files of all classes."""
    lines = [f"#include {name}" for name in context.includes]
    files = [*context.files, *(Path(kept.decl.file) for kept in context.classes if kept.decl.file)]
    lines += [f'#include "{sources.relative(path)}"' for path in dict.fromkeys(files)]
    return "\n".join(lines) + "\n"


def prove_lean(
    context: LeanContext, tree: HeaderTree, master: HeaderCompiler, text: str | None = None
) -> LayoutProof:
    """`master` compiles against the full headers, and without its PCH against the lean one.
    `text` replaces the lean header's own text."""
    started = time.perf_counter()
    asked = questions_about(context.classes, tree)
    hidden = tuple(f"{kept.name}::{name}" for kept in context.classes for name in kept.unproven)
    proof = LayoutProof(master.build_id, len(asked.expressions), len(asked.slot_names), hidden)
    if not asked.expressions:
        return replace(proof, error=f"{context.unit} has no class whose layout can be asked for")
    try:
        truth = measure(master, include_lines(context, tree.sources), asked)
        wrong = check_lean(context.text if text is None else text, truth, master, asked)
        proof = replace(proof, mismatches=wrong)
    except CompileError as error:
        proof = replace(proof, error=str(error))
    return replace(proof, seconds=time.perf_counter() - started)


def check_lean(
    text: str, truth: Layout, compiler: HeaderCompiler, asked: Questions
) -> tuple[str, ...]:
    """Compile the known layout as assertions against the lean header, then compare the slots.
    Returns what differs."""
    head = f'#include "{LEAN_NAME}"\n#include <stddef.h>\n{asked.helpers}'
    lines = assertion_lines(truth.values, compiler.has_static_assert)
    source = head + "\n".join(lines) + "\n" + slot_source(asked)
    try:
        unit = compiler.without_pch().compile(source, {LEAN_NAME: text})
    except CompileError as error:
        first, names = head.count("\n") + 1, list(truth.values)
        lines_told = sorted(error_lines(error))
        wrong = [names[n - first] for n in lines_told if first <= n < first + len(names)]
        if not wrong:
            raise
        return tuple(f"{name} is not {truth.values[name]}" for name in wrong)
    return Layout({}, truth.slots).differences(Layout({}, read_slots(unit, asked.slot_names)))
