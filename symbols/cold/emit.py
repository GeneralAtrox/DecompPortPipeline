"""Writes recovered classes as a C++ header that Visual C++ 6 compiles to the same layout.

Each field has its offset behind it, `float field_08; /* 0x08 */`, which is what `core.onboard.prepare_types`
reads. Gaps are filled, so that every member and `sizeof` come out as they are in the program.
"""
from __future__ import annotations

import re
import subprocess
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from core.run_scope import compiler_timeout
from core.worker.sandbox_exec import SandboxExec
from symbols.cold.layout import ColdField
from symbols.cold.model import ColdClass, ColdProgram, classes_by
from symbols.cold.sigs import STDCALL, ColdSignature

PRELUDE = """#pragma once
#ifndef DP_COLD_TYPES
#define DP_COLD_TYPES
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
#endif
"""
_KEYWORDS = frozenset(
    """asm auto bool break case catch char class const const_cast continue default delete do double
    dynamic_cast else enum explicit extern false float for friend goto if inline int long mutable
    namespace new operator private protected public register reinterpret_cast return short signed
    sizeof static static_cast struct switch template this throw true try typedef typeid typename
    union unsigned using virtual void volatile wchar_t while type_info""".split()
)  # `type_info` is declared by the compiler itself
_MAX_STUB_ARGUMENTS = 64
_ERROR = re.compile(r"^(.*?error [CD]\d+:.*)$", re.MULTILINE)


@dataclass(frozen=True)
class _Shape:
    """How a class is written: its base, if that can be one here, and where its own part begins."""

    base: ColdClass | None
    start: int
    has_vptr: bool


def identifiers(classes: Iterable[ColdClass]) -> dict[str, str]:
    """A name for each class that C++ takes, no two alike: `ns::Foo` becomes `ns_Foo`."""
    found: dict[str, str] = {}
    taken = set(_KEYWORDS)
    for one in classes:
        plain = re.sub(r"\W+", "_", one.name.removeprefix(".?AV").removeprefix(".?AU")).strip("_")
        plain = f"T_{plain}" if not plain or plain[0].isdigit() else plain
        name, count = plain, 1
        while name in taken:
            count += 1
            name = f"{plain}_{count}"
        taken.add(name)
        found[one.name] = name
    return found


def ordered(classes: Sequence[ColdClass]) -> list[ColdClass]:
    """Bases before the classes that derive from them."""
    by_name, found, state = classes_by(classes), {}, {}
    for root in classes:
        work = [root]
        while work:
            one = work[-1]
            state[one.name] = "open"
            waits = [by_name[base] for base, _ in one.bases
                     if base in by_name and base not in state]  # fmt: skip
            if waits:
                work.append(waits[0])
                continue
            found.setdefault(one.name, one)
            work.pop()
    return list(found.values())


def _shape(one: ColdClass, by_name: Mapping[str, ColdClass]) -> _Shape:
    """Only a base at offset 0 that fits, and has virtual functions if this class has, is written as
    one. Others stay members: C++ would put them elsewhere."""
    base = next((by_name[name] for name, at in one.bases if at == 0 and name in by_name), None)
    has_vptr = 0 in one.vptrs or bool(one.slots)
    if base is not None and base.name != one.name and base.size and base.size <= one.size and (
        (0 in base.vptrs or bool(base.slots)) == has_vptr
        and not (one.slots and len(base.slots) > len(one.slots))
    ):
        return _Shape(base, base.size, has_vptr)
    return _Shape(None, 4 if has_vptr else 0, has_vptr)


def _slot_text(index: int, va: int, signature: ColdSignature | None) -> str:
    """A virtual function gets the object in `ecx` and nothing needs to say so. One that gets it on the
    stack is `__stdcall`, and what it takes off there has the object in front of the arguments."""
    result, size = "void", 0
    if signature:
        result, size = signature.returns, signature.stack_bytes
        if signature.convention == STDCALL:
            result, size = f"{result} {STDCALL}", max(size - 4, 0)
    count = min(size // 4, _MAX_STUB_ARGUMENTS)
    arguments = ", ".join(f"uint32_t a{n}" for n in range(count)) or "void"
    return f"    virtual {result} vf_{4 * index:02X}({arguments}); // slot {index}: 0x{va:08X}"


def _own_fields(one: ColdClass, shape: _Shape) -> list[ColdField]:
    """What the header states for this class itself, with the vtable pointers of other bases."""
    vptrs = [ColdField(at, 4, "void*") for at in one.vptrs if at >= max(shape.start, 1)]
    own = [field for field in one.fields if field.offset >= shape.start]
    return sorted([*own, *vptrs], key=lambda field: field.offset)


def _members(one: ColdClass, shape: _Shape) -> list[str]:
    lines, at = [], shape.start
    own = _own_fields(one, shape)

    def pad(until: int) -> None:
        if until > at:
            lines.append(f"    uint8_t _pad_{at:02X}[0x{until - at:X}]; /* 0x{at:02X} */")

    for index, field in enumerate(own):
        if field.offset < at:
            continue
        pad(field.offset)
        size, text = field.size, f"{field.type_name} {member_name(field)}"
        if field.type_name == "object":  # as far as anything is known to lie in it
            size = (own[index + 1].offset if index + 1 < len(own) else one.size) - field.offset
            text = f"uint8_t {member_name(field)}[0x{size:X}]"
        lines.append(f"    {text}; /* 0x{field.offset:02X} */")
        at = field.offset + size
    pad(one.size)
    return lines


def member_name(field: ColdField) -> str:
    return f"{'object' if field.type_name == 'object' else 'field'}_{field.offset:02X}"


def _declaration(one: ColdClass, shape: _Shape, names: Mapping[str, str],
                 signatures: Mapping[int, ColdSignature]) -> list[str]:  # fmt: skip
    head = f"struct {names[one.name]}"
    if shape.base:
        head += f" : public {names[shape.base.name]}"
    known = len(shape.base.slots) if shape.base else 0
    lines = [f"// {one.name}: sizeof 0x{one.size:X}, from {one.size_source}"]
    lines += [f"// base {names.get(base, base)} at 0x{at:X}" for base, at in one.bases
              if not (shape.base and shape.base.name == base)]  # fmt: skip
    lines.append(head + " {")
    slots = one.slots or ((0,) if shape.has_vptr and not shape.base else ())
    lines += [_slot_text(index, va, signatures.get(va)) for index, va in enumerate(slots)
              if index >= known]  # fmt: skip
    return [*lines, *_members(one, shape), "};", ""]


def _placeholders(classes: Sequence[ColdClass]) -> str:
    """Flat ABI skeletons. Never inherit an access-derived base size or force packing."""
    names = identifiers(classes)
    lines = [PRELUDE]
    for one in classes:
        if one.size_source != "alloc":
            if one.has_rtti:
                lines.append(f"struct {names[one.name]};")
            continue
        lines.append(f"struct {names[one.name]} {{")
        at = 0

        def pad(end):
            if end > at:
                lines.append(f"    uint8_t pad_0x{at:02x}[{end - at}]; /* 0x{at:02x} */")

        slots = set(one.vptrs)
        slots.update(t.offset for t in one.tables)
        fields = [ColdField(pos, 4, "void*") for pos in sorted(slots)]
        for field in sorted([*fields, *one.fields], key=lambda f: f.offset):
            pos = field.offset
            if pos < at or not field.size:
                continue
            pad(pos)
            at = pos
            if field.type_name == "object" or pos % field.size or one.size % field.size:
                pad(field.end)
            else:
                lines.append(f"    {field.type_name} field_0x{pos:02x}; /* 0x{pos:02x} */")
            at = field.end
        pad(one.size)
        lines.extend(["};", ""])
    return "\n".join(lines)


def emit_cold_header(
    classes: Sequence[ColdClass], signatures: Mapping[int, ColdSignature] | None = None,
    *, placeholder_compatible: bool = False,
) -> str:
    """Declarations of `classes`, bases first. Classes that nothing is known of are left out.
    The members are packed, since a `double` may lie where Visual C++ would not put one."""
    if placeholder_compatible:
        return _placeholders(ordered(classes))
    kept = [one for one in ordered(classes) if one.size]
    by_name, names = classes_by(kept), identifiers(kept)
    lines = [PRELUDE, "#pragma pack(push, 1)", ""]
    for one in kept:
        lines += _declaration(one, _shape(one, by_name), names, signatures or {})
    return "\n".join([*lines, "#pragma pack(pop)", ""])


def emit_checks(classes: Sequence[ColdClass]) -> str:
    """Declarations that do not compile unless each field and size is where the program has it."""
    kept = [one for one in ordered(classes) if one.size]
    by_name, names = classes_by(kept), identifiers(kept)
    lines = ["#include <stddef.h>", ""]
    for number, one in enumerate(kept):
        name = names[one.name]
        lines.append(f"typedef char size_{number}[sizeof({name}) == 0x{one.size:X} ? 1 : -1];")
        end = 0
        for field in _own_fields(one, _shape(one, by_name)):
            if field.offset < end:
                continue
            end = field.offset + field.size
            lines.append(
                f"typedef char at_{number}_{field.offset:X}"
                f"[offsetof({name}, {member_name(field)}) == 0x{field.offset:X} ? 1 : -1];"
            )
    return "\n".join([*lines, ""])


def compile_header(
    compiler: Path, header: str, checks: str, folder: Path, timeout_s: float | None = None
) -> tuple[int, list[str]]:
    """(number of errors, the first ones) of Visual C++ 6. It only compiles: nothing is linked or
    run. A compiler that fails without naming an error counts as one."""
    (folder / "cold.h").write_text(header, encoding="ascii", errors="replace")
    (folder / "check.cpp").write_text(f'#include "cold.h"\n{checks}', encoding="ascii")
    command = [str(compiler), "/nologo", "/c", "/W3", "/X", f"/I{compiler.parent / 'include'}",
               "/Focheck.obj", "check.cpp"]  # fmt: skip
    environment = {"SystemRoot": "C:\\Windows", "PATH": str(compiler.parent)}
    result = SandboxExec.run(
        command, cwd=folder, env=environment, stdin=subprocess.DEVNULL, capture_output=True,
        timeout=compiler_timeout(120.0) if timeout_s is None else timeout_s, check=False,
    )  # fmt: skip
    said = (result.stdout + result.stderr).decode("latin-1")
    errors = _ERROR.findall(said)
    if not errors and (result.returncode or not (folder / "check.obj").is_file()):
        errors = [f"exit code {result.returncode}: {said.strip()[-300:]}"]
    return len(errors), errors[:5]


def check_program(
    program: ColdProgram, compiler: Path, folder: Path
) -> tuple[int, list[str], Counter]:
    """Compile the header of a whole program with every check; also what the header has."""
    header = emit_cold_header(program.classes, program.signatures)
    checks = emit_checks(program.classes)
    count, errors = compile_header(compiler, header, checks, folder)
    parts = Counter(classes=header.count("\nstruct "), offsets=checks.count("offsetof("),
                    sizes=checks.count("sizeof("), slots=header.count("    virtual "))  # fmt: skip
    return count, errors, parts
