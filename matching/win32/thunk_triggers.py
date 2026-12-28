"""Isolated VC++ translation units for native compiler-generated thunks."""
from __future__ import annotations

import re

from core.schema import SliceRecord
from formats.object_unit import ObjectUnit


def thunk_trigger(kind: str, name: str = "Probe", *, base: str | None = None, slot: int = 0) -> str:
    """Force a vftable or take a virtual member pointer. Slot numbers start at zero.

    Compile each probe alone with the target compiler and flags. The thunk's
    spelling and bytes are evidence from the object, never inferred from C++.
    """
    for identifier in (name, base):
        if identifier is not None and not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", identifier):
            raise ValueError("expected a C++ identifier")
    if not name or name == base:
        raise ValueError("invalid class hierarchy")
    parent = f" : {base}" if base else ""
    if kind == "??_9":
        if type(slot) is not int or not 0 <= slot <= 4095:
            raise ValueError("invalid virtual slot")
        methods = "".join(f"    virtual void method{i}();\n" for i in range(slot + 1))
        # Inherited slots precede the one whose pointer escapes.
        prefix = f"struct {base} {{\n{methods}}};\n" if base else ""
        body = "" if base else methods
        return (prefix + f"struct {name}{parent} {{\n{body}}};\n"
                f"void ({name}::*target)() = &{name}::method{slot};\n")
    if kind not in ("??_G", "??_E") or slot != 0:
        raise ValueError("expected a deleting destructor or a vcall thunk")
    prefix = f"struct {base} {{ virtual ~{base}() {{}} }};\n" if base else ""
    # One constructed instance forces the scalar form. An array needs the vector form.
    array = "[2]" if kind == "??_E" else ""
    return (prefix + f"struct {name}{parent} {{ virtual ~{name}() {{}} }};\n"
            f"{name} *make_probe() {{ return new {name}{array}; }}\n")


def thunk_body(unit: ObjectUnit, kind: str, name: str = "Probe") -> SliceRecord:
    """Return only a unique defined code slice. A weak alias proves no emitted body."""
    if kind not in ("??_G", "??_E", "??_9"):
        raise ValueError("unknown thunk")
    prefix = kind if kind == "??_9" else f"{kind}{name}@@"
    code = {section.index for section in unit.sections if section.executable}
    found = [s for s in unit.symbols if s.name.startswith(prefix) and s.section_index in code
             and s.size and s.is_function]
    if len(found) != 1:
        raise ValueError(f"expected one defined {prefix} thunk, got {len(found)}")
    return unit.slice_symbol(found[0].name)
