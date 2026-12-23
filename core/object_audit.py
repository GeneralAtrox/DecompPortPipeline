"""What else an object defines beside the function that was asked for.

One function is matched at a time, so its object may hold that function, what the compiler makes for
it, and inline functions of the headers. A body for a callee, a variable, or code that runs before
`main` would be the source's own invention: the calls and references then look right, although
nothing that they lead to is real.

An object does not say whether an inline function came from a header. That is told from the source's
text, in `source_definitions`.
"""
from __future__ import annotations

import re

from core.symbol_scopes import symbol_names
from formats import ObjectUnit
from formats.base import SectionView, SymbolDef

_START_UP = re.compile(r"\.CRT\$X|\.(?:ctors|dtors|init_array|fini_array|preinit_array)\b|\.init$")
_THREAD = re.compile(r"\.(?:tls|tdata|tbss)\b")  # variables of which each thread has its own
_HANDLERS = re.compile(r"\.text\$[xy]$")  # where MSVC puts the funclets of a function's handlers
# Names that a compiler makes for literals, tables, and the variables inside a function:
# MSVC's $SG12, `_?n@?1??f@@YAHXZ@4HA` and __real@4@..., CodeWarrior's @12 and n$34.
_MADE = re.compile(r"\$|@\d|\.L|__real@|__xmm@|\?\?_|.*@\?|.*\$\d+(?:#\d+)?$|\.\.\.")


# The destructor of a static object in the function, which it hands to `atexit`.
_AT_EXIT = re.compile(r"_?\$E\d+$")


def _is_funclet(symbol: SymbolDef, section: SectionView, target: SymbolDef) -> bool:
    if section.index == target.section_index:  # a label inside the function
        return target.offset < symbol.offset < target.offset + max(target.size, 1)
    if symbol.storage_class == "static" and _AT_EXIT.match(symbol.name):
        return True
    return section.associated_with == target.section_index or bool(_HANDLERS.match(section.name))


def _is_class_table(symbol: SymbolDef, target: SymbolDef) -> bool:
    """CodeWarrior's records of types, and the table of the function's own class, which it writes
    beside the first virtual function. `source_definitions` refuses a source that names either."""
    if symbol.name.startswith("__RTTI__"):
        return symbol.storage_class == "static"
    if not symbol.name.startswith("__vt__"):
        return False
    table, function = symbol_names(symbol.name)[0], symbol_names(target.name)[:1]
    return not table.is_plain and any(table.path[:-1] == one.path[:-1] for one in function)


def extra_definition(unit: ObjectUnit, name: str) -> str | None:
    """What the object defines besides the function `name`, or None."""
    sections = {section.index: section for section in unit.sections}
    target = unit.symbol(name)
    home = sections.get(target.section_index)
    if home is None or not home.executable or not target.is_function:
        return f"{name} is not a function of this object"
    for section in unit.sections:
        if section.size and _START_UP.match(section.name):
            return f"code that runs before main ({section.name})"
        if section.size and _THREAD.match(section.name):
            return f"a variable of each thread ({section.name})"
    for symbol in unit.symbols:
        if symbol.name == target.name or symbol.is_weak:
            continue
        if symbol.storage_class == "common":
            return f"a variable: {symbol.name}"
        section = sections.get(symbol.section_index)
        if section is None or symbol.storage_class in ("section", "label"):
            continue
        if section.is_replaceable:  # `source_definitions` tells those of the source from the rest
            continue
        is_public = symbol.storage_class == "external"
        if section.executable:
            if (symbol.is_function or is_public) and not _is_funclet(symbol, section, target):
                return f"another function: {symbol.name}"
        elif _is_class_table(symbol, target):
            continue
        elif is_public or (section.bss or not section.readonly) and _is_variable(symbol, section):
            return f"a variable: {symbol.name}"
    return None


def _is_variable(symbol: SymbolDef, section: SectionView) -> bool:
    """A static of the file. Only the sections of the program's data hold variables."""
    is_data = re.match(r"\.s?(?:data|bss)\b", section.name) is not None
    return is_data and not _MADE.match(symbol.name)
