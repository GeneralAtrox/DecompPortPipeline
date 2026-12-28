"""What else an object defines beside the function that was asked for.

One function is matched at a time, so its object may hold that function, what the compiler makes for
it, and inline functions of the headers. A body for a callee, a variable, or code that runs before
`main` would be the source's own invention: the calls and references then look right, although
nothing that they lead to is real.

An object does not say whether an inline function came from a header. That is told from the source's
text, in `source_definitions`.

A whole unit has more functions than the one. What it had before its function was filled in is given
as a baseline: that may stay, but only as it was. A COFF object does not say how long a variable is,
so what an object can't tell of a change is told from the texts, in `unit_lock`.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable, Iterator

from arch import get_adapter
from core.schema import RelocSite
from core.cxx.symbol_scopes import symbol_names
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


# --- what a unit had before -------------------------------------------------------------------

# A name with a number that shifts when anything is added: $SG12, _$E3, @45, n$34 and `with_sizes`'s
# `name#7`. The bytes of `_f@8` are no such number.
_COUNTED = re.compile(r"(^_?\$[A-Z]*|^@|^\.L|\$|#)\d+(?:#\d+)?$")
_MOST_PADDING = 8  # bytes: no variable of MSVC 6 is aligned to more
Content = tuple[object, ...]


class _Contents:
    """What each symbol of an object stands for, the same in two objects of the same code."""

    def __init__(self, unit: ObjectUnit) -> None:
        self.unit = unit
        self.sections = {section.index: section for section in unit.sections}
        self.defined = {
            symbol.name: symbol for symbol in unit.symbols
            if symbol.section_index in self.sections and symbol.storage_class not in ("section", "label")
        }  # fmt: skip
        self._known: dict[str, Content] = {}
        self.has_sizes = unit.format_name == "elf"

    def of(self, name: str) -> Content:
        if name not in self._known:
            self._known[name] = ("itself",)  # if it leads back here
            self._known[name] = self._read(self.defined[name])
        return self._known[name]

    def is_exact(self, symbol: SymbolDef) -> bool:
        """Whether the size of a variable is its own. Elsewhere it runs up to the next symbol: over
        padding, and in a .bss of MSVC over variables that nothing refers to and that have none."""
        if self.has_sizes:
            return not symbol.name.startswith("...")  # CodeWarrior's names for whole sections
        return self.sections[symbol.section_index].is_comdat

    def _read(self, symbol: SymbolDef) -> Content:
        section = self.sections[symbol.section_index]
        kind = (symbol.storage_class, symbol.is_weak, section.name, section.is_replaceable)
        if not symbol.is_function and self.is_exact(symbol):
            kind = (*kind, symbol.size)
        if section.bss or not symbol.size:
            return kind
        cut = self.unit.slice_symbol(symbol.name)
        code = get_adapter(cut.arch).mask_relocs(cut.raw_bytes, cut.relocs)
        if not symbol.is_function and not self.is_exact(symbol):
            code = code.rstrip(b"\0")
        return *kind, code, tuple(map(self._site, cut.relocs))

    def _site(self, site: RelocSite) -> Content:
        name, content = site.target_name, site.target_const_bytes
        told: object = name
        if site.target_kind == "self":
            told = ""
        elif _COUNTED.search(name):
            is_code = name in self.defined and self.defined[name].is_function
            told = self.of(name) if is_code else _COUNTED.sub(r"\1", name)
            if not (name in self.defined and self.is_exact(self.defined[name])):
                content = content and content.rstrip(b"\0")
        inner = tuple(map(self._site, site.target_relocs))
        return (
            site.offset, site.kind, site.target_kind, told, site.addend, content, inner,
            site.weak_default, site.has_vector_twin,
        )  # fmt: skip

    def of_section(self, section: SectionView) -> Content:
        sites = self.unit.relocs_by_section.get(section.index, ())
        held = get_adapter(self.unit.arch).mask_relocs(section.read(0, section.size), sites)
        return section.name, held, tuple(map(self._site, sites))

    def counted(self) -> Counter[Content]:
        """The symbols whose names say nothing, by the rest of the name and what they stand for."""
        names = filter(_COUNTED.search, self.defined)
        return Counter((_COUNTED.sub(r"\1", name), self.of(name)) for name in names)

    def takes(self, name: str, left: Counter[Content]) -> bool:
        """Whether one of those that are `left` of another object is this one. It is used up."""
        key = (_COUNTED.sub(r"\1", name), self.of(name))
        left[key] -= 1
        return left[key] >= 0


def _is_resized(now: _Contents, before: _Contents, name: str) -> bool:
    """Whether a variable with a first value differs by more than padding. All that stand between
    such have a symbol, referred to or not."""
    new, old = now.defined[name], before.defined[name]
    if new.is_function or now.is_exact(new) or now.sections[new.section_index].bss:
        return False
    return abs(new.size - old.size) >= _MOST_PADDING


def _changes(
    now: _Contents, before: _Contents, name: str, is_proven: Callable[[str], bool]
) -> Iterator[str]:
    """What the unit had before and has no longer as it was. What only the function `name` used
    may go: a `static` that nothing calls, and a header's inline function."""
    for old in before.defined.values():
        if old.name == name or _COUNTED.search(old.name):
            continue
        what = "another function" if old.is_function else "a variable"
        if old.name in now.defined:
            is_other = now.of(old.name) != before.of(old.name) or _is_resized(now, before, old.name)
            if is_other and not (old.is_function and is_proven(old.name)):
                yield f"{what}, not as it was before: {old.name}"
        elif old.storage_class == "external" and not (
            old.is_weak or before.sections[old.section_index].is_replaceable
        ):
            yield f"{what} no longer: {old.name}"


def _special_sections(unit: ObjectUnit) -> Counter[Content]:
    """What runs before `main`, and the variables of each thread."""
    contents = _Contents(unit)
    return Counter(
        contents.of_section(section) for section in unit.sections
        if section.size and (_START_UP.match(section.name) or _THREAD.match(section.name))
    )  # fmt: skip


def _known_symbols(
    unit: ObjectUnit, name: str, baseline: ObjectUnit, is_proven: Callable[[str], bool]
) -> frozenset[str] | str:
    """The symbols that the unit had before, or what has changed of them."""
    now, before = _Contents(unit), _Contents(baseline)
    if changed := next(_changes(now, before, name, is_proven), None):
        return changed
    left = before.counted()
    shared = {(s.name, s.size) for s in baseline.symbols if s.storage_class == "common"}
    return frozenset(
        symbol.name for symbol in unit.symbols
        if (symbol.name, symbol.size) in shared and symbol.storage_class == "common"
        or symbol.name in now.defined
        and (now.takes(symbol.name, left) if _COUNTED.search(symbol.name) else symbol.name in before.defined)
    )  # fmt: skip


# --- the audit --------------------------------------------------------------------------------


def extra_definition(
    unit: ObjectUnit, name: str, baseline_unit: ObjectUnit | None = None,
    was_left_out: Callable[[SymbolDef], bool] | None = None,
    is_proven: Callable[[str], bool] = lambda name: False,
) -> str | None:  # fmt: skip
    """What the object defines besides the function `name`, or None. With `baseline_unit`, the
    object of the unit before that function was filled in, whatever was in it has to be there
    unchanged, and only what is new counts. `was_left_out` tells of a new symbol whether it is a
    `static` that the unit's source had all along, and that nothing referred to: such may appear.
    `is_proven` tells of a function whether it now has the code of the program that is matched, or
    is not in there. A compiler puts one function into another, so what was there may change with
    `name`, but only to that. Whether its text is still the same is for `unit_lock` to tell."""
    sections = {section.index: section for section in unit.sections}
    target = unit.symbol(name)
    home = sections.get(target.section_index)
    if home is None or not home.executable or not target.is_function:
        return f"{name} is not a function of this object"
    known = _known_symbols(unit, name, baseline_unit, is_proven) if baseline_unit else frozenset()
    if isinstance(known, str):
        return known
    old = _special_sections(baseline_unit) if baseline_unit else Counter()
    new = _special_sections(unit) - old if baseline_unit else None
    for section in unit.sections:
        if new is not None and not any(section.name == held[0] for held in new):
            continue
        if section.size and _START_UP.match(section.name):
            return f"code that runs before main ({section.name})"
        if section.size and _THREAD.match(section.name):
            return f"a variable of each thread ({section.name})"
    for symbol in unit.symbols:
        if symbol.name == target.name or symbol.is_weak or symbol.name in known:
            continue
        if symbol.storage_class == "common":
            return f"a variable: {symbol.name}"
        section = sections.get(symbol.section_index)
        if section is None or symbol.storage_class in ("section", "label"):
            continue
        if section.is_replaceable:  # `source_definitions` tells those of the source from the rest
            continue
        is_public, what = symbol.storage_class == "external", None
        if section.executable:
            if (symbol.is_function or is_public) and not _is_funclet(symbol, section, target):
                what = "another function"
        elif _is_class_table(symbol, target):
            continue
        elif is_public or (section.bss or not section.readonly) and _is_variable(symbol, section):
            what = "a variable"
        if what and (is_public or was_left_out is None or not was_left_out(symbol)):
            return f"{what}: {symbol.name}"
    return None


def _is_variable(symbol: SymbolDef, section: SectionView) -> bool:
    """A static of the file. Only the sections of the program's data hold variables."""
    is_data = re.match(r"\.s?(?:data|bss)\b", section.name) is not None
    return is_data and not _MADE.match(symbol.name)
