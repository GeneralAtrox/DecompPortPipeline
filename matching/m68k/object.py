"""What the compiled object of a candidate may hold, read before anything is linked or run.

The lint reads text, and text can be written in many ways. An object cannot hide what it needs: every
function of Windows or of the C library is an undefined symbol in it, and every variable that outlives
a call has a section that can be written, or a common symbol. So neither gets past here, whatever the
source looked like. It also tells which of the kit's functions the routine really reaches: one that
is only named in a macro or in a function that nobody calls is not among them.
"""
from __future__ import annotations

import re
from typing import Iterable, Mapping

from formats import ObjectUnit
from formats.base import SectionView, SymbolDef

MEMORY = frozenset({"gen_load", "gen_store"})
DEVICE = frozenset({"gen_device_rd", "gen_device_wr"})
CHARGE = frozenset({"gen_native_charge"})
OBSERVER = frozenset({"gen_observe"})
HELPERS = MEMORY | DEVICE | CHARGE | OBSERVER | {"gen_call"}
STATE = frozenset({"m68k", "rom", "ram"})
# What the compiler itself refers to: for the table of a `switch` and of an index, for a frame of more
# than a page, and for loops that copy or clear. A source that names one of them is refused.
GENERATED = frozenset({"__ImageBase", "__chkstk", "memcpy", "memset"})
_SECTIONS = frozenset({".text$mn", ".rdata", ".pdata", ".xdata", ".chks64", ".debug$S", ".drectve"})
_ORDERS = frozenset({'/DEFAULTLIB:"LIBCMT"', '/DEFAULTLIB:"OLDNAMES"'})  # to the linker, from /MT
_FACTS = frozenset({"@comp.id", "@feat.00", "@vol.md"})  # absolute symbols that say how it was compiled
MOST_DATA = 32  # bytes in the tables of a source. What is larger was in the cartridge, and is read from there
_CONSTANT = re.compile(r"__(?:xmm|ymm|real|mask)@[\w@]+")  # a name that no C source can write
Promise = tuple[frozenset[str], bool, str]  # functions of the kit, whether they are used, who says so


def _of_section(section: SectionView) -> str | None:
    if section.name == ".drectve":
        orders = set(section.data.decode("latin-1").replace("\0", " ").split()) - _ORDERS
        return f"it gives the linker orders: {' '.join(sorted(orders))[:80]}" if orders else None
    if section.bss or not section.readonly:
        return f"it has variables that outlive a run ({section.name}, {section.size} bytes)"
    if section.name not in _SECTIONS or section.executable != (section.name == ".text$mn"):
        return f"it has a section {section.name}, which no routine needs"
    return None


def _of_symbol(symbol: SymbolDef, sections: Mapping[int, SectionView], suffix: str, words: set[str]) -> str | None:
    name = symbol.name
    if symbol.storage_class == "common":
        return f"it has a variable that outlives a run: {name.removesuffix(suffix)}"
    if symbol.is_weak or symbol.storage_class == "import":
        return f"{name} may be replaced by another file's"
    if symbol.storage_class == "undefined":
        if name in HELPERS | STATE or name in GENERATED and name not in words:
            return None
        return f"it needs {name.removesuffix(suffix)}, which is no function of the kit"
    if symbol.storage_class == "absolute":
        return None if name in _FACTS else f"it sets the address of {name}"
    if symbol.storage_class != "external" or name.endswith(suffix):
        return None
    if _CONSTANT.fullmatch(name) and sections[symbol.section_index].name == ".rdata":
        return None
    return f"other files can see its {name}: make it static"


def _table_bytes(unit: ObjectUnit) -> int:
    """The bytes of data that the source brings along, in whatever they are declared. The constants of
    the compiler's own vector code have sections of their own, under names that no source can write."""
    own = {one.section_index for one in unit.symbols if _CONSTANT.fullmatch(one.name)}
    return sum(one.size for one in unit.sections if one.name == ".rdata" and one.index not in own)


def reached(unit: ObjectUnit, symbol: str) -> frozenset[str]:
    """All undefined symbols that the code of a function refers to, and that of what it calls. Every
    function has a section of its own, since /O2 stands for /Gy too."""
    homes = {one.name: one.section_index for one in unit.symbols if one.section_index is not None}
    outside = {one.name for one in unit.symbols if one.section_index is None}
    pending, seen, found = [homes[symbol]], set(), set()
    while pending:
        if (index := pending.pop()) in seen:
            continue
        seen.add(index)
        for site in unit.relocs_by_section.get(index, ()):
            if site.target_name in outside:
                found.add(site.target_name)
            elif site.target_name in homes:
                pending.append(homes[site.target_name])
    return frozenset(found)


def object_problems(
    unit: ObjectUnit, symbol: str, suffix: str, source: str, promises: Iterable[Promise] = (),
    known: frozenset[str] = frozenset(),
) -> list[str]:  # fmt: skip
    """Why the object must not be linked. `suffix` ends each name that the harness gave to a function
    of the source, and `symbol` is the routine with it. `known` are functions beside the kit's."""
    sections = {section.index: section for section in unit.sections}
    words = set(re.findall(r"\w+", source))
    found = [_of_section(section) for section in unit.sections]
    found += [_of_symbol(one, sections, suffix, words) for one in unit.symbols if one.name not in known]
    if (size := _table_bytes(unit)) >= MOST_DATA:
        found.append(f"it has tables of {size} bytes: read them from the cartridge with gen_load")
    problems = list(dict.fromkeys(filter(None, found)))
    home = next((one for one in unit.symbols if one.name == symbol and one.section_index is not None), None)
    if home is None or not sections[home.section_index].executable:
        return [*problems, f"it has no function {symbol.removesuffix(suffix)} that other files can see"]
    used = reached(unit, symbol)
    for helpers, is_declared, what in promises:
        if is_declared and not used & helpers:
            problems.append(f"{what} declared, but no call of the routine reaches {' or '.join(sorted(helpers))}")
        elif not is_declared and used & helpers:
            problems.append(f"{' and '.join(sorted(used & helpers))} is used, but {what} not declared")
    return problems
