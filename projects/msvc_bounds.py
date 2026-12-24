"""Which references of a unit lead out of the variable that they name, and which variables would share
a byte.

The linker only adds a reference's distance to its variable's address. `z_local[1]` of an array of one
element is then the same code as the variable behind it, and a wrong function that says so fits the
program. Where a variable ends is known from the compiled unit, whoever vouches for its address.

Compilers do write such distances for right code. Two are taken, if what the registers hold proves them, as
`msvc_reach` tells:
- `array[i - 1]` is a distance ahead of the array, with a register that brings it back into it. Either the
  code tells the least that the index can be, by a comparison, a `switch` or the rounds of a loop, or nothing
  is known of it and the distance is no longer than one element, of an array of two or more: indexes may
  count from one.
- A loop over an array compares its pointer with the array's end, where nothing is read. The pointer has to
  start in the same array and to move towards the end, the loop has to go on only ahead of it, and nothing
  that is read by the pointer may lie behind it. A walk over a field of each element ends as far behind the
  array as that field stands in its element.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence

from core.schema import RelocSite
from formats import ObjectUnit
from formats.base import SymbolDef
from matching.reloc_compare import without_local_index
from projects.msvc_flow import has_index
from projects.msvc_reach import Reach
from projects.msvc_spans import Spans

ADDRESS = "IMAGE_REL_I386_DIR32"


class VariableBounds:
    """The size of every variable that a unit defines, `static` or not.

    In an object a variable without a value seems to hold the place of an unused one behind it. `listed`
    gives the true sizes, and `private` the instructions of a function that use a variable on the stack whose
    address nobody has. Both are only asked where they matter: see `msvc_listing` and `msvc_locals`."""

    def __init__(
        self, unit: ObjectUnit, listed: Callable[[], Mapping[str, int]],
        private: Callable[[bytes, Sequence[RelocSite]], Collection[int]] = lambda code, sites: (),
    ) -> None:  # fmt: skip
        self._listed, self._private = listed, private
        self._found: dict[tuple[bytes, tuple[RelocSite, ...], bool], dict[int, str]] = {}
        empty = {section.index for section in unit.sections if section.bss}
        self._empty = {symbol.name for symbol in unit.symbols if symbol.section_index in empty}
        code = {section.index for section in unit.sections if section.executable}
        self._sizes = {
            symbol.name: symbol.size for symbol in unit.symbols
            if symbol.size > 0 and not symbol.is_function and not symbol.name.startswith(".")
            and symbol.section_index not in code
            and (symbol.section_index is not None or symbol.storage_class == "common")
        }  # fmt: skip

    def _size(self, name: str) -> int:
        size = self._sizes[name]
        return min(size, self._listed().get(without_local_index(name), size)) if name in self._empty else size

    def _is_inside(self, site: RelocSite) -> bool:
        size = self._sizes[site.target_name]
        return 0 <= site.addend < size and (not site.addend or site.addend < self._size(site.target_name))

    def outside(
        self, code: bytes, sites: Sequence[RelocSite], is_code: bool = True
    ) -> dict[int, str]:
        """{offset of a site: its variable} of each that leads out of its variable, unless the code shows
        that it is one of the two, or that is in it but has a register beside it that leads out. The `code` starts
        with an instruction, or is data. The same code is asked for again and again: as a witness, and as itself."""
        plain = bytearray(code)  # what the linker writes tells nothing that the sites don't
        for site in sites:
            plain[site.offset : site.offset + 4] = bytes(len(plain[site.offset : site.offset + 4]))
        key = bytes(plain), tuple(sites), is_code
        if key not in self._found:
            self._found[key] = self._outside(*key)
        return dict(self._found[key])

    def _outside(self, code: bytes, sites: Sequence[RelocSite], is_code: bool) -> dict[int, str]:
        odd = [
            one for one in sites
            if one.kind == ADDRESS and one.target_name in self._sizes and not self._is_inside(one)
        ]  # fmt: skip
        if odd and is_code:
            sizes = {one.target_name: self._size(one.target_name) for one in odd}
            proven = Reach(Spans(code, sites), sizes).proven(odd)
            if len(proven) < len(odd) and (private := self._private(code, sites)):
                proven |= Reach(Spans(code, sites, private), sizes).proven(odd)
            odd = [one for one in odd if one.offset not in proven]
        if is_code and not odd:
            named = [one for one in sites if one.kind == ADDRESS and one.target_name in self._sizes]
            if named and has_index(code, named):
                sizes = {one.target_name: self._size(one.target_name) for one in named}
                out = Reach(Spans(code, sites, self._private(code, sites)), sizes).led_out()
                odd = [one for one in named if one.offset in out]
        return {one.offset: one.target_name for one in odd}


def sharing(variables: Mapping[str, SymbolDef], places: Collection[tuple[str, int]]) -> set[str]:
    """The variables that share a byte with another one, if they are at these addresses. One that is
    said to be at several still takes up the bytes at each of them."""
    found: set[str] = set()
    open_: list[tuple[int, str]] = []  # (end, name) of those that reach the address
    for name, start in sorted(places, key=lambda one: one[1]):
        open_ = [one for one in open_ if one[0] > start]
        if others := {other for _, other in open_ if other != name}:
            found |= {name, *others}
        open_.append((start + max(variables[name].size, 1), name))
    return found


def addresses_of(places: Collection[tuple[SymbolDef, int]]) -> dict[int | str, set[int]]:
    """{section, or name of a variable: where it is, by each of the places}"""
    found: dict[int | str, set[int]] = defaultdict(set)
    for variable, address in places:
        found[variable.section_index].add(address - variable.offset)
        found[variable.name].add(address)
    return found
