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

A distance within the variable is not enough either. All bytes that are read or written there have to be the
variable's, and an address that is made from it must not be told to leave it later on, as `msvc_led` finds: by a
register beside the field, where two ways meet, behind a search that found nothing, or handed on. Of an index that no
comparison and no mask tells anything of, nothing is said.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Collection, Mapping, Sequence

from core.schema import RelocSite
from formats import ObjectUnit
from formats.base import SymbolDef
from matching.reloc_compare import without_local_index
from projects.msvc_given import Leads, all_lead
from projects.msvc_led import Field, fields_of
from projects.msvc_locals import Locals
from projects.msvc_names import Returned, returned_by
from projects.msvc_reach import Reach
from projects.msvc_spans import Rows, Spans, no_rows
from projects.msvc_width import bytes_used

ADDRESS = "IMAGE_REL_I386_DIR32"
_TAKEN = Field(0, True)  # what a field is taken for that is in no instruction


class VariableBounds:
    """The size of every variable that a unit defines, `static` or not.

    In an object a variable without a value seems to hold the place of an unused one behind it. `listed`
    gives the true sizes, and `own` which variables on the stack the instructions of a function use, or None if
    that is not understood. `rows` tells how long the elements of a variable's rows are, and `leads` whether it has a
    pointer in it. All are only asked where they matter: see `msvc_listing`, `msvc_locals` and `msvc_types`."""

    def __init__(
        self, unit: ObjectUnit, listed: Callable[[], Mapping[str, int]],
        own: Callable[[bytes, Sequence[RelocSite]], Locals | None] = lambda code, sites: Locals(),
        rows: Rows = no_rows, leads: Leads = all_lead,
    ) -> None:  # fmt: skip
        self._listed, self._own, self._rows, self._leads = listed, own, rows, leads
        self._found: dict[tuple[bytes, tuple[RelocSite, ...], Returned | None], dict[int, str]] = {}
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

    def _is_inside(self, site: RelocSite, width: int = 0) -> bool:
        """Whether so many bytes from the field's address on are the variable's, or its first one if they are none."""
        end = site.addend + max(width, 1)
        return 0 <= site.addend and end <= self._sizes[site.target_name] and (
            end == 1 or end <= self._size(site.target_name)
        )

    def outside(
        self, code: bytes, sites: Sequence[RelocSite], function: str | None = ""
    ) -> dict[int, str]:
        """{offset of a site: its variable} of each that leads out of its variable, unless the code shows
        that it is one of the two, or that is in it but has a register beside it that leads out. The `code` is
        that of the `function`, whose name tells what it gives back, or data if that is None. The same code is
        asked for again and again: as a witness, and as itself."""
        plain = bytearray(code)  # what the linker writes tells nothing that the sites don't
        for site in sites:
            plain[site.offset : site.offset + 4] = bytes(len(plain[site.offset : site.offset + 4]))
        returned = None if function is None else returned_by(function)
        key = bytes(plain), tuple(sites), returned
        if key not in self._found:
            self._found[key] = self._outside(*key)
        return dict(self._found[key])

    def _outside(self, code: bytes, sites: Sequence[RelocSite], returned: Returned | None) -> dict[int, str]:
        named = [one for one in sites if one.kind == ADDRESS and one.target_name in self._sizes]
        fields = fields_of(code) if named and returned is not None else {}
        widths = {one.offset: fields[one.offset].width for one in named if one.offset in fields}
        odd = [
            one for one in named if not self._is_inside(one, widths.get(one.offset, 0))
            and not (widths.get(one.offset, 0) > 1 and self._is_inside(one, bytes_used(code, one.offset)))
        ]  # fmt: skip
        if returned is None or not odd and not any(fields.get(one.offset, _TAKEN).is_pointer for one in named):
            return {one.offset: one.target_name for one in odd}
        sizes = {one.target_name: self._size(one.target_name) for one in named}
        # All is asked with everything that the stack is known to hold. What is forgotten there makes an index an
        # unknown one, which is taken where a known one is not: it proves nothing.
        reach = Reach(Spans(code, sites, self._own(code, sites), returned, self._rows), sizes, self._leads)
        proven = reach.proven(odd) if odd else set()
        out = {one.offset for one in odd if one.offset not in proven} | reach.led_out()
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
