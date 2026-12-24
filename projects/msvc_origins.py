"""Which functions a reference in a compiled function comes from, as MSVC puts small ones into others."""
from __future__ import annotations

from collections import defaultdict

from formats import ObjectUnit
from matching.reloc_compare import without_local_index

_CALL = "IMAGE_REL_I386_REL32"
_START_UP = "_$E"
_VTABLE = "??_7"


def is_start_up(name: str) -> bool:
    return name.startswith(_START_UP)


class Origins:
    """Which functions' own texts a function's references come from, itself among them."""

    def __init__(self, apart: ObjectUnit) -> None:
        """`apart` is the unit with no function put into another."""
        self._refers: dict[str, set[str]] = defaultdict(set)
        # What may be put into a function: one that it calls, or whose address it hands to one that is
        # put in, or finds in a table.
        self._leads: dict[str, set[str]] = defaultdict(set)
        for symbol in apart.symbols:
            if symbol.section_index is None or not symbol.size or symbol.name.startswith(_VTABLE):
                continue
            inside = range(symbol.offset, symbol.offset + symbol.size)
            sites = [
                (without_local_index(site.target_name), site.kind)
                for site in apart.relocs_by_section.get(symbol.section_index, ()) if site.offset in inside
            ]  # fmt: skip
            name, names = without_local_index(symbol.name), {target for target, _ in sites}
            called = {target for target, kind in sites if kind == _CALL}
            # The address of a start-up function only goes to `atexit`.
            self._leads[name] |= called | {one for one in names if not is_start_up(one)}
            if symbol.is_function:
                self._refers[name] |= names
        self._reached: dict[str, frozenset[str]] = {}

    def _reach(self, function: str) -> frozenset[str]:
        if function not in self._reached:
            seen, left = set(), [function]
            while left:
                if (name := left.pop()) not in seen and name in self._leads:
                    seen.add(name)
                    left += self._leads[name]
            self._reached[function] = frozenset(seen)
        return self._reached[function]

    def of(self, function: str, variable: str) -> frozenset[str]:
        """The functions whose text names `variable`, of those that may be put into `function`."""
        variable = without_local_index(variable)
        reached = self._reach(without_local_index(function))
        return frozenset(one for one in reached if variable in self._refers.get(one, ()))
