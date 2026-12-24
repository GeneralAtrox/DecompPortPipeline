"""Where the variables of a unit are that no map lists, and who says so.

A map leaves out the `static` variables. The linker places a section of an object in one piece
though, so one address in it gives all of them. That address comes from a public variable beside
them, or from other functions of the unit that have the program's code. If they disagree, as MSVC 6
orders the variables of some units anew in every compile, a variable is only known where they refer
to it.

No text may vouch for itself. A function that took in another one refers to what that one refers to,
so the two are one witness. Who wrote a reference is told by the same unit compiled with `/Ob0`,
where no function is put into another: see `Origins`.
"""
from __future__ import annotations

import re
import threading
from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping
from functools import cached_property

from arch import get_adapter
from core.schema import RelocSite
from formats import FormatError, ObjectUnit
from formats.base import SymbolDef
from matching.linked_target import LinkedTarget
from matching.reloc_compare import RelocComparer, is_real_name, without_local_index
from projects.msvc_target import UnitNames, renamed

_ADDRESS, _CALL = "IMAGE_REL_I386_DIR32", "IMAGE_REL_I386_REL32"
_NUMBERED = re.compile(r"_\$E\d+")  # the start-up functions of a file's own variables
_STATED = "_$E_"
_START_UP = "_$E"
_VTABLE = "??_7"
_UNPROVEN = "unproven: "
_Place = tuple[SymbolDef, int]


def _is_start_up(name: str) -> bool:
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
            self._leads[name] |= called | {one for one in names if not _is_start_up(one)}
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


class UnitTarget:
    """The program as one compiled unit sees it, which knows more of its own names than the map.

    `apart` gives the unit compiled with `/Ob0`. It is only asked if a function is a witness."""

    def __init__(self, names: UnitNames, unit: ObjectUnit, apart: Callable[[], ObjectUnit]) -> None:
        self._names, self._raw, self._apart = names, unit, apart
        self._data = {
            section.index for section in unit.sections if not (section.executable or section.is_comdat)
        }
        self._variables = {symbol.name: symbol for symbol in unit.symbols if symbol.section_index in self._data}
        self._functions = {
            symbol.name: symbol for symbol in unit.symbols
            if symbol.is_function and symbol.size and symbol.section_index is not None
        }  # fmt: skip
        self._said_by_map = list(self._by_map())
        self._lock = threading.RLock()  # what one thread asks for first, the others wait for
        self._linked: dict[frozenset, LinkedTarget] = {}
        self._code: dict[str, tuple[int, int] | None] = {}

    @cached_property
    def _origins(self) -> Origins:
        return Origins(self._apart())

    def _by_map(self) -> Iterator[_Place]:
        for name, symbol in self._variables.items():
            vas = self._names.own.get(name, ())
            if symbol.storage_class == "external" and len(vas) == 1:
                yield symbol, next(iter(vas))

    # --- the witnesses ---------------------------------------------------------------------------

    def _code_of(self, name: str) -> tuple[int, int] | None:
        """(address, size) of a function whose code the program has."""
        if name not in self._code:
            self._code[name] = self._names.same_code(self._raw, self._functions[name])
        return self._code[name]

    def _differences(
        self, name: str, target: LinkedTarget, unit: ObjectUnit
    ) -> Iterator[tuple[RelocSite | None, RelocSite | None, str]]:
        """(target's site, compiled site, reason) of each reference that is not proven to be the program's."""
        compiled, (va, size) = unit.slice_symbol(name), self._code_of(name)
        adapter = get_adapter(compiled.arch)
        linked = target.slice_for(compiled, va=va, size=size)
        yield from RelocComparer(adapter, adapter).compare(linked.relocs, compiled.relocs)

    def _places_in(self, name: str) -> list[_Place]:
        """Where a function that has the program's code refers to the unit's variables."""
        symbol, (va, size) = self._functions[name], self._code_of(name)
        found = []
        for site in self._raw.relocs_by_section.get(symbol.section_index, ()):
            offset, variable = site.offset - symbol.offset, self._variables.get(site.target_name)
            if variable and site.kind == _ADDRESS and 0 <= offset <= min(size, symbol.size) - 4:
                field = self._names.whole.image.read_va(va + offset, 4)
                found.append((variable, int.from_bytes(field, "little") - site.addend))
        return found

    @cached_property
    def _said(self) -> dict[str, list[_Place]]:
        """{function: what it says}. A function is no witness unless all else that it refers to is
        proven, and none if it has a variable where the program is known to have another one."""
        by_map, found = self._with({}), {}
        taken, listed = self._names.whole.is_taken, self._names.own
        for name in self._functions:
            if self._code_of(name) is None or not (places := self._places_in(name)):
                continue
            unlisted = {variable.name for variable, _ in places if variable.name not in listed}
            if any(v.name in unlisted and taken(va, self._names.object_name) for v, va in places):
                continue
            try:
                differences = list(self._differences(name, by_map, self._raw))
            except FormatError:
                continue
            if all(
                one and other and reason.startswith(_UNPROVEN)
                and (other.target_name in unlisted or self._is_same_start_up(one, other))
                for one, other, reason in differences
            ):  # fmt: skip
                found[name] = places
        return found

    def _is_same_start_up(self, one: RelocSite, other: RelocSite) -> bool:
        """Whether both refer to the start-up function of one number, which has the same code."""
        name = other.target_name
        is_known = one.target_name == name and one.addend == other.addend and name in self._functions
        return is_known and _is_start_up(name) and self._code_of(name) is not None

    @cached_property
    def _alike(self) -> set[str]:
        """The start-up functions that have the code of another one. If two variables are built in
        the other order, such code is where it was."""
        by_code: dict[bytes, list[str]] = defaultdict(list)
        for name in filter(_is_start_up, self._functions):
            cut = self._raw.slice_symbol(name)
            by_code[get_adapter(cut.arch).mask_relocs(cut.raw_bytes, cut.relocs)].append(name)
        return {name for names in by_code.values() if len(names) > 1 for name in names}

    def _known(self, name: str) -> dict[int | str, int]:
        """{section, or name of a variable: its address}, by those who don't owe it to `name` or to
        a function that `name` owes its own reference to."""
        is_start_up = _is_start_up(name)
        seen: dict[int | str, set[int]] = defaultdict(set)

        def tell(places: list[_Place]) -> None:
            for variable, address in places:
                seen[variable.section_index].add(address - variable.offset)
                seen[variable.name].add(address)

        tell(self._said_by_map)
        for witness, places in self._said.items():
            if witness != name and not (is_start_up and witness in self._alike):
                tell([one for one in places if self._is_apart(witness, name, one[0].name)])
        return {what: next(iter(said)) for what, said in seen.items() if len(said) == 1}

    def _is_apart(self, witness: str, name: str, variable: str) -> bool:
        texts = self._origins.of(witness, variable)
        return bool(texts) and texts.isdisjoint({name} | self._origins.of(name, variable))

    # --- the targets -----------------------------------------------------------------------------

    @cached_property
    def _stated_names(self) -> dict[str, str]:
        """{start-up function: its name with its address}. MSVC only numbers them, so its name is no
        proof of which one is meant, unless the function of that number has the same code and refers
        to the same things. Those that call others come after them."""
        found: dict[str, str] = {}
        left = [name for name in self._functions if _NUMBERED.fullmatch(name) and self._code_of(name)]
        while left:
            unit = renamed(self._raw, lambda name: found.get(name, name)) if found else self._raw
            fits = {}
            for name in left:
                try:
                    target = self._with(self._known(name))
                    is_same = not any(self._differences(name, target, unit))
                except FormatError:
                    continue
                if is_same:
                    fits[name] = f"{_STATED}{self._code_of(name)[0]:08X}"
            if not fits:
                break
            found |= fits
            left = [name for name in left if name not in fits]
        return found

    @cached_property
    def stated(self) -> ObjectUnit:
        """The unit with the address in the name of each start-up function that is known."""
        with self._lock:
            known = self._stated_names
        return renamed(self._raw, lambda name: known.get(name, name)) if known else self._raw

    def _raw_name(self, name: str) -> str:
        return next((raw for raw, stated in self._stated_names.items() if stated == name), name)

    def _is_static(self, name: str) -> bool:
        symbol = self._functions.get(self._raw_name(name))
        return symbol is not None and symbol.storage_class == "static"

    def for_function(self, name: str) -> LinkedTarget:
        """What a function is compared with. Its own references are no evidence for it."""
        with self._lock:
            return self._with(self._known(self._raw_name(name)))

    def misplaced(self, name: str, before: UnitTarget, written: str) -> str | None:
        """A variable that a function refers to at another address than the unit had it at `before`
        somebody wrote the function `written`."""
        raw = self._raw_name(name)
        if raw not in self._functions or self._code_of(raw) is None:
            return None
        with before._lock:
            known = before._known(written)
        return next((v.name for v, va in self._places_in(raw) if known.get(v.name, va) != va), None)

    def place(self, name: str) -> tuple[int, int]:
        """(address, size) of a function of this unit in the program."""
        with self._lock:
            try:
                return self._names.place(name, self._is_static(name))
            except FormatError:
                if name in self._folded and (found := self._code_of(name)):
                    return found
                raise

    @cached_property
    def _by_name(self) -> LinkedTarget:
        return LinkedTarget(self._names.whole.image, self._names.symbols, self._names.whole.constants)

    @cached_property
    def _folded(self) -> dict[str, int]:
        """{`static` function: its address}, of those that the map only gives to another file."""
        found = {}
        for name, symbol in self._functions.items():
            plain = without_local_index(name)
            if symbol.storage_class != "static" or not is_real_name(plain) or plain in self._names.own:
                continue
            if (place := self._code_of(name)) and not any(self._differences(name, self._by_name, self._raw)):
                found[plain] = place[0]
        return found

    def _with(self, known: Mapping[int | str, int]) -> LinkedTarget:
        key = frozenset(known.items())
        if key not in self._linked:
            self._linked[key] = LinkedTarget(
                self._names.whole.image, {**self._names.symbols, **self._local(known)},
                self._names.whole.constants,
            )  # fmt: skip
        return self._linked[key]

    def _local(self, known: Mapping[int | str, int]) -> dict[str, set[int]]:
        """The addresses of the names that only this unit has. One that is not known is nowhere, as
        another file's variable or function of that name is not meant."""
        local: dict[str, set[int]] = defaultdict(set)
        for symbol in self._raw.symbols:
            name = without_local_index(symbol.name)
            if symbol.storage_class != "static" or symbol.section_index is None:
                continue
            if not is_real_name(name):
                if name in self._names.own:
                    local[name] = self._names.own[name]
                continue
            if len(own := self._names.own.get(name, ())) == 1:  # else of two objects of one name
                local[name] |= own
            if name in self._folded:
                local[name].add(self._folded[name])
            if name in self._names.own or symbol.name not in self._variables:
                continue
            address = known.get(symbol.name)
            if symbol.section_index in known:
                address = known[symbol.section_index] + symbol.offset
            if address is not None and not self._names.whole.is_taken(address, self._names.object_name):
                local[name].add(address)
        return local
