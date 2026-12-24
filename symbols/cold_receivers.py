"""How the virtual functions of a class get their object, as the places show that call them.

`mov eax, [ecx]; call [eax + 4]` hands the object over in `ecx`, `push eax; call [ecx + 4]` on the
stack. That tells nothing of a function until it is known what class the object is: `new` made it, a
global or a field holds it, or a caller passed it on. A call through a base speaks for every class that
has the base, as a virtual function that overrides another one is called like it.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterator, Mapping

from symbols.cold_facts import Seen, Summary
from symbols.cold_lineage import ancestors_of
from symbols.cold_model import Draft

_MAX_ROUNDS = 8  # of passing an object on as an argument
Object = tuple[str, int]  # class, offset in it
Slot = tuple[str, int, int]  # class, offset of the vtable, index


class Receivers:
    """`cells` has the classes of static objects, by root, and of what globals point to, by ("*", root).
    `made` has the class of what the call at each site allocates, `word` reads the program's data."""

    def __init__(
        self, summaries: Mapping[int, Summary], drafts: Mapping[str, Draft],
        cells: Mapping[object, set[str]], made: Mapping[int, str], word: Callable[[int], int | None],
    ) -> None:  # fmt: skip
        self._summaries, self._drafts, self._cells, self._made = summaries, drafts, cells, made
        self._word = word
        self._owners: dict[int, set[Object]] = defaultdict(set)  # method: what it gets in `ecx`
        self._holds: dict[Object, set[str]] = defaultdict(set)  # field: classes it points to
        for name, draft in drafts.items():
            for va, shift in draft.gathered:
                self._owners[va].add((name, shift))
            for base, shift in ancestors_of(name, drafts):  # it has their fields
                for at, kept in drafts[base].holds if base in drafts else ():
                    self._holds[name, at + shift].add(kept)
        self._arguments: dict[tuple[int, int], set[Object]] = defaultdict(set)
        self._follow_arguments()

    def _classes(self, va: int, value: tuple | None) -> set[Object]:
        """What a value points to in the function at `va`, as far as that is an object."""
        if value is None:
            return set()
        kind, *rest = value
        if kind == "P":
            root, offset = rest
            if root == "T":
                return {(name, shift + offset) for name, shift in self._owners.get(va, ())}
            if isinstance(root, tuple) and root[0] == "N" and root[1] in self._made:
                return {(self._made[root[1]], offset)}
        elif kind == "K":
            return {(name, 0) for name in self._cells.get(value, ())}
        elif kind == "A":
            return self._arguments.get((va, rest[0]), set())
        elif kind == "F":
            root, offset = rest
            if isinstance(root, tuple) and root[0] == "K":
                start = ("K", self._word(root[1]))  # what a global points to before anything runs
                return {(name, 0) for name in self._cells.get(("*", root)) or self._cells.get(start, ())}
            return self._kept_in(self._classes(va, ("P", root, 0)), offset)
        elif kind == "W":
            return self._kept_in(self._classes(va, rest[0]), rest[1])
        return set()

    def _kept_in(self, objects: set[Object], offset: int) -> set[Object]:
        return {(kept, 0) for name, at in objects for kept in self._holds.get((name, at + offset), ())}

    def _follow_arguments(self) -> None:
        passed = [(va, target, at, value) for va, summary in self._summaries.items()
                  for target, at, value in summary.passed if value and value[0] in "PKAFW"]  # fmt: skip
        for _ in range(_MAX_ROUNDS):
            grown = False
            for va, target, at, value in passed:
                known = self._arguments[target, at]
                new = self._classes(va, value) - known
                known |= new
                grown |= bool(new)
            if not grown:
                break

    # --- slots --------------------------------------------------------------------------------

    def seen(self) -> Seen:
        """What the virtual calls say of each function, by way of the slot that they go through."""
        found: dict[str, set[Slot]] = {"ecx": set(), "stack": set()}
        slots = {(name, table.offset): table.slots
                 for name, draft in self._drafts.items() for table in draft.tables}  # fmt: skip
        for va, summary in self._summaries.items():
            for value, offset, how in summary.virtual_calls:
                if offset % 4 == 0:
                    found[how] |= {(*one, offset // 4) for one in self._classes(va, value)}
        family: dict[Slot, list[Slot]] = defaultdict(list)
        for one, other in self._overrides(slots):
            family[one].append(other)
            family[other].append(one)
        functions = {}
        for how, seen in found.items():
            work = list(seen)
            while work:
                new = [other for other in family[work.pop()] if other not in seen]
                seen.update(new)
                work += new
            functions[how] = frozenset(
                slots[name, at][index] for name, at, index in seen if index < len(slots.get((name, at), ()))
            )
        return Seen(functions["ecx"], functions["stack"])

    def _overrides(self, slots: Mapping[Object, tuple[int, ...]]) -> Iterator[tuple[Slot, Slot]]:
        """The same virtual function in a class and in its base."""
        for name, draft in self._drafts.items():
            for base, shift in draft.bases:
                for table in self._drafts[base].tables if base in self._drafts else ():
                    own = slots.get((name, shift + table.offset), ())
                    for index in range(min(len(own), len(table.slots))):
                        yield (name, shift + table.offset, index), (base, table.offset, index)
