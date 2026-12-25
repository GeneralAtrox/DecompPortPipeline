"""Which class derives from which, as the constructors and destructors of a stripped program show it.

Both store the class's own vtable into the object. A constructor does so behind the constructors of
its bases, a destructor before the destructors of them, so the order of the stores is the lineage,
if only the two are told apart. A constructor returns the object and can take arguments, a destructor
does neither. Virtual functions tell what a destructor is: a vtable has the one that also deletes,
which takes a flag, and that one leads to the others. But a virtual function can construct as well,
as `Reset() { new (this) List; }` does, itself or with a constructor that it calls.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterator, Mapping

from symbols.cold_facts import Summary
from symbols.cold_model import Draft

_FLAG = 4  # bytes that a deleting destructor takes: whether to free the object
_OBJECT = ("P", "T", 0)
_MAX_ANCESTORS = 256
Stored = Mapping[int, list[str]]  # function: classes whose tables it stores into its object, in order


class Lineage:
    """Finds `makers` and the bases of `drafts`, with `find_makers`."""

    def __init__(self) -> None:
        self.summaries: Mapping[int, Summary] = {}
        self.pops: Mapping[int, int | None] = {}
        self.drafts: dict[str, Draft] = {}
        self.table_of: dict[int, tuple[str, int]] = {}  # vtable: class, offset in it
        self.makers: dict[int, str] = {}  # constructor: class
        self._holders: dict[int, set[str]] = {}  # virtual function: classes that have it

    def _ancestors(self, name: str) -> dict[tuple[str, int], None]:
        """Every base with its offset, the class itself first."""
        return ancestors_of(name, self.drafts)

    def find_makers(self) -> None:
        """Constructors store their own class's table last, destructors first."""
        stored: dict[int, list[str]] = {}
        for va, summary in self.summaries.items():
            names = [self.table_of[value][0] for what, root, offset, value in summary.events
                     if what == "store" and root == "T" and offset == 0
                     and self.table_of.get(value, ("", 1))[1] == 0]  # fmt: skip
            if names:
                stored[va] = names
        self._holders = self._find_holders()
        callers = self._destroyed_by(stored)
        for va in sorted(stored, key=lambda va: (va in callers, va)):  # constructors know best
            names, users = stored[va], callers.get(va, {})
            is_destructor = bool(users)
            if va in self._holders and not is_destructor and not self._constructs(va, "", stored):
                continue  # a virtual function that does something else with the object
            own = names[0] if is_destructor else names[-1]
            for name in names:  # RTTI knows better
                if {base for base, _ in self._ancestors(name)} >= set(names):
                    own = name
            if is_destructor and names[0] not in users:
                self._chain_users(names, users)
                continue
            for name in users:
                if name not in names:  # its own destructor had nothing to do, so this is its base's
                    self._chain([name, names[0]])
            self.drafts[own].seeds.add((va, 0))
            if not is_destructor and va not in self._holders:
                self.makers[va] = own
            chain = names if is_destructor else names[::-1]
            self._chain(chain[chain.index(own) :])
        self._bases_from_calls(stored)
        self._bases_from_objects(stored)
        self._keep_nearest()

    def _chain_users(self, names: list[str], users: Mapping[str, bool]) -> None:
        """For the destructor of a class derived from `names[0]`: the store of its own table was
        dropped, as this one follows at once. What it does to the object says nothing of the base.
        Whoever calls it for a base has a class in between, which may have no table to be seen."""
        owners = [name for name, is_base in users.items() if not is_base]
        for name in owners:
            self._chain([name, *names])
        for name, is_base in users.items():
            if is_base:
                self._chain([name, *(owners if len(owners) == 1 else names)])

    # --- constructor or destructor ------------------------------------------------------------

    def _own_slots(self, draft: Draft) -> tuple[int, ...]:
        """The virtual functions that get the object itself, not a base somewhere in it."""
        return next((table.slots for table in draft.tables if table.offset == 0), ())

    def _find_holders(self) -> dict[int, set[str]]:
        found: dict[int, set[str]] = defaultdict(set)
        for name, draft in self.drafts.items():
            for slot in self._own_slots(draft):
                found[slot].add(name)
        return dict(found)

    def _destroyed_by(self, stored: Stored) -> dict[int, dict[str, bool]]:
        """The destructors among the virtual functions of each class, and those that its virtual
        functions call for the object itself: its own destructor, or (True) that of a base."""
        found: dict[int, dict[str, bool]] = defaultdict(dict)
        for name, draft in self.drafts.items():
            work = []
            for slot in self._own_slots(draft):
                if slot in stored:
                    if self._constructs(slot, name, stored):
                        continue
                    if self._deletes(slot):
                        found[slot][name] = False
                work.append((slot, False))
            while work:
                va, is_inside = work.pop()
                has_stored = is_inside  # then only a base's table can follow
                for what, root, offset, value in self.summaries[va].events:
                    if root != "T" or offset:
                        continue
                    has_stored |= what == "store"
                    if what != "call" or value not in stored or self._constructs(value, name, stored):
                        continue
                    if found[value].get(name, 2) > has_stored:
                        found[value][name] = has_stored
                        work.append((value, True))
        return {va: users for va, users in found.items() if users}

    def _deletes(self, slot: int) -> bool:
        """Whether a virtual function can be a destructor: it takes the flag, or hands the object to
        a function such as `operator delete`, as a `Release` does."""
        return self.pops.get(slot) == _FLAG or any(
            at == 4 and value == _OBJECT for _, at, value in self.summaries[slot].passed
        )

    def _constructs(self, va: int, name: str, stored: Stored) -> bool:
        """Whether a function that a virtual function of the class calls, or that is one, is a
        constructor. Where neither its result nor its arguments tell, the order does: it stores the
        class's table behind what a base does, a destructor stores it first, or not at all."""
        if va not in self._holders and (self.summaries[va].returns_this or self.pops.get(va)):
            return True
        names: Collection[str] = self._holders.get(va) or {name}
        for what, root, offset, value in self.summaries[va].events:
            if root == "T" and offset == 0:
                if what == "store":
                    return stored[va][0] not in names and not names.isdisjoint(stored[va])
                if value in stored:
                    return not names.isdisjoint(stored[va])
        return False

    # --- bases --------------------------------------------------------------------------------

    def _chain(self, names: list[str]) -> None:
        """Each class in turn derives from the next one, unless RTTI has said so already. No class
        derives from itself: what was found first stays."""
        for name, base in zip(names, names[1:]):
            if not self.drafts[name].has_rtti and (name, 0) not in self._ancestors(base):
                self.drafts[name].bases.setdefault((base, 0))

    def _bases_from_calls(self, stored: Stored) -> None:
        """A constructor that calls another one for the same address has its class as a base."""
        direct: dict[str, set[str]] = defaultdict(set)
        for va in stored:
            own = self.makers.get(va)
            if own is None or self.drafts[own].has_rtti:
                continue
            for what, root, offset, value in self.summaries[va].events:
                base = self.makers.get(value) if what == "call" and root == "T" else None
                if what == "store" and root == "T" and offset == 0:
                    break  # what follows its own table are members
                if base and base != own and offset == 0:
                    direct[own].add(base)
        for own, bases in direct.items():
            if not any((own, 0) in self._ancestors(base) for base in bases):
                self.drafts[own].bases.update({(base, 0): None for base in bases})

    def _bases_from_objects(self, stored: Stored) -> None:
        """Where a constructor is inlined into the function that allocates the object, that one shows
        the bases: it calls their constructors, then it stores the class's own table."""
        for va, summary in self.summaries.items():
            built: dict[object, list[str]] = defaultdict(list)
            parts: dict[object, list[tuple[int, str, int]]] = defaultdict(list)
            tables: dict[object, dict[int, int]] = defaultdict(dict)  # offset: the last one there
            used = set()  # through its vtable, or destroyed: what follows is another object
            for what, root, offset, value in summary.events:
                if root in used or not (isinstance(root, tuple) or root == "T" and va in self.makers):
                    continue
                name = self.makers.get(value) if what == "call" else self.table_of.get(value, ("",))[0]
                if what == "call" and offset == 0 and not name and (not value or value in stored):
                    used.add(root)
                elif offset == 0 and name and built[root][-1:] != [name]:
                    built[root].append(name)
                elif offset > 0 and name and what == "call":
                    parts[root].append((offset, name, len(built[root])))
                elif offset > 0 and name:
                    tables[root][offset] = value
            for root, names in built.items():
                if len(set(names)) < len(names):
                    continue
                self._chain(names[::-1])
                for offset, base, before in parts[root]:
                    if before < len(names) and self._leads_back(tables[root].get(offset), offset):
                        self._chain_part(names[before], base, offset)

    def _leads_back(self, table: int | None, offset: int) -> bool:
        """Whether a vtable is that of a second base. A member can have a constructor inside as well,
        but only the functions of a base go back from it to the whole object."""
        slots = next((t.slots for t in self.drafts[self.table_of[table][0]].tables if t.va == table),
                     ()) if table else ()  # fmt: skip
        return any(what == "call" and root == "T" and at == -offset
                   for slot in slots for what, root, at, _ in self.summaries[slot].events)  # fmt: skip

    def _chain_part(self, name: str, base: str, offset: int) -> None:
        if not self.drafts[name].has_rtti and all(name != one for one, _ in self._ancestors(base)):
            self.drafts[name].bases.setdefault((base, offset))

    def _keep_nearest(self) -> None:
        """Of several bases at one offset, those that another one derives from are no direct ones."""
        for draft in self.drafts.values():
            if not draft.has_rtti and len(draft.bases) > 1:
                further = {(n, by + at) for base, by in draft.bases for n, at in self._ancestors(base)
                           if n != base}  # fmt: skip
                draft.bases = {pair: None for pair in draft.bases if pair not in further}


def ancestors_of(name: str, drafts: Mapping[str, Draft]) -> dict[tuple[str, int], None]:
    """Every base with its offset, the class itself first."""
    found = {(name, 0): None}
    for base, offset in _bases_of(found, drafts):
        found.setdefault((base, offset))
    return found


def _bases_of(
    found: dict[tuple[str, int], None], drafts: Mapping[str, Draft]
) -> Iterator[tuple[str, int]]:
    """Bases of everything in `found`, which may grow while this runs."""
    work = list(found)
    while work:
        name, at = work.pop()
        for base, offset in drafts[name].bases if name in drafts else ():
            if (base, at + offset) not in found and len(found) < _MAX_ANCESTORS:
                work.append((base, at + offset))
                yield base, at + offset
