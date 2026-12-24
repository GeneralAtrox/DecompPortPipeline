"""Classes of a stripped x86-32 program: vtables, inheritance, fields and sizes.

RTTI gives names and bases where the program was compiled with /GR. Everywhere else a class is what
a constructor shows: it stores the address of a table of functions into the object. Nothing but the
program's bytes is read here; debug information only ever judges the result, in `cold_eval`.
"""
from __future__ import annotations

import time
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import replace

from formats.base import BinaryImage
from symbols.cold_code import ColdImage
from symbols.cold_facts import (
    FP_RESERVE, Summary, frame_helpers, takes_x87_arguments, x87_imports,
)  # fmt: skip
from symbols.cold_floats import spread_floats
from symbols.cold_flow import Flow
from symbols.cold_layout import extent, resolve_fields
from symbols.cold_model import ColdClass, ColdProgram, Draft, classes_by
from symbols.cold_sigs import (
    is_unoptimised, live_registers, recover_signatures, resolve_pops,
)  # fmt: skip
from symbols.cold_thunks import without_link_thunks
from symbols.rtti import VTable, extract_rtti

_FIELD_ROUNDS = 3
_MAX_METHODS = 20_000  # of one class, with all that they pass the object on to


class _Recovery:
    def __init__(self, image: BinaryImage) -> None:
        self.cold = ColdImage(image)
        self.functions, self.memory = self.cold.functions, self.cold.memory
        self._data = [(s.va, s.va + s.size, s.readonly) for s in image.sections if not s.executable]
        self.summaries = self._summarise()
        self.live = live_registers(self.summaries)["ecx"]
        self.drafts: dict[str, Draft] = {}
        self.table_of: dict[int, tuple[str, int]] = {}  # vtable: class, offset in it
        self.makers: dict[int, str] = {}  # constructor: class
        self.site_class: dict[int, str] = {}  # what the call there allocates
        self.allocated = 0

    # --- functions ----------------------------------------------------------------------------

    def _is_data(self, va: int) -> bool:
        return any(low <= va < high for low, high, _ in self._data)

    def _is_table(self, va: int) -> bool:
        if va % 4 or not self._is_data(va):
            return False
        first = self.memory.word(va)
        return first is not None and first in self.functions

    def _summarise(self) -> dict[int, Summary]:
        pops, special = resolve_pops(self.functions), {}
        flow = Flow(pops, self._is_table, self._is_data, special)
        flow.helpers = frame_helpers(self.functions)
        for va, code in self.functions.items():
            if takes_x87_arguments(code):
                special[va] = flow.run(code, FP_RESERVE).fp_change
        early = {va: flow.run(code) for va, code in self.functions.items()}
        special |= dict.fromkeys(x87_imports(self.functions, early), -1)
        flow.argument_bytes = {va: summary.argument_bytes for va, summary in early.items()}
        flow.is_unoptimised = is_unoptimised(self.functions, live_registers(early)["ecx"])
        flow.returns_this = {va for va, summary in early.items() if summary.returns_this}
        found = {va: flow.run(code) for va, code in self.functions.items()}
        spread_floats(found)
        return found

    # --- vtables ------------------------------------------------------------------------------

    def find_tables(self, image: BinaryImage) -> None:
        rtti = extract_rtti(image)
        for record in rtti.classes:
            draft = self.drafts.setdefault(record.name, Draft(record.name, has_rtti=True))
            draft.bases.update(dict.fromkeys(record.bases))
        for table in rtti.vtables:
            if slots := self._functions_in(table.slots):
                self.drafts[table.class_name].tables.append(replace(table, slots=slots))
                self.table_of[table.va] = (table.class_name, table.offset)
        stores: dict[int, bool] = {}  # table: whether an object is seen to get it at its start
        for summary in self.summaries.values():
            for what, root, offset, value in summary.events:
                if what == "store" and value not in self.table_of:
                    known = root is not None
                    stores[value] = stores.get(value, False) or known and offset == 0
        stops = {*stores, *(va - 4 for va in self.table_of)}
        for va in sorted(stores):
            slots = self._slots(va, stops - {va})
            if len(slots) >= 2 or slots and stores[va] and self._is_read_only(va) and (
                slots[0] in self.live
            ):
                name = f"VClass_0x{va:08X}"
                self.drafts[name] = Draft(name, [VTable(name, "", va, 0, slots)])
                self.table_of[va] = (name, 0)

    def _is_read_only(self, va: int) -> bool:
        return any(low <= va < high and fixed for low, high, fixed in self._data)

    def _slots(self, va: int, stops: set[int]) -> tuple[int, ...]:
        """Pointers to functions, up to the next table."""
        return self._functions_in(self.memory.slots(va, stops))

    def _functions_in(self, slots: tuple[int, ...]) -> tuple[int, ...]:
        """A pointer that is no function ends a table."""
        stray = (at for at, slot in enumerate(slots) if slot not in self.functions)
        return slots[: next(stray, len(slots))]

    # --- constructors and inheritance ---------------------------------------------------------

    def _ancestors(self, name: str) -> dict[tuple[str, int], None]:
        """Every base with its offset, the class itself first."""
        found = {(name, 0): None}
        for base, offset in found_list(found, self.drafts):
            found.setdefault((base, offset))
        return found

    def find_makers(self) -> None:
        """Constructors store their own class's table last, destructors first."""
        stored: dict[int, list[str]] = {}
        for va, summary in self.summaries.items():
            names = [self.table_of[value][0] for what, root, offset, value in summary.events
                     if what == "store" and root == "T" and offset == 0
                     and self.table_of.get(value, ("", 1))[1] == 0]  # fmt: skip
            if names:
                stored[va] = names
        callers = self._destroyed_by(stored)
        for va, names in stored.items():
            users = callers.get(va, {})
            is_destructor = bool(users)
            own = names[0] if is_destructor else names[-1]
            for name in names:  # RTTI knows better
                if {base for base, _ in self._ancestors(name)} >= set(names):
                    own = name
            if is_destructor and names[0] not in users:
                # Of a class derived from that one: the store of its own table was dropped, as this
                # one follows at once. What it does to the object says nothing of the base.
                owners = [name for name, is_base in users.items() if not is_base]
                for name in owners:
                    self._chain([name, *names])
                for name, is_base in users.items():
                    if is_base and len(owners) == 1:
                        self._chain([name, *owners])
                continue
            self.drafts[own].seeds.add((va, 0))
            if not is_destructor:
                self.makers[va] = own
            chain = names if is_destructor else names[::-1]
            self._chain(chain[chain.index(own) :])
        self._bases_from_calls(stored)

    def _destroyed_by(self, stored: Mapping[int, list[str]]) -> dict[int, dict[str, bool]]:
        """What the virtual functions of each class call for the object itself, and the destructors
        among that in turn: its own destructor, or (True) that of a base."""
        found: dict[int, dict[str, bool]] = defaultdict(dict)
        for name, draft in self.drafts.items():
            slots = draft.tables[0].slots if draft.tables else ()
            work = [(slot, False) for slot in slots]
            for slot in slots:
                found[slot][name] = False
            while work:
                va, is_inside = work.pop()
                has_stored = is_inside  # then only a base's table can follow
                for what, root, offset, value in self.summaries[va].events:
                    if root != "T" or offset:
                        continue
                    has_stored |= what == "store"
                    if what != "call" or value not in stored or self._makes(value, name, stored):
                        continue
                    if found[value].get(name, 2) > has_stored:
                        found[value][name] = has_stored
                        work.append((value, True))
        return found

    def _makes(self, va: int, name: str, stored: Mapping[int, list[str]]) -> bool:
        """Whether a function stores the class's table behind what a base does: a constructor, which a
        virtual function can call as well. A destructor stores it first, or not at all."""
        for what, root, offset, value in self.summaries[va].events:
            if root == "T" and offset == 0:
                if what == "store":
                    return name in stored[va] and stored[va][0] != name
                if value in stored:
                    return name in stored[va]
        return False

    def _chain(self, names: list[str]) -> None:
        """Each class in turn derives from the next one, unless RTTI has said so already."""
        for name, base in zip(names, names[1:]):
            if name != base and not self.drafts[name].has_rtti:
                self.drafts[name].bases.setdefault((base, 0))

    def _bases_from_calls(self, stored: Mapping[int, list[str]]) -> None:
        """A constructor that calls another one for the same address has its class as a base."""
        direct: dict[str, set[str]] = defaultdict(set)
        for va, names in stored.items():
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
        for draft in self.drafts.values():  # keep the nearest of several at one offset
            if not draft.has_rtti and len(draft.bases) > 1:
                further = {(n, at) for base, by in draft.bases for n, at in self._ancestors(base)
                           if n != base}  # fmt: skip
                draft.bases = {pair: None for pair in draft.bases if pair not in further}

    # --- objects ------------------------------------------------------------------------------

    def find_objects(self) -> None:
        """Follow what `new` returned, and globals, from their constructor to other methods."""
        cells: dict[object, set[str]] = defaultdict(set)  # global or field: classes it can hold
        for summary in self.summaries.values():
            made: dict[object, str] = {}
            for what, root, offset, value in summary.events:
                if offset or not isinstance(root, tuple):
                    continue
                name = self.makers.get(value) if what == "call" else (
                    self.table_of.get(value, (None, 0))[0])  # fmt: skip
                if name:
                    made[root] = name
            for root, name in made.items():
                if root[0] == "K":
                    cells[root].add(name)
                    continue
                size, _ = summary.allocations[root[1]]
                self.drafts[name].sizes[size] += 1
                self.site_class[root[1]] = name
                self.allocated += 1
                self._use(self.drafts[name], summary, root)
            for root, offset, site in summary.holds:
                if ("N", site) in made and isinstance(root, tuple) and root[0] == "K":
                    cells["*", root].add(made["N", site])
        for summary in self.summaries.values():
            for what, root, offset, value in summary.events:
                if what == "call" and isinstance(root, tuple) and len(cells.get(root, ())) == 1:
                    self._add_method(next(iter(cells[root])), value)
            for root, offset, target in summary.receivers:
                for name in cells.get(("*", root), ()) if isinstance(root, tuple) else ():
                    self._add_method(name, target)

    def _add_method(self, name: str, target: int) -> None:
        if target in self.live and target in self.functions:
            self.drafts[name].seeds.add((target, 0))

    def _use(self, draft: Draft, summary: Summary, root: object, shift: int = 0) -> list:
        """Add what a function does with the object at `root`; returns the calls it goes on to."""
        onward = []
        for (its_root, offset, kind), count in summary.accesses.items():
            if its_root == root:
                draft.evidence[offset + shift, kind] += count
        draft.pointers |= {at + shift for its_root, at in summary.pointers if its_root == root}
        draft.pointers |= {
            at + shift for its_root, at, target in summary.receivers
            if its_root == root and target in self.live
        }  # fmt: skip
        draft.indexed |= {at + shift for its_root, at in summary.indexed if its_root == root}
        draft.receivers |= {(at + shift, f) for its_root, at, f in summary.receivers if its_root == root}
        draft.holds |= {
            (at + shift, self.site_class[site]) for its_root, at, site in summary.holds
            if its_root == root and site in self.site_class
        }  # fmt: skip
        for what, its_root, offset, value in summary.events:
            if its_root != root:
                continue
            if what == "store":
                draft.vptrs.add(offset + shift)
            elif value in self.live:
                onward.append((value, offset + shift))
        if root != "T":
            draft.seeds.update(onward)
        return onward

    def gather(self, draft: Draft) -> None:
        """Everything that is done to an object by its methods and what they pass it on to. What was
        gathered before is not counted again."""
        for table in draft.tables:
            draft.vptrs.add(table.offset)
            draft.seeds |= {(slot, table.offset) for slot in table.slots}
        work = list(draft.seeds - draft.gathered)
        seen = draft.gathered
        seen.update(work)
        while work and len(seen) < _MAX_METHODS:
            va, shift = work.pop()
            if va not in self.summaries:
                continue
            if shift == 0:
                draft.methods.add(va)
            for item in self._use(draft, self.summaries[va], "T", shift):
                if item not in seen:
                    seen.add(item)
                    work.append(item)

    def follow_fields(self) -> set[str]:
        """What a field points to gets the methods that are called for it. The classes that grew."""
        grown = set()
        for name, draft in self.drafts.items():
            family = [(self.drafts[one], at) for one, at in self._ancestors(name) if one in self.drafts]
            holds = {(at + shift, kept) for one, shift in family for at, kept in one.holds}
            if not holds:
                continue
            receivers = {(at + shift, f) for one, shift in family for at, f in one.receivers}
            for at, kept in holds:
                before = len(self.drafts[kept].seeds)
                for place, target in receivers:
                    if place == at:
                        self._add_method(kept, target)
                if len(self.drafts[kept].seeds) > before:
                    grown.add(kept)
        return grown


def found_list(found: dict[tuple[str, int], None], drafts: Mapping[str, Draft]):
    """Bases of everything in `found`, which may grow while this runs."""
    work = list(found)
    while work:
        name, at = work.pop()
        for base, offset in drafts[name].bases if name in drafts else ():
            if (base, at + offset) not in found and len(found) < 256:
                work.append((base, at + offset))
                yield base, at + offset


def _best_size(draft: Draft) -> int | None:
    """The size that most `new`s agree on, if the vtables fit into it."""
    least = max((table.offset + 4 for table in draft.tables), default=0)
    votes = [(count, -size) for size, count in draft.sizes.items() if size >= least and size % 4 == 0]
    return -max(votes)[1] if votes else None


def _layout(draft: Draft, limit: int | None) -> ColdClass:
    vptrs = {at for at in draft.vptrs if at >= 0 and (limit is None or at < limit)}
    fields = resolve_fields(draft.evidence, draft.pointers, draft.indexed, vptrs, limit)
    return ColdClass(
        draft.name, tuple(sorted(draft.tables, key=lambda t: (t.offset, t.va))),
        tuple(draft.bases), fields, limit or extent(fields, vptrs),
        "alloc" if limit else "access", tuple(sorted(draft.methods)), tuple(sorted(vptrs)),
        draft.has_rtti,
    )  # fmt: skip


def recover_cold_program(image: BinaryImage) -> ColdProgram:
    """Classes and signatures of a stripped program, from nothing but its bytes."""
    started = time.perf_counter()
    image = without_link_thunks(image)
    recovery = _Recovery(image)
    recovery.find_tables(image)
    recovery.find_makers()
    recovery.find_objects()
    drafts = recovery.drafts
    for draft in drafts.values():
        recovery.gather(draft)
    for _ in range(_FIELD_ROUNDS):
        for name in recovery.follow_fields():
            recovery.gather(drafts[name])
    sizes = {name: _best_size(draft) for name, draft in drafts.items()}
    lineage = {name: list(recovery._ancestors(name))[1:] for name in drafts}
    known = {name: _layout(draft, sizes[name]).size for name, draft in drafts.items()}
    for name, bases in lineage.items():  # a derived class's methods use what it inherits
        for base, offset in bases:
            if base in drafts and offset >= 0:
                drafts[base].absorb(drafts[name], -offset, offset, offset + known[base])
    for name, bases in lineage.items():
        for base, offset in bases:
            if base in drafts and offset >= 0:
                drafts[name].absorb(drafts[base], offset)
    classes = [_layout(draft, sizes[name]) for name, draft in drafts.items()]
    tables = {table.slots for one in classes for table in one.tables}
    methods = {va for one in classes for va in one.methods}
    signatures = recover_signatures(recovery.functions, recovery.summaries, tables, methods)
    classes = [replace(one, size=max(one.size, _of_bases(one, classes_by(classes)))) if (
        one.size_source == "access") else one for one in classes]  # fmt: skip
    return ColdProgram(
        tuple(classes), signatures, time.perf_counter() - started, recovery.allocated
    )


def _of_bases(one: ColdClass, by_name: Mapping[str, ColdClass]) -> int:
    """What the bases need at the least."""
    return max((at + by_name[base].size for base, at in one.bases if base in by_name), default=0)
