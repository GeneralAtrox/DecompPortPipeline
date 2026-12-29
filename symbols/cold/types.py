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
from symbols.cold.code import ColdImage
from symbols.cold.facts import (
    FP_RESERVE, Summary, frame_helpers, object_bytes, result_bytes, takes_x87_arguments, x87_imports,
)  # fmt: skip
from symbols.cold.floats import spread_floats
from symbols.cold.flow import Flow
from symbols.cold.held import checked_callees, settle_entries, unsure_entries
from symbols.cold.layout import extent, resolve_fields
from symbols.cold.lineage import Lineage
from symbols.cold.model import ColdClass, ColdProgram, Draft, classes_by, samples
from symbols.cold.receivers import Receivers
from symbols.cold.sigs import is_unoptimised, live_registers, recover_signatures, resolve_pops
from symbols.cold.stack import leaves_all, takes_none
from symbols.cold.thunks import without_link_thunks
from symbols.readers.rtti import VTable, extract_rtti

_FIELD_ROUNDS = 3
_MAX_METHODS = 20_000  # of one class, with all that they pass the object on to


class _Recovery(Lineage):
    def __init__(self, image: BinaryImage) -> None:
        super().__init__()
        self.cold = ColdImage(image)
        self.functions, self.memory = self.cold.functions, self.cold.memory
        self._data = [(s.va, s.va + s.size, s.readonly) for s in image.sections if not s.executable]
        self.summaries = self._summarise()
        self.live = live_registers(self.summaries)["ecx"]
        self.unsure = unsure_entries(self.summaries)
        self.proven: set[int] | None = None  # functions that are called virtually, as a first round found
        self.site_class: dict[int, str] = {}  # what the call there allocates
        self.allocated = 0
        self.cells: dict[object, set[str]] = defaultdict(set)  # global or field: classes it can hold

    # --- functions ----------------------------------------------------------------------------

    def _is_data(self, va: int) -> bool:
        return any(low <= va < high for low, high, _ in self._data)

    def _is_table(self, va: int) -> bool:
        if va % 4 or not self._is_data(va):
            return False
        first = self.memory.word(va)
        return first is not None and first in self.functions

    def _summarise(self) -> dict[int, Summary]:
        self.pops, special = resolve_pops(self.functions), {}
        flow = Flow(self.pops, self._is_table, self._is_data, special)
        flow.helpers, flow.word = frame_helpers(self.functions), self.memory.word
        for va, code in self.functions.items():
            if takes_x87_arguments(code):
                special[va] = flow.run(code, FP_RESERVE).fp_change
        early = {va: flow.run(code) for va, code in self.functions.items()}
        settle_entries(early, pops=self.pops)
        special |= dict.fromkeys(x87_imports(self.functions, early), -1)
        flow.argument_bytes = {va: summary.argument_bytes for va, summary in early.items()}
        flow.object_bytes = object_bytes(early)
        flow.result_bytes = result_bytes(early, flow.object_bytes)
        flow.is_unoptimised = is_unoptimised(self.functions, live_registers(early)["ecx"])
        self.is_unoptimised = flow.is_unoptimised
        flow.takes_none = takes_none(early, self.pops)
        flow.leaves_all = leaves_all(early, self.pops)
        flow.returns_this = {va for va, summary in early.items() if summary.returns_this}
        found = {va: flow.run(code) for va, code in self.functions.items()}
        settle_entries(found, pops=self.pops)
        while more := takes_none(found, self.pops) - flow.takes_none:  # nested calls show more of them
            flow.takes_none |= more
            again = [va for va, one in found.items() if any(site.target in more for site in one.calls)]
            found |= {va: flow.run(self.functions[va]) for va in again}
            settle_entries(found, pops=self.pops)
        spread_floats(found)
        return found

    # --- classes ------------------------------------------------------------------------------

    def find_classes(self, image: BinaryImage) -> None:
        """Once more where virtual functions can use `ecx` or not: how they are called tells that only
        when it is known what class each object is. The same goes for tables of one function."""
        self._find_classes(image)
        tables = [table.slots for draft in self.drafts.values() for table in draft.tables]
        is_open = any(
            len(slots) == 1 and slots[0] not in self.live or not self.unsure.isdisjoint(slots) for slots in tables
        )
        if is_open or not self.unsure.isdisjoint(checked_callees(self.summaries)):
            called, self.proven = self._called_virtually()
            settle_entries(self.summaries, called, self.pops, self.receivers().points)
            self.live, self.unsure = live_registers(self.summaries)["ecx"], set()
            for found in (self.drafts, self.table_of, self.makers, self.site_class, self.cells):
                found.clear()
            self.allocated = 0
            self._find_classes(image)

    def _find_classes(self, image: BinaryImage) -> None:
        self.find_tables(image)
        self.find_makers()
        self.find_objects()
        for draft in self.drafts.values():
            self.gather(draft)
        for _ in range(_FIELD_ROUNDS):
            for name in self.follow_fields():
                self.gather(self.drafts[name])

    def receivers(self) -> Receivers:
        kinds = self.makers | {va: name for va, (name, offset) in self.table_of.items() if not offset}
        return Receivers(
            self.summaries, self.drafts, self.cells, self.site_class, self.memory.word, kinds
        )

    def _called_virtually(self) -> tuple[set[int], set[int]]:
        """The virtual functions that get their object in `ecx`, and all that are called so that they get
        one, or can. With nothing on the stack `ecx` is the only place for it, if a constructor shows that
        there is one. A method that takes arguments off has it there too, unless it uses the first as one."""
        seen, built = self.receivers().seen(), {*self.makers.values(), *self.site_class.values()}
        built |= {name for root, names in self.cells.items() if root[0] == "K" for name in names}
        in_frame = {va for one in self.summaries.values() for _, va in one.locals}
        built |= {self.table_of[va][0] for va in in_frame if va in self.table_of}
        slots = {va for name in built for table in self.drafts[name].tables for va in table.slots}
        unsure = {va for va in slots & self.unsure if self.pops.get(va)} - seen.in_register - seen.on_stack
        either = {va for va in unsure if self._uses_first(va)}
        called = seen.in_register | {va for va in slots if self.pops.get(va) == 0} | unsure - either
        popping = {va for va in seen.on_stack if self.pops.get(va)}  # else a `struct` of pointers
        return called - seen.on_stack, seen.in_register | popping | either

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
        for draft in self.drafts.values():  # the class's own first, wherever the linker put it
            draft.tables.sort(key=lambda table: (table.offset, table.va))
        stores: dict[int, bool] = {}  # table: whether an object is seen to get it at its start
        for summary in self.summaries.values():
            for what, root, offset, value in summary.events:
                if what == "store" and value not in self.table_of:
                    known = root is not None
                    stores[value] = stores.get(value, False) or known and offset == 0
            seen = {one[1] for one, _, _ in summary.virtual_calls if one[0] == "S"}
            for at, value in summary.frame_tables:  # a constructor that is inlined, for an object in the frame
                if at in seen and value not in self.table_of:
                    stores[value] = True
        stops = {*stores, *(va - 4 for va in self.table_of)}
        for va in sorted(stores):
            slots = self._slots(va, stops - {va})
            if len(slots) >= 2 or slots and stores[va] and self._is_read_only(va) and (
                self.proven is None or slots[0] in self.live or slots[0] in self.proven
                or self._is_like_com(slots[0])
            ):
                name = f"VClass_0x{va:08X}"
                self.drafts[name] = Draft(name, [VTable(name, "", va, 0, slots)])
                self.table_of[va] = (name, 0)

    def _is_like_com(self, va: int) -> bool:
        """Whether a function gets an object as the first argument on the stack, to use it or to call a
        method for it. One that has it in `ecx` would store that in a program that is not optimised, also
        if it does not need it."""
        return self.is_unoptimised and bool(self.pops.get(va)) and self._uses_first(va)

    def _uses_first(self, va: int) -> bool:
        summary = self.summaries[va]
        return 4 in summary.addressed or any(at == 4 and to in self.live for at, to in summary.builds)

    def _is_read_only(self, va: int) -> bool:
        return any(low <= va < high and fixed for low, high, fixed in self._data)

    def _slots(self, va: int, stops: set[int]) -> tuple[int, ...]:
        """Pointers to functions, up to the next table."""
        return self._functions_in(self.memory.slots(va, stops))

    def _functions_in(self, slots: tuple[int, ...]) -> tuple[int, ...]:
        """A pointer that is no function ends a table."""
        stray = (at for at, slot in enumerate(slots) if slot not in self.functions)
        return slots[: next(stray, len(slots))]

    # --- objects ------------------------------------------------------------------------------

    def find_objects(self) -> None:
        """Follow what `new` returned, and globals, from their constructor to other methods."""
        cells = self.cells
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
            for cell, static in summary.points:
                cells["*", cell] |= cells.get(static, set())
        self._follow_gifts()
        for summary in self.summaries.values():
            for what, root, offset, value in summary.events:
                if what == "call" and isinstance(root, tuple) and len(cells.get(root, ())) == 1:
                    self._add_method(next(iter(cells[root])), value)
            for root, offset, target in summary.receivers:
                for name in cells.get(("*", root), ()) if isinstance(root, tuple) else ():
                    self._add_method(name, target)

    def _follow_gifts(self) -> None:
        """`Make(&global)` puts what it allocates where its caller says."""
        givers: dict[tuple[int, int], set[str]] = defaultdict(set)
        for va, summary in self.summaries.items():
            for argument, site in summary.gives:
                if site in self.site_class:
                    givers[va, argument].add(self.site_class[site])
        for summary in self.summaries.values() if givers else ():
            for target, at, value in summary.passed:
                if value and value[0] == "K" and (target, at) in givers:
                    self.cells["*", value] |= givers[target, at]

    def _add_method(self, name: str, target: int) -> None:
        if target in self.live and target in self.functions:
            self.drafts[name].seeds.add((target, 0))

    def _use(self, draft: Draft, summary: Summary, root: object, shift: int = 0) -> list:
        """Add what a function does with the object at `root`; returns the calls it goes on to."""
        onward = []
        for (its_root, offset, kind), count in summary.accesses.items():
            if its_root == root:
                key = offset + shift, kind
                draft.evidence[key] += count
                proof = getattr(summary, "witnesses", {}).get((root, offset, kind), ())
                draft.witnesses[key] = samples(draft.witnesses.get(key, ()), proof)
        pointers = {at + shift for its_root, at in summary.pointers if its_root == root}
        draft.pointers |= pointers
        if not shift:  # for a part of the object the offsets are less certain
            draft.addressed |= pointers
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


def _best_size(draft: Draft) -> int | None:
    """The size that most `new`s agree on, if the vtables fit into it."""
    least = max((table.offset + 4 for table in draft.tables), default=0)
    votes = [(count, -size) for size, count in draft.sizes.items() if size >= least and size % 4 == 0]
    return -max(votes)[1] if votes else None


def _layout(draft: Draft, limit: int | None) -> ColdClass:
    vptrs = {at for at in draft.vptrs if at >= 0 and (limit is None or at < limit)}
    fields = resolve_fields(
        draft.evidence, draft.pointers, draft.indexed, vptrs, limit, draft.addressed
    )
    return ColdClass(
        draft.name, tuple(sorted(draft.tables, key=lambda t: (t.offset, t.va))),
        tuple(draft.bases), tuple(map(draft.resolved, fields)), limit or extent(fields, vptrs),
        "alloc" if limit else "access", tuple(sorted(draft.methods)), tuple(sorted(vptrs)),
        draft.has_rtti, tuple(draft.observations()),
    )  # fmt: skip


def recover_cold_program(image: BinaryImage) -> ColdProgram:
    """Classes and signatures of a stripped program, from nothing but its bytes."""
    started = time.perf_counter()
    image = without_link_thunks(image)
    recovery = _Recovery(image)
    recovery.find_classes(image)
    drafts = recovery.drafts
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
    seen = recovery.receivers().seen()
    signatures = recover_signatures(recovery.functions, recovery.summaries, tables, methods, seen)
    classes = [replace(one, size=max(one.size, _of_bases(one, classes_by(classes)))) if (
        one.size_source == "access") else one for one in classes]  # fmt: skip
    return ColdProgram(
        tuple(classes), signatures, time.perf_counter() - started, recovery.allocated
    )


def _of_bases(one: ColdClass, by_name: Mapping[str, ColdClass]) -> int:
    """What the bases need at the least."""
    return max((at + by_name[base].size for base, at in one.bases if base in by_name), default=0)
