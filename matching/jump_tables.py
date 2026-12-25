"""Which of a function's compiler-made objects are the jump tables of its own `switch`es.

CodeWarrior keeps those in writable data under names such as `@16`, where equal content proves
nothing of any other object. A jump table is told from one by two things. All of it is addresses
inside the function itself, which nothing else has a use for. And the function's code loads one of
its words into the count register and branches there, whichever way it came, so an array that merely
looks like one is not taken for it. PowerPC only. In doubt an object is no jump table.
"""
from __future__ import annotations

import re
import struct
from collections.abc import Callable, Collection, Iterable, Mapping

from core.schema import RelocSite, SliceRecord
from matching.ppc_flow import CTR, ENTRY as CALLER, Flow, is_jump_by_ctr
from matching.ppc_frame import LR

ENTRY = 4
_POINTERS = frozenset({"R_PPC_ADDR32", "R_PPC_UADDR32"})
_HIGH, _LOW = "R_PPC_ADDR16_HA", "R_PPC_ADDR16_LO"
REFERENCES = frozenset({_HIGH, _LOW, "R_PPC_ADDR32"})  # how code gets at a table
_BCTR = 0x4E800420
_MTCTR, _MTCTR_BITS = 0x7C0903A6, 0xFC1FFFFF
_LWZX, _LWZX_BITS = 0x7C00002E, 0xFC0007FF
_MR, _MR_BITS = 0x7C000378, 0xFC0007FF  # `or rA, rS, rB`, a copy if rS is rB
_ADDI, _ADDIS = 14, 15
_HELPER = re.compile(r"_(save|rest)[gf]pr_(\d+)")  # of CodeWarrior, for a function's own registers


def is_code_table(site: RelocSite, size: int) -> bool:
    """Whether what the site refers to is nothing but two or more addresses of instructions inside
    the function, which is `size` bytes long. One that has only the function's start is an array of
    pointers to it: a `switch` there would never end."""
    content, entries = site.target_const_bytes or b"", site.target_relocs
    return (
        site.target_kind in ("const", "data", "unclassified")
        and len(entries) >= 2
        and content == bytes(ENTRY * len(entries))  # the fields are zeroed, and nothing is between
        and sorted(entry.offset for entry in entries) == list(range(0, len(content), ENTRY))
        and all(
            entry.kind in _POINTERS and entry.target_kind == "self"
            and 0 <= entry.addend < size and entry.addend % 4 == 0
            for entry in entries
        )
        and any(entry.addend for entry in entries)
    )  # fmt: skip


def is_whole_table(
    base: int, size: int, span: range, edges: Collection[int], pointer_at: Callable[[int], int]
) -> bool:
    """Whether a linked jump table for the function at `span` is these bytes and no more of it: no
    other object begins inside, and the words around it are not entries too, unless something is
    known to begin or end there. `edges` are the places where that is known."""
    if base % ENTRY or any(place in edges for place in range(base + 1, base + size)):
        return False
    end = base + size
    goes_on = end not in edges and pointer_at(end) in span
    return not goes_on and (base in edges or pointer_at(base - ENTRY) not in span)


def is_cut_from(
    base: int, size: int, known: Mapping[int, Iterable[tuple[str, int]]], wrap: int
) -> bool:
    """Whether some object of a `known` size shares bytes with these and is not just them: one that
    they are a part of, that ends or begins inside, or that is longer or shorter from the same start.
    `wrap` is the last address."""
    return any(
        one_size and (va, one_size) != (base, size)
        and (base - va & wrap < one_size or va - base & wrap < size)
        for va, found in known.items() for _, one_size in found
    )  # fmt: skip


def dispatched_tables(record: SliceRecord) -> frozenset[str]:
    """The names of the objects of which the function loads a word and jumps to it: `lis rH,
    table@ha`, `addi rT, rH, table@l`, `lwzx rX, rT, rI`, `mtctr rX`, `bctr`, on every way to each.

    Where a `bctr` leads takes knowing its table. So first each is given the table that is found
    without the ways that lead over those not known yet. Then all are looked at again with every way:
    a `bctr` whose table is not proven may lead to any instruction, as its address may be the sum of
    anything, and each that this takes the proof from is one more of them. What is left holds from the
    first jump on.
    """
    if record.arch != "ppc_32_be":
        return frozenset()
    code = _Code(record)
    jumps = [at for at, word in enumerate(code.words) if is_jump_by_ctr(word)]
    found: dict[int, str] = {}
    while more := code.tables([at for at in jumps if at not in found], found, ()):
        found |= more
    anywhere = range(len(code.words))
    while (kept := code.tables(found, found, anywhere)) != found:
        found = kept
    return frozenset(found.values())


class _Code:
    """A function's instructions, with what their fields refer to."""

    def __init__(self, record: SliceRecord) -> None:
        code = record.raw_bytes
        self.words = struct.unpack(f">{len(code) // 4}I", code[: len(code) & ~3])
        self._sites = {site.offset // 4: site for site in record.relocs}
        self._relocated = {
            at: site.addend // 4 if site.target_kind == "self" else None
            for at, site in self._sites.items()
        }
        # They leave every register but those that the name says.
        self._helpers = {
            at: frozenset({LR, *(range(int(name[2]), 32) if site.target_name.startswith("_restg") else ())})
            for at, site in self._sites.items() if (name := _HELPER.fullmatch(site.target_name))
        }  # fmt: skip
        self._entries = {
            site.target_name: {entry.addend // 4 for entry in site.target_relocs}
            for site in record.relocs if is_code_table(site, record.size)
        }  # fmt: skip

    def tables(
        self, jumps: Collection[int], known: Mapping[int, str], anywhere: Collection[int]
    ) -> dict[int, str]:
        """The table of each of these jumps that has one, if the `known` ones lead to the entries of
        theirs and all others to `anywhere`."""
        leads_to = {
            at: self._entries[known[at]] if at in known else anywhere
            for at, word in enumerate(self.words) if is_jump_by_ctr(word)
        }  # fmt: skip
        flow = Flow(self.words, self._relocated, leads_to, self._helpers)
        tables = {at: self._table(flow, at) for at in jumps if self.words[at] == _BCTR}
        return {at: name for at, name in tables.items() if name is not None}

    def _table(self, flow: Flow, at: int) -> str | None:
        """The one table from which every value comes that CTR may have at a `bctr`."""
        names: set[str | None] = set()
        for move in flow.writers(CTR, at):
            if move == CALLER or self.words[move] & _MTCTR_BITS != _MTCTR:
                return None
            for load in flow.writers(self.words[move] >> 21 & 31, move):
                names.add(self._table_of_load(flow, load))
        name = names.pop() if len(names) == 1 else None
        return name if name in self._entries else None

    def _table_of_load(self, flow: Flow, load: int) -> str | None:
        """Of `lwzx rX, rT, rI` the table in the one register, if the other is no address too."""
        if load == CALLER or self.words[load] & _LWZX_BITS != _LWZX:
            return None
        first, second = self.words[load] >> 16 & 31, self.words[load] >> 11 & 31
        bases = [self._objects(flow, second, load)]
        if first:  # in place of r0 stands the number 0
            bases.append(self._objects(flow, first, load))
        addresses = [names for names in bases if names != {None}]
        return next(iter(addresses[0])) if len(addresses) == 1 and len(addresses[0]) == 1 else None

    def _objects(
        self, flow: Flow, register: int, at: int, seen: set[int] | None = None
    ) -> set[str | None]:
        """The objects whose address the register may hold there, None for any other value. `seen`
        are the copies that were looked behind."""
        found: set[str | None] = set()
        seen = set() if seen is None else seen
        for place in flow.writers(register, at):
            source = None if place == CALLER else self._copied(place)
            if source is None:
                found.add(None if place == CALLER else self._loaded(flow, place))
            elif place not in seen:
                seen.add(place)
                found |= self._objects(flow, source, place, seen)
        return found

    def _copied(self, at: int) -> int | None:
        """The register that an instruction copies: `mr rA, rS`, or `addi rD, rA, 0`."""
        word = self.words[at]
        second, third = word >> 16 & 31, word >> 11 & 31
        if word & _MR_BITS == _MR and word >> 21 & 31 == third:
            return third
        is_sum = word >> 26 == _ADDI and not word & 0xFFFF and at not in self._sites
        return second if is_sum and second else None

    def _loaded(self, flow: Flow, at: int) -> str | None:
        """The object whose address `addi rT, rH, name@l` makes of its upper half in rH."""
        name, register = self._half(at, _ADDI, _LOW), self.words[at] >> 16 & 31
        if name is None or not register:
            return None
        highs = flow.writers(register, at)
        is_whole = CALLER not in highs and all(
            self._half(high, _ADDIS, _HIGH) == name and not self.words[high] >> 16 & 31
            for high in highs
        )
        return name if highs and is_whole else None

    def _half(self, at: int, opcode: int, kind: str) -> str | None:
        """The object to whose start this field of an instruction refers."""
        site = self._sites.get(at)
        fits = site and self.words[at] >> 26 == opcode and site.kind == kind and not site.addend
        return site.target_name if fits else None
