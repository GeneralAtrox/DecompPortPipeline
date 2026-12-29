"""Whether two differently named variables are proven to be one address, by a list of symbols.

A loop such as `for (p = Infos; p < Infos + N; ++p)` compares with the address behind `Infos`. The
compiler writes that as `Infos + size`, while a splitter that only sees the address gives it the
name of whatever variable comes next. A list of symbols with addresses and sizes can settle that,
but only where neither name leaves open which variable is meant.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from typing import NamedTuple

from core.schema import RelocSite, SliceRecord
from formats.base import READ_ONLY_NAMES, WRITABLE_NAMES


class Place(NamedTuple):
    """Where a list of symbols has a name. A size of 0 is not known."""

    va: int
    size: int
    kind: str = ""  # one of `SYMBOL_KINDS`, where the list says
    section: str = ""


KnownSymbols = Mapping[str, Collection[Place]]  # every place of each name

ABSOLUTE_KINDS = frozenset(
    "IMAGE_REL_I386_DIR32 R_386_32 IMAGE_REL_AMD64_ADDR32 IMAGE_REL_AMD64_ADDR64 "
    "R_X86_64_64 R_X86_64_32 R_X86_64_32S R_PPC_ADDR32 R_PPC_UADDR32 R_PPC64_ADDR64 "
    "R_ARM_ABS32 R_AARCH64_ABS32 R_AARCH64_ABS64 R_PPC64_ADDR32 R_MIPS_32 R_SH_DIR32 R_SH_IMM32 SYSROF_DIR32".split()
)
# Fields that hold an address, whole or in part. Not those that count from a section, a table of
# offsets or a thread's block: equal addresses do not make these equal. Nor R_PPC_EMB_SDA21, for
# which the linker takes the register from the symbol's section, or refuses to link.
ADDRESS_KINDS = ABSOLUTE_KINDS | {"R_PPC_ADDR16_HA", "R_PPC_ADDR16_HI", "R_PPC_ADDR16_LO"}
PROVEN = "proven"

# What kind of memory a target is in, where that is known. Equal content in two kinds is not the
# same object: a literal is not a variable that starts with the same value.
STORAGE = {
    "const": "read-only data", "data": "writable data", "bss": "writable data", "code": "code",
}  # fmt: skip
_CODE_SECTIONS = (".text", ".init", ".fini", ".code", "text", "code")
_DATA_KINDS = {"data", "vtable", "rtti"}


def object_resolver(record: SliceRecord, known: KnownSymbols | None) -> Callable[[str], int | None] | None:
    """Translate linked symbol addresses to the coordinates of an object slice."""
    if not known:
        return None

    def unique(name: str) -> int | None:
        addresses = {place.va for place in known.get(name, ())}
        return addresses.pop() if len(addresses) == 1 else None

    start = unique(record.symbol_id)
    if start is None:
        return None

    def resolve(name: str) -> int | None:
        address = unique(name)
        return None if address is None else record.va + address - start

    return resolve


def _storage(site: RelocSite, place: Place) -> str | None:
    """The kind of memory by the object, else by the list."""
    section = place.section.partition("$")[0]  # `.rdata$r` is a part of `.rdata`
    listed = "const" if section in READ_ONLY_NAMES else "data" if section in WRITABLE_NAMES else ""
    return STORAGE.get(site.target_kind) or STORAGE.get(listed)


def _is_variable(site: RelocSite, place: Place) -> bool:
    """Whether a function is ruled out. A linker may put equal functions at one address, and an
    object only says `extern` of a function that another file defines."""
    is_code = place.kind == "func" or place.section.casefold().startswith(_CODE_SECTIONS)
    if is_code or site.target_kind in ("function", "code", "unclassified"):
        return False
    return place.kind in _DATA_KINDS or _storage(site, place) is not None


def _is_whole(site: RelocSite, place: Place) -> bool:
    """Whether the content is that of the listed variable and nothing in it is left to a linker."""
    content = site.target_const_bytes
    return content is None or len(content) == place.size and not site.target_relocs


def _is_one_address(sides: list[tuple[RelocSite, Place]], mask: int) -> bool:
    """Whether both references are to one address, as the end of one variable and the start of
    another, or as one variable, or a variable and the member of it that has a name of its own."""
    for site, place in sides:
        is_placed = place.size > 0 and 0 <= place.va and place.va + place.size <= mask + 1
        if not (is_placed and 0 <= site.addend <= place.size and _is_variable(site, place)):
            return False
        # Of each side by itself: the other one may be `extern`, and has no content to compare.
        if site.target_kind == "unexpanded" or not _is_whole(site, place):
            return False
    (one, first), (other, second) = sides
    if first.va + one.addend != second.va + other.addend:
        return False
    if ends := sum(site.addend == place.size for site, place in sides):
        starts = sum(site.addend == 0 for site, _ in sides)
        return ends == starts == 1
    kinds = {_storage(*side) for side in sides}
    if len(kinds) != 1 or None in kinds:
        return False
    (outer_site, outer), (inner_site, inner) = sorted(sides, key=lambda side: side[1].va)
    start = inner.va - outer.va
    if start and (inner_site.addend or start + inner.size > outer.size):
        return False
    if not start and inner.size != outer.size:
        return False
    around, content = outer_site.target_const_bytes, inner_site.target_const_bytes
    return around is None or content is None or around[start : start + inner.size] == content


def prove_by_address(
    target: RelocSite,
    compiled: RelocSite,
    entries: tuple[Collection[Place], Collection[Place]],
    *,
    mask: int,
) -> str | None:
    """PROVEN if both sites refer to one address, else what keeps that open, else None.

    `entries` are the known places of the target's and of the compiled name. A name with several
    does not say which of them is meant. That one of them would fit is no proof. Nor is the place
    of a name whose object belongs to its own file: the list may mean that of another file.
    `mask` is the last address.
    """
    # Both names are looked up in one linked image. Subtracting its common ImageBase
    # preserves equality, but an RVA must never prove an absolute VA relocation.
    rva = target.kind == compiled.kind == "IMAGE_REL_AMD64_ADDR32NB"
    if not rva and not {target.kind, compiled.kind} <= ADDRESS_KINDS:
        return None
    ours, theirs = ([Place(*entry) for entry in set(found)] for found in entries)
    if not any(
        _is_one_address([(target, one), (compiled, other)], mask) for one in ours for other in theirs
    ):
        return None
    for side, places in (("target", ours), ("compiled", theirs)):
        if (count := len({(place.va, place.size) for place in places})) > 1:
            return f"ambiguous {side} symbol ({count} addresses); verify against the linked binary"
    return None if target.is_local or compiled.is_local else PROVEN
