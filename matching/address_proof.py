"""Whether two differently named variables are proven to be one address, by a list of symbols.

A loop such as `for (p = Infos; p < Infos + N; ++p)` compares with the address behind `Infos`. The
compiler writes that as `Infos + size`, while a splitter that only sees the address gives it the
name of whatever variable comes next. A list of symbols with addresses and sizes can settle that,
but only where neither name leaves open which variable is meant.
"""
from __future__ import annotations

from collections.abc import Collection, Mapping

from core.schema import RelocSite

# The (address, size) of every symbol of each name. A size of 0 is not known.
KnownSymbols = Mapping[str, Collection[tuple[int, int]]]

ABSOLUTE_KINDS = frozenset(
    "IMAGE_REL_I386_DIR32 R_386_32 IMAGE_REL_AMD64_ADDR32 IMAGE_REL_AMD64_ADDR64 "
    "R_X86_64_64 R_X86_64_32 R_X86_64_32S R_PPC_ADDR32 R_PPC_UADDR32 R_PPC64_ADDR64".split()
)
# Fields that hold an address, whole or in part. Not those that count from a section, a table of
# offsets or a thread's block: equal addresses do not make these equal.
ADDRESS_KINDS = ABSOLUTE_KINDS | {
    "R_PPC_ADDR16_HA", "R_PPC_ADDR16_HI", "R_PPC_ADDR16_LO", "R_PPC_EMB_SDA21",
}  # fmt: skip
PROVEN = "proven"
_CODE = {"function", "code"}


def _places(site: RelocSite, entries: Collection[tuple[int, int]], mask: int) -> dict[int, bool]:
    """{address that the site may refer to: whether that is just behind its symbol}. An offset
    has to stay within the symbol or lead to its end, so its size has to be known."""
    return {
        (va + site.addend) & mask: site.addend == size
        for va, size in entries
        if size > 0 and 0 <= site.addend <= size
    }


def _overlap_agrees(target: RelocSite, compiled: RelocSite) -> bool:
    """Whether the content from the address on is the same, as far as both sides have it."""
    if "unexpanded" in (target.target_kind, compiled.target_kind):
        return False
    ours, theirs = target.target_const_bytes, compiled.target_const_bytes
    if ours is None or theirs is None:
        return True
    if target.target_relocs or compiled.target_relocs:
        return False
    ours, theirs = ours[target.addend :], theirs[compiled.addend :]
    shared = min(len(ours), len(theirs))
    return ours[:shared] == theirs[:shared]


def prove_by_address(
    target: RelocSite,
    compiled: RelocSite,
    entries: tuple[Collection[tuple[int, int]], Collection[tuple[int, int]]],
    *,
    mask: int,
    same_storage: bool,
) -> str | None:
    """PROVEN if both sites refer to one address, else what keeps that open, else None.

    `entries` are the known (address, size) pairs of the target's and of the compiled name. A name
    with several does not say which of them is meant. That one of them would fit is no proof.
    `same_storage` is False where the two are known to be in different kinds of memory: then only
    the end of one variable may be the start of the other.
    """
    kinds = {target.target_kind, compiled.target_kind}
    if not {target.kind, compiled.kind} <= ADDRESS_KINDS or kinds & _CODE:
        return None
    ours, theirs = (
        _places(site, set(found), mask) for site, found in zip((target, compiled), entries)
    )
    is_met = False
    for address in ours.keys() & theirs.keys():
        is_edge = ours[address] and not compiled.addend or theirs[address] and not target.addend
        is_met |= is_edge or same_storage and _overlap_agrees(target, compiled)
    if not is_met:
        return None
    for side, found in zip(("target", "compiled"), entries):
        if (count := len(set(found))) > 1:
            return f"ambiguous {side} symbol ({count} addresses); verify against the linked binary"
    return PROVEN
