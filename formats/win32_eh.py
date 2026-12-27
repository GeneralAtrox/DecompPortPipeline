"""MSVC x86 exception contributions reached by a relocation from a function."""
from __future__ import annotations

from typing import Collection, Mapping

from core.schema import RelocSite
from formats.base import SectionView

_EH_NAMES = ("__ehhandler$", "__unwindfunclet$", "__catch$", "__ehfuncinfo$", "__unwindtable$")
_SECTIONS = (".text$x", ".text$y", ".xdata$x", ".xdata$y", ".xdata")


def contribution(section: SectionView, name: str) -> bool:
    return section.name in _SECTIONS or name.startswith(_EH_NAMES)


def exception_site(site: RelocSite) -> bool:
    # An undefined handler still needs a body, even if its linked address is known.
    return site.target_section in _SECTIONS or site.target_name.startswith(_EH_NAMES)


def eh_extent_problem(name: str, length: int, sizes: Collection[tuple[str, int]]) -> str | None:
    """A folded contribution may have only another handler's name at its address."""
    known = {size for symbol, size in sizes if symbol == name and size > 0}
    if not known:
        known = {size for _, size in sizes if size > 0}
    if known and known != {length}:
        return f"EH {name} has {length} bytes, target sizes {sorted(known)}"
    return None


def belongs_to(section: SectionView, root: int, sections: Mapping[int, SectionView]) -> bool:
    """A shared, ordinary section has no owner. Follow associative chains by index within this file."""
    if section.index == root or root < 0:
        return True
    if section.associated_with is None:
        return not section.is_comdat
    seen = set()
    while section.index not in seen:
        seen.add(section.index)
        if section.associated_with == root:
            return True
        parent = sections.get(section.associated_with)
        if parent is None:
            return False
        section = parent
    return False
