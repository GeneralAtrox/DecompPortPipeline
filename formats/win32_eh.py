"""MSVC x86 exception contributions reached by a relocation from a function."""
from __future__ import annotations

from typing import Mapping

from core.schema import RelocSite
from formats.base import SectionView

_EH_NAMES = ("__ehhandler$", "__unwindfunclet$", "__catch$", "__ehfuncinfo$", "__unwindtable$")
_SECTIONS = (".text$x", ".text$y", ".xdata$x", ".xdata$y", ".xdata")


def contribution(section: SectionView, name: str) -> bool:
    return section.name in _SECTIONS or name.startswith(_EH_NAMES)


def exception_site(site: RelocSite) -> bool:
    return site.target_section in _SECTIONS or (
        site.target_name.startswith(_EH_NAMES)
        and site.target_kind in ("code", "const", "data", "function", "unexpanded")
    )


def belongs_to(section: SectionView, root: int, sections: Mapping[int, SectionView]) -> bool:
    """A shared, ordinary section has no owner. Follow associative chains by index within this file."""
    if section.index == root or root < 0:
        return True
    if section.associated_with is None:
        return not section.is_comdat or section.is_replaceable or section.name not in _SECTIONS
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
