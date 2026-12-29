"""COFF exception graphs and nested contributions for both Intel ABIs."""
from __future__ import annotations

import base64
import dataclasses

from arch import get_adapter, has_adapter
from core.schema import RelocSite
from formats.win32_eh import contribution as x86_contribution, exception_site as x86_site

_EH = ("$cppxdata", "$stateUnwindMap", "$ip2state", "$tryMap", "$handlerMap", "$unwind$")


def contribution(section, name):
    return x86_contribution(section, name) or section.name.startswith(".xdata$") or name.startswith(_EH)


def exception_site(site):
    return x86_site(site) or (site.target_section or "").startswith(".xdata$") or site.target_name.startswith(_EH)


def expand(unit, walk, depth, section, low, high, site, eh, reusable):
    """Cache completed contributions only. An edge back to an active EH table is invalid."""
    key = section.index, low, site.target_name
    if reusable and (prior := walk.expanded.get(key)):
        return dataclasses.replace(prior, offset=site.offset, kind=site.kind, addend=site.addend)
    if (section.index, low) in walk.seen or depth >= 32:
        if eh:
            return RelocSite(site.offset, site.kind, "invalid", f"incomplete EH graph at {site.target_name}")
        return dataclasses.replace(site, target_kind="unexpanded")
    walk.seen.add((section.index, low))
    content = section.read(low, high - low)
    if eh and not walk.in_eh:
        walk = dataclasses.replace(walk, in_eh=True)
    nested = tuple(unit._references(section, low, content, site.target_name, walk, depth + 1))
    if nested and has_adapter(unit.arch):
        content = get_adapter(unit.arch).mask_relocs(content, nested)
    encoded = base64.b64encode(content).decode("ascii")
    result = dataclasses.replace(site, target_const_bytes_b64=encoded, target_relocs=nested)
    if reusable:
        walk.expanded[key] = result
    return result
