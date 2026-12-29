"""Prove MSVC's contiguous AMD64 unwind contributions after PE section merging."""
from dataclasses import replace
from struct import pack

from formats.win64_pdata import Win64PeImage

from .model import TuFunction


def check_unwind(tu, image, unit, bound):
    if tu.provenance != "pdb_dbi" or not isinstance(image, Win64PeImage):
        return tu, set()
    rows = {f.va: row for f in tu.functions if (row := image.pdata.at(f.va))}
    sections = [s for s in unit.sections if s.size and s.name.startswith((".pdata", ".xdata"))]
    if not sections and not rows:
        return tu, set()
    if any(s.executable or s.bss for s in sections):
        raise ValueError("unsupported unwind layout")
    code = {(s.section_index, s.offset): f for f, s, _ in bound.values() if isinstance(f, TuFunction)}
    remaining = list(tu.sections)
    # Some DBIs attribute the sorted exception directory to the module itself.
    directory = sorted((s for s in remaining if s.section == ".pdata"), key=lambda s: s.start_va)
    if directory:
        expected = b"".join(pack("<III", va - image.base_va, row.end_va - image.base_va,
                                 row.unwind_va - image.base_va) for va, row in sorted(rows.items()))
        if any(s.executable or s.bss or (s.end_va - s.start_va) % 12 for s in directory) or (
                b"".join(image.read_va(s.start_va, s.end_va-s.start_va) for s in directory) != expected):
            raise ValueError("runtime function contribution")
        remaining = [s for s in remaining if s.section != ".pdata"]
    xsections = {s.index: s for s in sections if s.name.startswith(".xdata")}
    bases = {}
    for pdata in sections:
        if pdata.index in xsections:
            continue
        sites = unit.relocs_by_section.get(pdata.index, ())
        if pdata.size % 12 or len(sites) * 4 != pdata.size:
            raise ValueError("runtime function count")
        _check_rows(unit, pdata, sites, rows, code, xsections, bases)
    if rows or bases.keys() != xsections.keys():
        raise ValueError("unmatched unwind contribution")
    for index, xbase in bases.items():
        xdata = xsections[index]
        span, = [s for s in remaining if s.section in (".rdata", ".xdata") and s.start_va == xbase
                 and s.end_va - s.start_va == xdata.size and s.readonly and not s.executable]
        if unit.relocs_by_section.get(index) or image.read_va(xbase, xdata.size) != xdata.data:
            raise ValueError("unwind bytes or relocations")
        remaining.remove(span)
    return replace(tu, sections=tuple(remaining)), {s.index for s in sections}


def _check_rows(unit, pdata, sites, rows, code, xsections, bases):
    for offset, site in enumerate(sorted(sites, key=lambda r: r.offset)):
        word = offset * 4
        if (site.offset != word or site.kind != "IMAGE_REL_AMD64_ADDR32NB"
                or site.target_kind != "defined"
                or int.from_bytes(pdata.read(word, 4), "little") != site.addend):
            raise ValueError("invalid ADDR32NB relocation")
        symbol = unit.symbol(site.target_name)
        location = symbol.section_index, symbol.offset
        if offset % 3 == 0:
            fn = code[location]
            if pdata.associated_with not in (None, symbol.section_index):
                raise ValueError("runtime function association")
            parent = symbol.section_index
            row = rows.pop(fn.va)
            if site.addend or row.function_bytes != fn.size:
                raise ValueError("runtime function extent")
        elif offset % 3 == 1:
            if code[location] != fn or site.addend != fn.size:
                raise ValueError("runtime function end")
        else:
            start = symbol.offset + site.addend
            xdata = xsections[symbol.section_index]
            if xdata.associated_with not in (None, parent) or not 0 <= start < xdata.size:
                raise ValueError("invalid unwind reference")
            xbase = bases.setdefault(xdata.index, row.unwind_va - start)
            if xbase + start != row.unwind_va:
                raise ValueError("unwind placement")
