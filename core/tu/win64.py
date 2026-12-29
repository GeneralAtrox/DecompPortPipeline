"""Prove MSVC's contiguous AMD64 unwind contributions after PE section merging."""
from dataclasses import replace

from formats.win64_pdata import Win64PeImage

from .model import TuFunction


def check_unwind(tu, image, unit, bound):
    if tu.provenance != "pdb_dbi" or not isinstance(image, Win64PeImage):
        return tu, set()
    rows = {f.va: row for f in tu.functions if (row := image.pdata.at(f.va))}
    sections = [s for s in unit.sections if s.size and s.name in (".pdata", ".xdata")]
    if not sections and not rows:
        return tu, set()
    pdata, = [s for s in sections if s.name == ".pdata"]
    xdata, = [s for s in sections if s.name == ".xdata"]
    if any(s.executable or s.bss for s in sections) or unit.relocs_by_section.get(xdata.index):
        raise ValueError("unsupported unwind layout")
    sites = unit.relocs_by_section.get(pdata.index, ())
    if pdata.size != 12 * len(rows) or len(sites) != 3 * len(rows):
        raise ValueError("runtime function count")
    code = {(s.section_index, s.offset): f for f, s, _ in bound.values() if isinstance(f, TuFunction)}
    xbase = None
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
            row = rows.pop(fn.va)
            if site.addend or row.function_bytes != fn.size:
                raise ValueError("runtime function extent")
        elif offset % 3 == 1:
            if code[location] != fn or site.addend != fn.size:
                raise ValueError("runtime function end")
        else:
            start = symbol.offset + site.addend
            if symbol.section_index != xdata.index or not 0 <= start < xdata.size:
                raise ValueError("invalid unwind reference")
            if xbase is None:
                xbase = row.unwind_va - start
            if xbase + start != row.unwind_va:
                raise ValueError("unwind placement")
    # Only remove a fully compared, separately contributed span from data totals.
    span, = [s for s in tu.sections if s.section == ".rdata" and s.start_va == xbase
             and s.end_va - s.start_va == xdata.size and s.readonly and not s.executable]
    if image.read_va(xbase, xdata.size) != xdata.data:
        raise ValueError("unwind bytes")
    return replace(tu, sections=tuple(s for s in tu.sections if s != span)), {pdata.index, xdata.index}
