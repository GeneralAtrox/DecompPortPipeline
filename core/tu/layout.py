"""Prove relative placement within indivisible object sections."""
import re
from collections import defaultdict


def output_name(tu, name):
    if tu.provenance == "pdb_dbi" and "$" in name:
        names = {s.section for s in tu.sections}
        if name not in names:
            base = name.partition("$")[0]
            if base == ".CRT" and ".rdata" in names:
                return ".rdata"
            if base in names:
                return base
    return name


def metadata(unit, section):
    if unit.format_name != "coff" or section.executable or section.bss:
        return False
    if section.name == ".drectve":
        return bool(re.fullmatch(rb'(?i)(?:\s*[-/]defaultlib:(?:"[\w.:-]+"|[\w.:-]+)\s*)+',
                                 section.data))
    return section.name in (".chks64", ".sxdata")


def associated(unit, section, code):
    if unit.format_name != "coff" or section.associated_with not in code:
        return False
    if section.name in (".text$x", ".text$y"):
        return section.executable
    return section.name.startswith((".pdata", ".xdata")) and not section.executable and not section.bss


def _alignment_tail(unit, section, length, entries):
    alignment = section.alignment
    return (section.executable and alignment > 1 and section.size == length + (-length % alignment)
            and max(s.offset + i.size for i, s in entries) == length
            and not section.data[length:].strip(b"\0\x90\xcc")
            and not any(s.section_index == section.index and s.storage_class != "section"
                        and s.offset + s.size > length for s in unit.symbols)
            and not any(r.offset >= length for r in unit.relocs_by_section.get(section.index, ())))


def check_layout(tu, unit, bound, checked, reasons):
    groups = defaultdict(list)
    for item, sym, section in bound.values():
        if section:
            groups[section.index].append((item, sym))
    contributors = defaultdict(set)
    for index, entries in groups.items():
        for item, _ in entries:
            for span in tu.sections:
                if span.section == item.section and span.start_va <= item.va < span.end_va:
                    contributors[span].add(index)
    spans = defaultdict(list)
    for span in tu.sections:
        if span.start_va < span.end_va:
            spans[span.section].append(span)
    for section in unit.sections:
        entries = groups[section.index]
        if not entries:
            if (section.size and not section.is_replaceable and section.index not in checked
                    and not section.name.startswith((".debug", ".zdebug", ".stab"))
                    and not metadata(unit, section)):
                reasons.append(f"unclaimed section {section.name}")
            continue
        if section.is_comdat:
            continue
        entries.sort(key=lambda pair: (pair[0].va, pair[0].size))
        origin = entries[0][0].va - entries[0][1].offset
        covered = set()
        last_end = 0
        for item, sym in entries:
            if sym.offset < last_end:
                reasons.append(f"symbol order in {section.name}: {item.name}")
            last_end = sym.offset + item.size
            if item.va - sym.offset != origin:
                reasons.append(f"relative offset in {section.name}: {item.name}")
            span = next((s for s in spans[item.section] if s.start_va <= item.va
                         and item.va + item.size <= s.end_va), None)
            if span is None:
                if item.size:
                    reasons.append(f"missing contribution for {item.name}")
                continue
            covered.add(span)
        if tu.provenance == "linker_map" or len(covered) != 1:
            continue
        span = next(iter(covered))
        if len(contributors[span]) != 1:
            continue
        if origin != span.start_va:
            reasons.append(f"wrong contribution offset in {section.name}")
        length = span.end_va - span.start_va
        if section.size != length and not _alignment_tail(unit, section, length, entries):
            reasons.append(f"{section.name} contribution size {section.size} != {length}")


def storage_pairs(sections, spans, bound):
    """Pin grouped inputs by their symbols, leaving at most one anonymous contribution."""
    if len(sections) == len(spans) == 1:
        return ((sections[0], spans[0]),)
    remaining = list(spans)
    pairs, anonymous = [], []
    for section in sections:
        origins = {item.va - sym.offset for item, sym, owner in bound.values() if owner == section}
        if not origins:
            anonymous.append(section)
            continue
        candidates = [span for span in remaining if origins == {span.start_va}
                      and span.end_va - span.start_va == section.size]
        if len(candidates) != 1:
            return ()
        span = candidates[0]
        pairs.append((section, span))
        remaining.remove(span)
    if len(anonymous) != len(remaining) or len(anonymous) > 1:
        return ()
    if anonymous:
        pairs.append((anonymous[0], remaining[0]))
    return pairs
