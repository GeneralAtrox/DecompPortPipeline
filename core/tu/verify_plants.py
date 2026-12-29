"""Independent linked bytes and object mutations for the whole-unit gate."""
from __future__ import annotations

from dataclasses import replace
from struct import pack

from core.schema import RelocSite
from core.stamp import short_temp_dir
from formats.base import BinaryImage, SectionView, SymbolDef
from formats.object_unit import ObjectUnit
from formats.win64_pdata import Win64PeImage
from matching.linked_target import LinkedTarget
from symbols.plant_report import PlantReport, judge_plants

from .loaders import load_dtk_tus, load_map_tus
from .model import ProvenanceError, ProvenTu, TuDataItem, TuFunction, TuSectionSpan
from .verify import verify_tu_object

_CODE = {
    "x86_32": "31c0c3", "x86_64": "31c0c3", "ppc_32_be": "4e800020",
    "mips_32_le": "0800e00300000000", "sh2_be": "000b0009", "sh4_le": "0b000900",
}


def sample(arch="x86_32"):
    code = bytes.fromhex(_CODE[arch])
    n = len(code)
    endian = "big" if arch.endswith("_be") else "little"
    sections = (
        SectionView(1, ".text", 0, n * 3, 0, code * 3, executable=True, readonly=True),
        SectionView(2, ".data", 0, 4, 0, b"four"),
        SectionView(3, ".rdata", 0, 4, 0, b"five", readonly=True),
        SectionView(4, ".bss", 0, 8, 0, b"", bss=True),
    )
    symbols = tuple(SymbolDef(name, ".text", 1, i*n, i*n, n, "external", True)
                    for i, name in enumerate(("first", "second", "third")))
    symbols += tuple(SymbolDef(name, s.name, s.index, 0, 0, s.size, "external")
                     for name, s in zip(("count", "limit", "buf"), sections[1:]))
    coff = arch.startswith("x86")
    unit = ObjectUnit("coff" if coff else "elf", arch, endian, sections, symbols, {})
    base = 0x140000000 if arch == "x86_64" else 0
    placed = tuple(replace(s, va=base + s.index * 4096) for s in sections)
    if arch == "x86_64":
        image = Win64PeImage("pe", arch, endian, placed, base_va=base)
    else:
        image = BinaryImage("flat", arch, endian, placed)
    functions = tuple(TuFunction(s.name, base + 4096 + s.offset, n) for s in symbols[:3])
    data = tuple(TuDataItem(s.name, p.va, p.size, p.name, readonly=p.readonly, bss=p.bss)
                 for s, p in zip(symbols[3:], placed[1:]))
    spans = tuple(TuSectionSpan(p.name, p.va, p.va+p.size, readonly=p.readonly,
                                executable=p.executable, bss=p.bss) for p in placed)
    tu = ProvenTu("one.obj", "linker_map", "tiny.map", arch, spans, functions, data, image_base=base)
    target = LinkedTarget(image, {"first": {base+4096, base+8192}})
    return tu, target, unit


def pointer_case(section=".data", wrong=False):
    tu, linked, unit = sample()
    row = {".data": 1, ".rdata": 2, ".CRT$XCU": 1}[section]

    def change(seq, i, **kwargs):
        return (*seq[:i], replace(seq[i], **kwargs), *seq[i+1:])

    tu = replace(tu, sections=change(tu.sections, row, section=section),
                 data_items=change(tu.data_items, row-1, section=section))
    ref = RelocSite(0, "IMAGE_REL_I386_DIR32", "extern", "second" if wrong else "first")
    unit = replace(unit, sections=change(unit.sections, row, name=section, data=bytes(4)),
                   symbols=change(unit.symbols, row+2, section=section),
                   relocs_by_section={row+1: (ref,)})
    image = replace(linked.image, sections=change(linked.image.sections, row, name=section,
                                                   data=pack("<I", 4096)))
    return tu, LinkedTarget(image), unit


def extra(unit, section_index, storage="static"):
    s = unit.sections[section_index - 1]
    sym = SymbolDef("unexpected", s.name, s.index, 0, 0, 1, storage, s.executable)
    return replace(unit, symbols=(*unit.symbols, sym))


def _accepted(action):
    try:
        action()
    except ProvenanceError:
        return False
    return True


def run_tu_verify_plants() -> PlantReport:
    tu, target, unit = sample()
    controls = {arch: verify_tu_object(*sample(arch)).verified for arch in _CODE}
    faults = {}
    for tag in ("heuristic_class", "va_cluster", ""):
        faults[f"provenance {tag!r}"] = _accepted(lambda: replace(tu, provenance=tag))
    for name, fields in {
        "overlap": dict(sections=tu.sections + (tu.sections[0],)),
        "duplicate VA": dict(functions=tu.functions + (tu.functions[0],)),
        "outside function": dict(functions=(replace(tu.functions[0], va=8192),)),
        "outside data": dict(data_items=(replace(tu.data_items[0], va=8190),)),
    }.items():
        faults[name] = _accepted(lambda: replace(tu, **fields))
    with short_temp_dir("tu-evidence") as folder:
        splits, symbols, listing = (folder / n for n in ("splits.txt", "symbols.txt", "tiny.map"))
        splits.write_text("a:\n .text start:0x10 end:0x20\n")
        symbols.write_text("f = .text:0x10; // type:function size:0x8 scope:global\n")
        controls["splits"] = bool(load_dtk_tus(splits, symbols, arch=tu.arch))
        splits.write_text(splits.read_text() + "b:\n .text start:0x18 end:0x28\n")
        faults["split overlap"] = _accepted(lambda: load_dtk_tus(splits, symbols, arch=tu.arch))
        row = ".text section layout\n 00000000 000004 00001000 4 f"
        listing.write_text(row + "\ta.o\n")
        controls["map"] = bool(load_map_tus(listing, arch=tu.arch))
        listing.write_text(row + "\n")
        faults["unattributed"] = _accepted(lambda: load_map_tus(listing, arch=tu.arch))

    def verify(candidate, **kw):
        return verify_tu_object(tu, target, candidate, **kw).verified

    for i, s in enumerate(unit.sections[:3]):
        data = bytearray(s.data)
        data[3 if not i else 0] ^= 1
        sections = list(unit.sections)
        sections[i] = replace(s, data=bytes(data))
        faults[s.name] = verify(replace(unit, sections=tuple(sections)))
    for i, sym in enumerate(unit.symbols):
        faults["missing " + sym.name] = verify(replace(unit, symbols=unit.symbols[:i]+unit.symbols[i+1:]))
    for i in (1, 2, 4):
        for storage in ("static", "external"):
            faults[f"extra {i} {storage}"] = verify(extra(unit, i, storage))
    startup = SectionView(5, ".CRT$XCU", 0, 4, 0, bytes(4), is_replaceable=True)
    faults["startup"] = verify(extra(replace(unit, sections=unit.sections+(startup,)), 5))
    faults["anonymous startup"] = verify(replace(unit, sections=unit.sections+(startup,)))
    faults["bss symbol"] = verify(replace(unit, symbols=(*unit.symbols[:-1],
                                                        replace(unit.symbols[-1], size=4))))
    faults["bss total"] = verify(replace(unit, sections=(*unit.sections[:-1],
                                                        replace(unit.sections[-1], size=12))))
    for section in (".data", ".rdata", ".CRT$XCU"):
        controls[section] = verify_tu_object(*pointer_case(section)).verified
        faults[section+" relocation"] = verify_tu_object(*pointer_case(section, True)).verified
    faults["lint"] = verify(unit, source=b"// invented commentary\n", review_lint=True)
    faults["wrong architecture"] = verify(replace(unit, arch="x86_64"))
    faults["sibling only"] = verify_tu_object(
        tu, LinkedTarget(target.image, {"first": {8192, 12288}}), unit,
    ).verified
    return judge_plants(faults, controls)
