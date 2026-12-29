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


def _call_case(destination):
    tu, linked, unit = sample()
    code = unit.sections[0].data[:3] + b"\xe8\0\0\0\0\xc3"
    target = code[:4] + pack("<i", destination - 0x1008) + code[8:]
    image = replace(linked.image, sections=(replace(linked.image.sections[0], data=target),
                                            *linked.image.sections[1:]))
    tu = replace(tu, functions=(tu.functions[0], TuFunction("caller", 4099, 6)))
    caller = replace(unit.symbols[1], name="caller", size=6)
    unit = replace(unit, sections=(replace(unit.sections[0], data=code), *unit.sections[1:]),
                   symbols=(unit.symbols[0], caller, *unit.symbols[3:]),
                   relocs_by_section={1: (RelocSite(4, "IMAGE_REL_I386_REL32", "extern", "first"),)})
    return verify_tu_object(tu, LinkedTarget(image, {"first": {4096, 0x5000}}), unit).verified


def _chain(executable=True, va=None, names=("_$E4", "_$E1", "_$E3", "_$E2")):
    tu, linked, unit = pointer_case(".CRT$XCU")
    section = SectionView(5, ".text$yc", 0, 16, 0, bytes(16), executable=executable)
    syms = tuple(SymbolDef(n, section.name, 5, i*4, i*4, 4, "static", True) for i, n in enumerate(names))
    site = unit.relocs_by_section[2][0]
    edges = tuple(replace(site, offset=i*4, target_name=n) for i, n in enumerate(names[1:]))
    unit = replace(unit, sections=(*unit.sections, section), symbols=unit.symbols + syms,
                   relocs_by_section={2: (replace(site, target_name=names[0]),), 5: edges})
    tu = replace(tu, sections=(*tu.sections, TuSectionSpan(".text$yc", 0x6000, 0x6010, executable=True)))
    startup = replace(linked.image.sections[1], data=pack("<I", 0x6000))
    body = replace(section, va=0x6000, data=pack("<4I", 0x6004, 0x6008, 0x600c, 0))
    image = replace(linked.image, sections=(linked.image.sections[0], startup, *linked.image.sections[2:], body))
    addresses = {name: 0x6000 + 4*i for i, name in enumerate(names) if name.startswith("?")}
    if va:
        addresses[names[-1]] = va
    target = LinkedTarget(image, addresses)
    return verify_tu_object(tu, target, unit).verified


def run_tu_verify_plants() -> PlantReport:
    tu, target, unit = sample()
    controls = {arch: verify_tu_object(*sample(arch)).verified for arch in _CODE}
    faults = {}
    controls["local call"] = _call_case(4096)
    faults["same name other unit"] = _call_case(0x5000)
    controls["initializer chain"] = _chain()
    dynamic = ("??__Eglobal@@YAXXZ", "??__Fglobal@@YAXXZ")
    controls["dynamic initialization"] = _chain(names=dynamic)
    faults["foreign terminator"] = _chain(va=0x5000, names=dynamic)
    faults["data thunk"] = _chain(False)
    faults["other unit thunk"] = _chain(va=0x5000)
    for tag in ("heuristic_class", "va_cluster", ""):
        faults[f"provenance {tag!r}"] = _accepted(lambda: replace(tu, provenance=tag))
    for name, fields in {
        "overlap": dict(sections=tu.sections + (tu.sections[0],)),
        "function overlap": dict(functions=(replace(tu.functions[0], size=4), *tu.functions[1:])),
        "data overlap": dict(data_items=(*tu.data_items, TuDataItem("also", 8193, 1, ".data"))),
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

    for index in (1, 3):
        section = unit.sections[index]
        half = section.size // 2
        item, symbol = tu.data_items[index-1], unit.symbols[index+2]
        pair = (replace(item, size=half), replace(item, name="other", va=item.va+half, size=half))
        proof = replace(tu, data_items=(*tu.data_items[:index-1], *pair, *tu.data_items[index:]))
        for swap in (False, True):
            # Move the bytes along with the names so both individual matches remain exact.
            data = section.data[half:] + section.data[:half] if swap else section.data
            sections = tuple(replace(s, data=data) if s == section else s for s in unit.sections)
            syms = tuple(replace(symbol, name=i.name, size=half, offset=(j ^ swap)*half)
                         for j, i in enumerate(pair))
            obj = replace(unit, sections=sections, symbols=(*unit.symbols[:index+2], *syms,
                                                            *unit.symbols[index+3:]))
            (faults if swap else controls)["layout " + section.name] = verify_tu_object(proof, target, obj).verified
    text = unit.sections[0]
    a, b, c = unit.symbols[:3]
    faults["swapped text"] = verify(replace(unit, symbols=(replace(a, offset=3), replace(b, offset=0),
                                                          *unit.symbols[2:])))
    padded = replace(text, size=12, data=text.data[:3]+bytes(3)+text.data[3:])
    faults["padded text"] = verify(replace(unit, sections=(padded, *unit.sections[1:]),
                                          symbols=(a, replace(b, offset=6), replace(c, offset=9),
                                                   *unit.symbols[3:])))
    tail = replace(text, size=10, data=text.data+b"!")
    faults["text tail"] = verify_tu_object(replace(tu, provenance="pdb_dbi"), target,
                                          replace(unit, sections=(tail, *unit.sections[1:]))).verified
    stray = replace(text, index=5, name=".mycode")
    label = replace(a, name="L", section=stray.name, section_index=5, storage_class="label")
    faults["unclaimed code"] = verify(replace(unit, sections=(*unit.sections, stray),
                                              symbols=(*unit.symbols, label)))
    for name in (".pdata$u", ".xdata$u", ".text$x", ".text$y"):
        eh = replace(stray, name=name, executable=name.startswith(".text"), associated_with=1)
        controls[name] = verify(replace(unit, sections=(*unit.sections, eh)))
        faults["orphan " + name] = verify(replace(unit, sections=(*unit.sections, replace(eh, associated_with=2))))
    bare = replace(tu, sections=tu.sections[:-1], data_items=tu.data_items[:-1])
    for name in (".bss", ".sbss", ".sbss2", ".tls$A", ".tbss", ".tdata"):
        section = replace(unit.sections[-1], name=name, size=16, bss=name.endswith("bss"))
        obj = replace(unit, sections=(*unit.sections[:-1], section), symbols=unit.symbols[:-1])
        faults["undeclared " + name] = verify_tu_object(bare, target, obj).verified
    common = replace(unit.symbols[-1], section_index=None, section=None, storage_class="common", is_weak=True)
    obj = replace(unit, sections=unit.sections[:-1], symbols=(*unit.symbols[:-1], common))
    faults["undeclared common"] = verify_tu_object(bare, target, obj).verified
    for origin in ("dtk_splits", "pdb_dbi", "sh_manifest"):
        proof = replace(tu, provenance=origin, sections=(replace(tu.sections[0], executable=False),
                                                       *tu.sections[1:]))
        controls[origin] = verify_tu_object(proof, target, unit).verified
        larger = replace(unit.sections[1], data=b"fourmore", size=8)
        obj = replace(unit, sections=(unit.sections[0], larger, *unit.sections[2:]))
        faults[origin + " anonymous data"] = verify_tu_object(proof, target, obj).verified
    for storage in ("static", "external"):
        eh = replace(unit.sections[0], name=".text$x", index=5)
        faults["stray EH " + storage] = verify(extra(replace(unit, sections=unit.sections+(eh,)), 5, storage))
    for index in (0, 3):
        literal = replace(unit.symbols[index], name="$SG7")
        faults["unowned literal " + str(index)] = verify(replace(unit, symbols=(*unit.symbols, literal)))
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
