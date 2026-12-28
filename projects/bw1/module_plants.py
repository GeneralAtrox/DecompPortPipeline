"""Small, independent mutations of BW1 compile, module, path and local-label evidence."""
from dataclasses import replace
from pathlib import Path

from core.schema import RelocSite
from formats import ObjectUnit
from formats.base import SectionView, SymbolDef
from projects.base import AdapterError
from projects.bw1.build_plants import NINJA, TREES
from projects.bw1.coff_data import coff_findings
from projects.bw1.data_lint import placed_in
from projects.bw1.labels import label_pairs, paired_items, paired_object
from projects.bw1.layout import read_symbols
from projects.bw1.mac_null import is_windows_only_path
from projects.bw1.mac_source import Source
from projects.bw1.mac_symbols import Windows
from projects.bw1.mac_tree import Tree
from projects.bw1.mac_usage import NullInlinedChecks
from projects.bw1.modules import binary_specs, parse_lists
from projects.bw1.ninja import Ninja

WIN, MAC = "BW1W120", "BW1M119"
DLLS = ("LHAudio", "LHDialog", "LHLog", "LHMultiplayer")
FRAGMENT = "LHCombined Release"


def compile_tables(root):
    def accepted(text):
        (root / "build.ninja").write_text(text)
        try:
            graph = Ninja(root, TREES)
            recipe = graph.for_unit("BW1W110", "Black/Alignment.cpp")
            return graph.pch_builder("BW1W110", recipe).pch is not None
        except AdapterError:
            return False

    mutations = {
        "missing": NINJA.replace("First.pch: cl_pch", "Other.pch: cl_pch"),
        "different header": NINJA.replace("pch_header = First.h", "pch_header = Other.h"),
        "different compiler": NINJA.replace("  pch_header", "  compiler_version = MSVC/7.0\n  pch_header"),
    }
    faults = {f"PCH producer {key}": accepted(text) for key, text in mutations.items()}
    controls = {"matching private PCH producer": accepted(NINJA)}
    (root / "configure.py").write_text(
        'config.libs = [{"lib": "Game", "compiler_version": "MSVC/6.4", "cflags": [],\n'
        '    "objects": [Object(Matching, "Black/Alignment.cpp")]}]\n')
    flags = Ninja(root, TREES).for_unit("BW1W110", "Black/Alignment.cpp").flags
    faults["old generated flags on non-PCH Black"] = any(f.startswith(("/FI", "/Fp", "/Yu")) for f in flags)
    controls["unrelated generated switch retained"] = "/O1" in flags
    return faults, controls


def module_tree(root: Path):
    for build, modules in ((WIN, DLLS), (MAC, (FRAGMENT,))):
        base = f"config/{build}"
        folder = root / base
        folder.mkdir(parents=True)
        program = "Game" if build == MAC else "Game.exe"
        body = f"object: orig/{build}/{program}\nhash: {'a' * 40}\nmodules:\n"
        for index, name in enumerate(("", *modules)):
            if name:
                binary = f"Game:{name}" if build == MAC else f"{name}.dll"
                body += (f"- name: {name}\n  object: orig/{build}/{binary}\n  hash: {'b' * 40}\n"
                         f"  symbols: {base}/{name}.sym\n  splits: {base}/{name}.split\n")
            text = f"Shared = .text:0x{0x1000 + index:08X}; // type:function size:0x4\n"
            (folder / (f"{name}.sym" if name else "symbols.txt")).write_text(text)
        (folder / "config.yml").write_text(body)
    return {f"orig/{WIN}/{name}": "a" * 40 for name in ("Game.exe", *(n + ".dll" for n in DLLS))}


def list_tables(root):
    retail = module_tree(root)
    win, mac = binary_specs(root, WIN, retail), binary_specs(root, MAC)
    controls = {"PEF fragment has own hint": mac[1].pef_member and mac[1].symbols_path.endswith(FRAGMENT + ".sym"),
                "main hint independent": read_symbols(root, WIN)["Shared"].va == 0x1000}
    faults = {}
    windows = Windows(root, Tree(root, None), WIN)
    for i, name in enumerate(DLLS, 1):
        row = next(row for row in win if row.name == name + ".dll")
        faults[f"wrong {name} symbols"] = (not row.symbols_path.endswith(name + ".sym")
                                          or windows.functions.get(name) != [(0x1000 + i, 0x1004 + i)]
                                          or read_symbols(root, WIN, name)["Shared"].va != 0x1000 + i)
    for name, check in {
        "lost DLL": lambda: binary_specs(root, WIN, dict(list(retail.items())[:-1])),
        "unknown DLL": lambda: binary_specs(root, WIN, retail | {"orig/Unknown.dll": "a" * 40}),
        "duplicated module": lambda: parse_lists(WIN, "object: Main\nmodules:\n- name: A\n- name: A\n"),
    }.items():
        try:
            check()
        except AdapterError:
            faults[name] = False
        else:
            faults[name] = True
    shared = ["LHWin/Input.cpp", "DirectX/Draw.cpp", "System/Win32.cpp"]
    splits = "".join(f"{path}:\n" for path in shared)
    (root / "config" / WIN / "LHAudio.split").write_text(splits + "Other/Driver.cpp:\n")
    (root / "config" / MAC / f"{FRAGMENT}.split").write_text(splits)
    alone = root / "config" / MAC / "Extra"
    alone.mkdir()
    (alone / "splits.txt").write_text("System/Second.cpp:\n")
    checker = NullInlinedChecks()
    checker.tree, checker.unit_evidence = Tree(root, None), {}
    windows, _ = checker.evidence(WIN)
    mac_units, names = checker.evidence(MAC)
    faults.update({f"Mac unit excluded by {p}": is_windows_only_path(p, windows, mac_units, names) for p in shared})
    faults["ignored split without symbols"] = "system/second" not in mac_units
    faults["ignored Mac companion"] = is_windows_only_path(
        "Other/Driver.cpp", windows, mac_units, names, [Source("Driver.cpp", "void Shared();\n")])
    controls["checkout only on Windows"] = is_windows_only_path("Other/Driver.cpp", windows, mac_units, names)
    controls["both platforms have units"] = len(windows) == len(mac_units) == 4
    return faults, controls


def local_object(number: int) -> ObjectUnit:
    slot, init, guard, label = f"_$S{number}", f"_$E{number}", f"_$S{number+1}", f"$L{number}"
    sections = (SectionView(1, ".CRT$XCU", 0, 4, 0, bytes(4)),
                SectionView(2, ".text", 0, 9, 0, bytes(8) + b"\xc3", executable=True),
                SectionView(3, ".bss", 0, 4, 0, b"", bss=True))
    symbols = (SymbolDef(slot, ".CRT$XCU", 1, 0, 0, 4, "static"),
               SymbolDef(init, ".text", 2, 0, 0, 8, "static", True),
               SymbolDef(guard, ".bss", 3, 0, 0, 4, "static"),
               SymbolDef(label, ".text", 2, 8, 8, 1, "label"))
    def ref(off, name):
        return RelocSite(off, "IMAGE_REL_I386_DIR32", "defined", name)
    return ObjectUnit("coff", "x86_32", "little", sections, symbols,
                      {1: (ref(0, init),), 2: (ref(0, guard), ref(4, label))}, build_id=WIN)


def label_tables():
    target, obj = local_object(50), local_object(1)
    slot, init, guard, label = obj.symbols
    first, code, bss = obj.sections
    a, b = obj.relocs_by_section[2]
    def refused(unit):
        return bool(coff_findings(unit, Source("a.cpp", ""), placed_in([]), target=target))
    mutations = {
        "initializer changed": replace(obj, sections=(first, replace(code, data=b"\x90" + code.data[1:]), bss)),
        "addend changed": replace(obj, relocs_by_section={**obj.relocs_by_section, 2: (replace(a, addend=1), b)}),
        "guard external": replace(obj, symbols=(slot, init, replace(guard, storage_class="external"), label)),
        "guard oversized": replace(obj, symbols=(slot, init, replace(guard, size=20), label)),
        "unreferenced same spelling": replace(target, relocs_by_section={}),
        "guard in initialized data": replace(obj, symbols=(slot, init, replace(guard, section=".data"), label)),
        "duplicate destination": replace(obj, relocs_by_section={**obj.relocs_by_section, 2: (a, replace(b, target_name=a.target_name))}),
        "foreign build": replace(obj, build_id="BW1W110"),
    }
    faults = {f"unproven COFF {name}": bool(label_pairs(target, mutant)) or not refused(mutant)
              for name, mutant in mutations.items()}
    extra = replace(obj, symbols=(*obj.symbols, replace(guard, name="$L9")))
    faults["writable $L label"] = not refused(extra)
    paired = paired_object(target, obj)
    return faults, {"COFF paired references": paired.symbols == target.symbols and not refused(obj)
                    and paired.relocs_by_section == target.relocs_by_section,
                    "COFF item accounting": len(paired_items(target, obj)) == 4}
