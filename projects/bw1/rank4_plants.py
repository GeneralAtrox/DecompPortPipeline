"""Faults for the BW1 source, COFF and cross-version gates. Only the object reader sees the synthetic bytes."""
from __future__ import annotations

import struct
from pathlib import Path

from core.stamp import short_temp_dir
from formats.coff_object import parse_coff_object
from modes.mode_a_lint import lint_source
from projects.bw1.coff_data import coff_findings
from projects.bw1.data_lint import lint_bw1_data, placed_in
from projects.bw1.mac_absent import AbsentChecks
from projects.bw1.mac_change_plants import M119, ROOM_H, Table, _commit, _git, _run
from projects.bw1.mac_missing import MissingChecks
from projects.bw1.mac_null import lint_bw1_mac_null
from projects.bw1.mac_source import Source
from projects.bw1.mac_usage import folded_number
from projects.bw1.minmax_check import _extra, _places

ADDRESS = "// BW1W120 00512340 BW1M119 null\n"
STEERS = {
    "global volatile": "volatile int value;",
    "static volatile": "int F() { static volatile int n; return n; }",
    "dead overwrite": "int F(int x) { x = 1; x = 2; return x; }",
    "identical arms": "int F(int x) { if (x) return 1; else return 1; }",
    "assume": "void F(int x) { __assume(x); }",
}


def object_bytes(raw: str, section: str = ".data", private: bool = True) -> bytes:
    """An x86 COFF definition with a long name in the string table."""
    name = raw.encode() + b"\0"
    flags = 0xc0000080 if section.startswith(".bss") else 0xc0000040
    return (struct.pack("<HHIIIHH", 0x14c, 1, 0, 64, 1, 0, 0)
            + struct.pack("<8s8I", section.encode(), 0, 0, 4, 60, 0, 0, 0, flags)
            + bytes(4) + struct.pack("<IIIhHBB", 0, 4, 0, 1, 0, 3 if private else 2, 0)
            + struct.pack("<I", len(name) + 4) + name)


def _overrides(repo: Path) -> Table:
    _git(repo, "init", "-q")
    _commit(repo, "start", {M119: ".Tick__4RoomFl = .code0:0x01000000; // type:function size:0x4\n",
                            "src/Black/Base.h": "struct Base { virtual void Tick(int32_t); };\n"})
    head = "struct Room : public Base {\n// BW1W120 00500000 BW1M119 01000000\nvoid Tick(int32_t);\n};\n"
    _commit(repo, "change", {ROOM_H: head})
    code, said = _run(repo, "--strict", "--no-callees", "--range", "start..change")
    _commit(repo, "other", {ROOM_H: head.replace(" : public Base", "")})
    other, _ = _run(repo, "--strict", "--no-callees", "--range", "start..other")
    return {"non-inherited signature passed strict": other != 1}, {"inherited typedef review": code == 0 and "inherited:" in said}


def rank4_tables() -> Table:
    with short_temp_dir("dp-rank4-overrides") as repo:
        faults, controls = _overrides(repo)
    faults |= {f"steer {name}": not any(f.rule == "score-steer" for f in lint_source(text).bans)
               for name, text in STEERS.items()}
    for word in ("inlined", "null"):
        faults[f"orphan {word}"] = not any(f.severity == "ban" for f in lint_bw1_mac_null(ADDRESS.replace("null", word)))
    for namespace in ("slim", ""):
        source = Source("a.cpp", f"namespace {namespace} {{ {'static' if namespace else ''} int Cache[4]; }}")
        header = Source("a.h", (f"namespace {namespace} {{\n" if namespace else "") + ADDRESS + "extern int Cache[4];\n" + ("}" if namespace else ""))
        excuse = placed_in([(header.path, header.whole)])
        faults[f"internal linkage {namespace or 'anonymous'}"] = (
            MissingChecks.is_same(source, source.decls[0], header, header.decls[0]) or excuse(lint_bw1_data(source.whole)[0]))
    for section in (".data", ".bss", ".data$x"):
        obj = parse_coff_object(object_bytes("?Cache@?1??F@@YAXXZ@4HA", section))
        for decl in ("static int Cache;", "static const int Cache = fn();", "static Point Cache(1.0f, 2.0f);"):
            text = "void F() {\n" + decl + "\n}"
            faults[f"{section} {decl}"] = not coff_findings(obj, Source("a.cpp", text), placed_in([]))
            controls[f"placed {section} {decl}"] = not coff_findings(obj, Source("a.cpp", text.replace(decl, ADDRESS + decl)), placed_in([]))
    source = Source("a.cpp", "void F(int n) { int k; }")
    faults["parameter counted as a use in body"] = source.enclosing(11) is not None
    controls["conversion scope"] = Source("a.cpp", "W::operator A::B*() {}").decls[0].qualified() == "W::__op"
    faults["const reference treated as mutable"] = AbsentChecks().type_fits(source.decls[0], "Point&", "Point const&")
    for text in ("static float lbl_00512340 = 1.0f;", "static float K = 2.0f; void F() { K += 1; }"):
        source = Source("a.cpp", text)
        faults[f"folded {text}"] = folded_number(source, source.decls[0])
    for text in ("if (v < a) v = a; else if (v > b) v = b;", "if (v > (uint32_t)it->Target) v = it->Target;"):
        source = Source("a.cpp", "void F() { " + text + " }")
        faults[f"missed {text}"] = not list(_places(source, _extra(source.text)))
    return faults, controls
