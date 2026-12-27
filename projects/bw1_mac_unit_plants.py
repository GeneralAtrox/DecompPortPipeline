"""Planted faults and controls for two parts of the Mac cross-check: the own header of a unit that a change edits or marks as
Matching, and LHDLL, a library that Mac has as well as Windows.

`bw1_ref_plants.py` runs them. The checkouts are made here; nothing of them runs.
"""
from __future__ import annotations

from pathlib import Path

from core.stamp import short_temp_dir
from projects.bw1_mac_change_plants import M119, ROOM_CPP, ROOM_H, Table, _commit, _git, _lines, _run, _write
from projects.bw1_mac_null import lint_bw1_mac_null

_UNITS = ("Tower", "Fort", "Keep", "Gate", "Wall")
_LIBRARY = "src/Lionhead/LHDLL/ver1.0/LHDLL.h"
_SHARED = "src/Lionhead/LHLib/ver5.0/LHWin.h"


def _symbol(name: str, address: int) -> str:
    return f".{name} = .code0:0x{address:08X}; // type:function size:0x4 scope:local\n"


def _configure(*matching: str) -> str:
    return "".join(f'            GameCodeObject({"Matching" if one in matching else "NonMatching"}, "Black/{one}.cpp"),\n' for one in _UNITS)


def _header(name: str, at: int, good: bool = False) -> str:
    """The header of a class. As in RandomBuildingPlacementDefence.h, the comment of its static member says nothing of Mac."""
    slot, lost = (" BW1M119 null", f"{0x01000000 + at:08x}") if good else ("", "0100ffff")
    return (f"class {name}\n{{\npublic:\n\t// BW1W120 00d4{at:04x}{slot}\n\tstatic int Defences;\n\t// BW1W120 0050{at:04x} BW1M119 {lost}\n"
            f"\tvoid Defend();\n\t// BW1W120 0051{at:04x} BW1M119 null\n\tvoid Absent();\n\tint Height;\n}};\n")


def own_headers(repo: Path) -> Table:
    def source(name: str, body: str = "") -> str:
        return f'#include "{name}.h"\nvoid {name}::Defend()\n{{\n{body}}}\n'

    def said(output: str) -> dict[str, set[str]]:
        """{file: the kinds of the faults that count in it}"""
        found: dict[str, set[str]] = {}
        for level in ("ERROR", "REVIEW"):
            for path, _, kind, *_ in (line.strip().split(":") for line in _lines(output, level)):
                found.setdefault(path.rpartition("/")[2], set()).add(f"{level} {kind.strip()}")
        return found

    both = {"ERROR bad-address", "REVIEW missing-slot"}
    files = {"configure.py": _configure("Keep"), M119: "".join(_symbol(f"Defend__{len(one)}{one}Fv", 0x01000000 + 0x10 * n) for n, one in enumerate(_UNITS))}
    for n, one in enumerate(_UNITS):
        files |= {f"src/Black/{one}.h": _header(one, 0x10 * n, good=one == "Gate"), f"src/Black/{one}.cpp": source(one)}
    keep_h = files["src/Black/Keep.h"].replace("int Height;", "int Height;\n\tint Width;")
    _git(repo, "init", "-q")
    _commit(repo, "start", files | {"src/Black/Lone.cpp": "\n"})
    _commit(repo, "source", {"src/Black/Tower.cpp": source("Tower", "\tHeight = 1;\n")})
    _commit(repo, "flip", {"configure.py": _configure("Keep", "Fort")})
    _commit(repo, "hunk", {"src/Black/Keep.cpp": source("Keep", "\tHeight = 1;\n"), "src/Black/Keep.h": keep_h})
    _commit(repo, "header", {"src/Black/Keep.h": keep_h.replace("Width", "Depth")})
    _commit(repo, "back", {"configure.py": _configure("Fort")})
    _commit(repo, "good", {"configure.py": _configure("Fort", "Gate"), "src/Black/Gate.cpp": source("Gate", "\tHeight = 1;\n"),
                           "src/Black/Lone.cpp": "int One();\n"})
    codes, found = {}, {}
    for old, new in (("start", "source"), ("source", "flip"), ("flip", "hunk"), ("hunk", "header"), ("header", "back"), ("back", "good")):
        codes[new], output = _run(repo, "--no-callees", "--strict", "--range", f"{old}..{new}")
        found[new] = said(output)
    _write(repo, {"configure.py": _configure("Fort", "Gate", "Wall")})
    codes["disk"], output = _run(repo, "--no-callees", "--base", "good")
    found["disk"] = said(output)
    faults = {
        "own header of an edited source": found["source"].get("Tower.h") != both or codes["source"] != 1,
        "own header of a unit that configure.py marks as Matching": found["flip"].get("Fort.h") != both or codes["flip"] != 1,
        "the same in the working tree": found["disk"].get("Wall.h") != both or codes["disk"] != 1,
        "own header that the change edits elsewhere": found["hunk"].get("Keep.h") != both or codes["hunk"] != 1,
    }
    only = {"source": {"Tower.h"}, "flip": {"Fort.h"}, "hunk": {"Keep.h"}, "disk": {"Wall.h"}}
    controls = {f"headers of other units: {name}": set(found[name]) <= one for name, one in only.items()}
    controls |= {
        "old faults of a header whose source is not in the change": (codes["header"], found["header"]) == (0, {}),
        "a unit that is Matching no more": (codes["back"], found["back"]) == (0, {}),
        "own header without a fault, and a source without a header": (codes["good"], found["good"]) == (0, {}),
    }
    return faults, controls


def companion_paths(repo: Path) -> Table:
    """The header spelling belongs to Git, even where Windows accepts the spelling of the source too."""
    _git(repo, "init", "-q")
    folder = "src/Black/"
    files = {
        "AudioTag.h": _header("AudioTag", 0) + "// BW1W120 00600100 BW1M119 0100ffff\nvoid Outside();\n",
        "audiotag.cpp": "void AudioTag::Defend() {}\n",
        "HelpDude.h": "// BW1W120 00600110 BW1M119 0100ffff\nvoid Help();\n",
        "helpdude.cpp": "\n",
        "ForeignInfo.h": "class ForeignInfo {\n// BW1W120 00600120 BW1M119 0100ffff\nstatic int Table[4];\n};\n",
        "Football.h": _header("Football", 32),
        "FootBall.cpp": "void Football::Defend() {}\n",
    }
    _commit(repo, "start", {M119: _symbol("Known__Fv", 0x01000000)} | {folder + p: text for p, text in files.items()})
    _commit(repo, "change", {
        folder + "audiotag.cpp": "void AudioTag::Defend() { Height = 1; }\n",
        folder + "helpdude.cpp": "void Help() {}\n",
        folder + "Tables.cpp": "int ForeignInfo::Table[4] = {1};\n",
        folder + "Other.cpp": "void Football::Absent() {}\n",
    })
    _write(repo, {folder + "spare.cpp": "void Spare() {}\n", folder + "Spare.hpp": "// BW1W120 00600130 BW1M119 0100ffff\nvoid Spare();\n"})
    faults, controls = {}, {}
    for flags in (("--range", "start..change"), ("--commit", "change"), ("--base", "start")):
        mode = flags[0]
        _, output = _run(repo, "--no-callees", *flags)
        errors = _lines(output, "ERROR")
        expected = {"AudioTag.h": "Outside", "HelpDude.h": "Help", "ForeignInfo.h": "ForeignInfo::Table"}
        if mode == "--base":
            expected["Spare.hpp"] = "Spare"
        for path, name in expected.items():
            faults[f"{mode} companion {path}"] = not any(folder + path in line and f"bad-address: {name}" in line for line in errors)
        controls[f"{mode} canonical spelling once"] = sum("bad-address: AudioTag::Defend" in line for line in errors) == 1
        controls[f"{mode} no duplicate untracked companion"] = not any("spare.hpp" in line for line in errors)
        controls[f"{mode} other unit owns Football::Defend"] = bool(output) and not any("Football::Defend" in line for line in errors)
    return faults, controls


def library(repo: Path) -> Table:
    """LHDLL's sixteen methods are in Mac's symbols.txt, and TARGET_LHDLL is the library being built, not Windows."""
    null = "// BW1W120 00401000 BW1M119 null\ninline void Init() {}\n"

    def members(first: int, caller: str) -> str:
        return (f"\t// BW1W120 {first:08x} BW1M119 inlined\n\tbool Ready() {{ return true; }}\n\t// BW1W120 {first + 16:08x} BW1M119 null\n"
                f"\tbool Loaded() {{ return true; }}\n\t// BW1W120 {first + 32:08x} BW1M119 {caller}\n\tvoid Load();\n")

    def body(name: str) -> str:
        return f"void {name}::Load()\n{{\n\tReady();\n\tLoaded();\n}}\n"

    _git(repo, "init", "-q")
    _commit(repo, "start", {M119: _symbol("Load__5LHDLLFv", 0x01000000) + _symbol("Load__4RoomFv", 0x01000010),
        "config/BW1W120/symbols.txt": "_Only = .text:0x00401000; // type:function size:0x4\n",
        "config/BW1W120/splits.txt": "Lionhead/LHLib/ver5.0/LHWin.cpp:\nBlack/Only.cpp:\n",
        "config/BW1M119/LHCombined Release/symbols.txt": _symbol("Load__5LHWinFv", 0x01000020)})
    _commit(repo, "change", {
        "src/Black/Only.h": "// BW1W120 00401000 BW1M119 inlined\nvoid Only();\n",
        _LIBRARY: f"class LHDLL\n{{\n{members(0x7AD000, '01000000')}}};\n", _LIBRARY.replace(".h", ".cpp"): body("LHDLL"),
        ROOM_H: f"class Room\n{{\n#ifdef TARGET_LHDLL\n{members(0x500000, '01000010')}#endif\n}};\n", ROOM_CPP: body("Room"),
        _SHARED: f"class LHWin\n{{\n{members(0x600000, '01000020 (LHCombined Release)')}}};\n", _SHARED.replace(".h", ".cpp"): body("LHWin"),
    })
    _, output = _run(repo, "--no-callees", "--range", "start..change")
    errors = "\n".join(_lines(output, "ERROR"))
    faults = {
        "`null` on an inline function of LHDLL": not lint_bw1_mac_null(null, _LIBRARY),
        "`null` on an inline function under TARGET_LHDLL": not lint_bw1_mac_null(f"#ifdef TARGET_LHDLL\n{null}#endif\n", ROOM_H),
        "`null` on a function of LHDLL that a Mac function calls": "inline-marked-null: LHDLL::Loaded()" not in errors,
        "Windows TU with no Mac records": "inlined-on-excluded: Only()" not in errors,
        "LHWin null called by its Mac body": "inline-marked-null: LHWin::Loaded()" not in errors,
        "the same under TARGET_LHDLL": "inline-marked-null: Room::Loaded()" not in errors,
    }
    return faults, {
        "`inlined` in LHDLL": bool(output) and "inlined-on-excluded: LHDLL::" not in errors,
        "`inlined` under TARGET_LHDLL": bool(output) and "inlined-on-excluded: Room::" not in errors,
        "LHWin inlined in LHCombined": bool(output) and "inlined-on-excluded: LHWin::Ready()" not in errors,
    }


def unit_tables() -> list[Table]:
    parts = []
    for table in (own_headers, companion_paths, library):
        with short_temp_dir(f"dp-plants:bw1-{table.__name__.replace('_', '-')}") as repo:
            parts.append(table(repo))
    return parts
