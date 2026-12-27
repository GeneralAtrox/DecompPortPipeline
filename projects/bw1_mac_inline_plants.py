"""Planted faults and controls for two parts of the Mac cross-check: what an inline function hides that Mac's caller does
not call, and the headers that belong to a unit under another name than its own.

`bw1_ref_plants.py` runs them. The checkouts and the Mac program are made here; nothing of them runs.
"""
from __future__ import annotations

import re
from pathlib import Path

from core.stamp import short_temp_dir
from projects.bw1_mac_change_plants import M119, MATH, MCI, ROOM_CPP, ROOM_H, Table, _commit, _git, _lines, _mac_program, _run
from projects.bw1_mac_symbols import MAC_BINARY

_ROOT = ("SquareRoot__Ff",)
_CALLS = {  # method of Room -> (what our body does, what Mac's calls, the hidden call that has to be reported or None)
    "WrongBody": ("p.WrongBody();", _ROOT, "OtherOutOfLine in our inline Point::WrongBody"),
    "WrongAlone": ("p.WrongAlone();", (), "OtherOutOfLine in our inline Point::WrongAlone"),
    "WrongDeep": ("p.WrongDeep();", _ROOT, "OtherOutOfLine in our inline Point::WrongBody"),
    "WrongSource": ("p.Dirty();", _ROOT, "OtherOutOfLine in our inline Point::Dirty"),
    "WrongSourceAlone": ("p.DirtyAlone();", (), "OtherOutOfLine in our inline Point::DirtyAlone"),
    "WrongCycle": ("p.CycA(1); p.CycB();", (), "CycleLeak in our inline Point::CycA"),
    "CleanCycle": ("p.CycB();", ("CycleLeak__Fv",), None),
    "Overload": ("p.CycA(1);", (), None),
    "WrongInl": ("Inl::ViaInl();", (), "OtherOutOfLine in our inline Inl::ViaInl"),
    "WrongHpp": ("Hpp::ViaHpp();", (), "OtherOutOfLine in our inline Hpp::ViaHpp"),
    "RightInl": ("Inl::ViaInl();", ("OtherOutOfLine__Fv",), None),
    "RightHpp": ("Hpp::ViaHpp();", ("OtherOutOfLine__Fv",), None),
    "FromHeader": ("Side::ViaSource();", (), "OtherOutOfLine in our inline Side::ViaSource"),
    "Multi": ("p.MultiSlot();", (), "OtherOutOfLine in our inline Point::MultiSlot"),
    "RightMulti": ("p.MultiSlot();", ("OtherOutOfLine__Fv",), None),
    "RightDepth": ("p.Step8_1();", ("Leak8__Fv",), None),
    **{f"Depth{n}": (f"p.Step{n}_1();", (), f"Leak{n} in our inline Point::Step{n}_{n}") for n in (5, 6, 8)},
    "Norm": ("p.GetNorme();", _ROOT, None),
    "Deep": ("p.GetDeep();", _ROOT, None),
    "OnMacToo": ("p.WrongBody();", (*_ROOT, "OtherOutOfLine__Fv"), None),
    "Source": ("p.Clear();", _ROOT, None),
    "SourceBank": ("p.GetBank();", (), None),
    "Virtual": ("p.Draw();", (), None),
    "Arity": ("p.Extra();", (), None),
    "Root": ("float x = sqrt(1.0f) + sqrtf(2.0f) + std::sqrt(3.0f) + fabs(x);", (), None),
}
_POINT = """inline float SquareRoot(float x)
{
	return (float)sqrt(x);
}
class Point
{
public:
	float GetNorme() const { return SquareRoot(x); }
	float GetDeep() const { return GetNorme(); }
	float WrongBody() const { OtherOutOfLine(); return SquareRoot(1.0f); }
	float WrongAlone() const { return OtherOutOfLine(); }
	float WrongDeep() const { return WrongBody(); }
	void CycA(int k = 0) { CycB(); CycleLeak(); }
	void CycA(float k) {}
	void CycB() { CycA(); }
	virtual void Draw() { OtherOutOfLine(); }
	void Extra(int k) { OtherOutOfLine(); }
	// BW1W120 00600000 BW1M119 inlined
	void Clear();
	// BW1W120 00600010 BW1M119 inlined
	void Dirty();
	// BW1W120 00600020 BW1M119 inlined
	void DirtyAlone();
	// BW1W120 00600030 BW1M119 inlined
	int GetBank();
	// BW1W120 00600040 BW1M119 ON_MAC
	void OnMac();
	// BW1W120 00600050 BW1M119 inlined BW1WCI null BW1MCI119 null
	void MultiSlot();
STEPS
};
"""
_STEPS = "".join(f"\tvoid Step{n}_{i}() {{ {f'Step{n}_{i + 1}' if i < n else f'Leak{n}'}(); }}\n"
                 for n in (5, 6, 8) for i in range(1, n + 1))
_POINT_CPP = "".join(f"{head}\n{{\n{body}}}\n" for head, body in {
    "void Point::MultiSlot()": "\tOtherOutOfLine();\n",
    "void Point::Clear()": "\tSquareRoot(2.0f);\n", "void Point::Dirty()": "\tOtherOutOfLine();\n\tSquareRoot(2.0f);\n",
    "void Point::DirtyAlone()": "\tOtherOutOfLine();\n", "int Point::GetBank()": "\treturn Bank;\n", "void Point::OnMac()": "\tSquareRoot(2.0f);\n",
}.items())


def hidden(repo: Path) -> Table:
    calls = {"SquareRoot__Ff": (), "OtherOutOfLine__Fv": (), "sqrt__Fi": (), "sqrtf__Ff": (), "fabs__Fd": (), "OnMac__5PointFv": _ROOT, "GetBank__5OtherFv": ()}
    calls |= {"CycleLeak__Fv": (), **{f"Leak{n}__Fv": () for n in (5, 6, 8)}}
    calls |= {f"{name}__4RoomFv": mac for name, (_, mac, _) in _CALLS.items()} | {"OutOfLine__4RoomFv": _ROOT}
    program, symbols = _mac_program(calls)
    where = {name: f"{0x01000000 + 0x20 * n:08x}" for n, name in enumerate(calls)}
    ours = {name: body for name, (body, *_) in _CALLS.items()} | {"OutOfLine": "p.OnMac();"}
    members = "".join(f"\t// BW1W120 {0x500000 + 0x10 * n:08x} BW1M119 {where[f'{name}__4RoomFv']}\n\tvoid {name}();\n" for n, name in enumerate(ours))
    _git(repo, "init", "-q")
    _commit(repo, "start", {
        M119: symbols, MCI: symbols, MATH: _POINT.replace("ON_MAC", where["OnMac__5PointFv"]).replace("STEPS", _STEPS),
        "src/Black/Point.cpp": _POINT_CPP, "src/Black/More.inl": "struct Inl {\nstatic void ViaInl() { OtherOutOfLine(); }\n};\n",
        "include/More.hpp": "struct Hpp {\nstatic void ViaHpp() { OtherOutOfLine(); }\n};\n",
        "src/Black/Side.hpp": "struct Side {\n// BW1W120 00600060 BW1M119 inlined\nstatic void ViaSource();\n};\n",
        "src/Black/Side.cpp": "void Side::ViaSource() { OtherOutOfLine(); }\n",
        ROOM_H: f"class Room\n{{\n{members}}};\n", ROOM_CPP: "\n"})
    _commit(repo, "change", {ROOM_CPP: "".join(f"void Room::{name}()\n{{\n\tPoint p;\n\t{body}\n}}\n" for name, body in ours.items())})
    (repo / MAC_BINARY["BW1M119"]).parent.mkdir(parents=True)
    (repo / MAC_BINARY["BW1M119"]).write_bytes(program)
    faults, controls = {}, {}
    for how, flags in {"in a change": ("--range", "start..change"), "on disk": ("--base", "start"), "in the whole tree": ("--all",)}.items():
        _, output = _run(repo, *flags)
        found = {m[1]: m[2] for m in re.finditer(r": callees: Room::(\w+)\(\).*\n((?:        .*\n)*)", output)}
        for name, (body, _, label) in _CALLS.items():
            if label:
                faults[f"hidden in an inline function, {how}: `{body}`"] = f"ours calls, Mac does not: {label} [" not in found.get(name, "")
            else:
                controls[f"no wrong call, {how}: Room::{name}()"] = "callees" in output and name not in found
        faults[f"a method of a .cpp file that Mac has out of line, {how}"] = "ours calls, Mac does not: OnMac [" not in found.get("OutOfLine", "")
    return faults, controls


_CONFIGURE = '            GameCodeObject({}, "Black/GSLobby.cpp"),\n'
_LOBBY_H = """class Lobby
{
public:
	// BW1W120 00600000 BW1M119 01000000
	void Open();
	// BW1W120 00600010 BW1M119 null
	void Close();
	// BW1W120 00600020 BW1M119 0100ffff
	void Lost();
	// BW1W120 00600030
	static int Count;
	// BW1W120 00600040 BW1M119 null
	static int Used;
	void Bare();
	virtual void Pure() = 0;
	int Member;
};
"""
_GOOD_H = """class Good
{
public:
	// BW1W120 00600100 BW1M119 01000020
	void Fine();
	// BW1W120 00600110 BW1M119 null
	void Absent();
	// BW1W120 00600120 BW1M119 null
	static const float Limit = 5.0f;
	virtual void Pure() = 0;
	int Member;
};
"""
_SHARED_H = """class Shared
{
public:
	// BW1W120 00600200 BW1M119 0100ffff
	void Ours();
	// BW1W120 00600210 BW1M119 0100ffff
	void Theirs();
	void TheirsToo();
};
"""


def foreign_headers(repo: Path) -> Table:
    """`GSLobby.cpp` defines the classes of `SLobbyBox.h` and `SGood.h`, and a method of what `Shared.cpp` has the rest of."""
    symbols = {"Open__5LobbyFv": 0x01000000, "Close__5LobbyFv": 0x01000010, "Fine__4GoodFv": 0x01000020}
    source = "void Lobby::Open()\n{{\n\tUsed = {};\n}}\nvoid Good::Fine()\n{{\n\tfloat a = Limit;\n}}\nvoid Shared::Ours()\n{{\n}}\n"
    folder = "src/Black/"
    _git(repo, "init", "-q")
    _commit(repo, "start", {
        M119: "".join(f".{name} = .code0:0x{at:08X}; // type:function size:0x4 scope:local\n" for name, at in symbols.items()),
        "configure.py": _CONFIGURE.format("NonMatching"), f"{folder}SLobbyBox.h": _LOBBY_H, f"{folder}SGood.h": _GOOD_H, f"{folder}Shared.h": _SHARED_H,
        f"{folder}Shared.cpp": "void Shared::Theirs()\n{\n}\n", f"{folder}Uses.h": "class Lobby;\n// BW1W120 00600300\nvoid Use(Lobby* lobby);\n",
        f"{folder}GSLobby.cpp": source.format(1)})
    _commit(repo, "edit", {f"{folder}GSLobby.cpp": source.format(2)})
    _commit(repo, "flip", {"configure.py": _CONFIGURE.format("Matching")})
    found = {}
    for old, new in (("start", "edit"), ("edit", "flip")):
        _, output = _run(repo, "--no-callees", "--range", f"{old}..{new}")
        found[new] = {(level, *re.match(r"  src/Black/(\S+?):\d+: ([\w-]+): (\w+(?:::\w+)?)", line).groups())
                      for level in ("ERROR", "REVIEW") for line in _lines(output, level)}
    wrong = {("ERROR", "SLobbyBox.h", "bad-address", "Lobby::Lost"), ("REVIEW", "SLobbyBox.h", "missing-slot", "Lobby::Count"),
             ("ERROR", "Shared.h", "bad-address", "Shared::Ours")}
    stale = {("ERROR", "SLobbyBox.h", "false-null", "Lobby::Close"), ("REVIEW", "SLobbyBox.h", "unjustified-null", "Lobby::Used"),
             ("REVIEW", "SLobbyBox.h", "missing-address", "Lobby::Bare")}
    faults = {f"header of another name, of a source that is edited: {one[2]} on {one[3]}": one not in found["edit"] for one in sorted(wrong)}
    faults |= {f"header of another name, of a unit that is Matching now: {one[2]} on {one[3]}": one not in found["flip"] for one in sorted(wrong | stale)}
    return faults, {
        "header of another name, of a source that is edited: nothing else": found["edit"] <= wrong,
        "header of another name, of a unit that is Matching now: nothing else": found["flip"] <= wrong | stale,
    }


def inline_tables() -> list[Table]:
    parts = []
    for table in (hidden, foreign_headers):
        with short_temp_dir(f"dp-plants:bw1-{table.__name__.replace('_', '-')}") as repo:
            parts.append(table(repo))
    return parts
