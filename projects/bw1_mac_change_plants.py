"""Planted faults and controls for four parts of the Mac cross-check: declarations without an address comment, calls that
CodeWarrior put into their caller, every slot of an address comment, and a tree with more files than a command line takes.

`bw1_ref_plants.py` runs them. The checkouts and the Mac programs are made here; nothing of them runs.
"""
from __future__ import annotations

import contextlib
import io
import re
import struct
from pathlib import Path

from core.sandbox_exec import SandboxExec
from core.stamp import short_temp_dir
from projects.bw1_mac_crosscheck import main
from projects.bw1_mac_symbols import MAC_BINARY
from projects.bw1_mac_tree import Tree

type Table = tuple[dict[str, bool], dict[str, bool]]

M119, MCI, WCI = (f"config/{one}/symbols.txt" for one in ("BW1M119", "BW1MCI119", "BW1WCI"))
MODULE = "config/BW1MCI119/New Module/symbols.txt"
ROOM_H, ROOM_CPP, OTHER, SLOTS, MATH = (f"src/Black/{name}" for name in ("Room.h", "Room.cpp", "Other.cpp", "Slots.h", "Math.h"))
_KNOWN = "// BW1W120 0050{:04x} BW1M119 null\n"
_FILES, _LONG = 330, "AVeryLongNameOfASourceFileThatNobodyWouldEverChooseButThatFillsACommandLineRatherQuicklyWhenRepeated"


def _write(repo: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text, encoding="utf-8", newline="\n")


def _git(repo: Path, *words: str) -> None:
    who = ["-c", "user.name=plant", "-c", "user.email=plant@invalid", "-c", "core.autocrlf=false", "-c", "commit.gpgsign=false"]
    SandboxExec.run(["git", *who, *words], cwd=repo, capture_output=True, timeout=60, check=True)


def _commit(repo: Path, name: str, files: dict[str, str]) -> None:
    _write(repo, files)
    _git(repo, "add", ".")
    _git(repo, "commit", "-q", "-m", name)
    _git(repo, "tag", name)
    _git(repo, "update-ref", "refs/remotes/origin/main", "HEAD")


def _run(repo: Path, *flags: str) -> tuple[int | str, str]:
    """The exit code, or what stopped it, and all that it prints."""
    text = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    try:
        with contextlib.redirect_stdout(text):
            code = main(["--repo", str(repo), *flags])
    except SystemExit as error:
        code = str(error.code)
    except OSError as error:
        code = f"{type(error).__name__}: {error}"
    text.seek(0)
    return code, text.read()


def _lines(output: str, level: str) -> list[str]:
    block = re.search(rf"^{level} \(.*\n((?:  .*\n)*)", output, re.MULTILINE)
    return block[1].splitlines() if block else []


# --- declarations without an address comment -----------------------------------------------------

_ROOM_BEFORE = """class Room
{{
public:
{}	void Placed();
{}	static int Shared;
{}	void Outside();
{}	void Emptied();
	void Old();
	void Edited();
	int Member;
}};
{}extern int HasPlace;
"""
ROOM_BEFORE = _ROOM_BEFORE.format(*(_KNOWN.format(n) for n in range(5)))
_NEW_MEMBERS = """	void Added();
	virtual int AddedVirtual(int k) const;
	static void AddedStatic();
	static int AddedCount;
	int AddedInline() { return 1; }
	void Placed(int overload);
	Room(int k);
	virtual void AddedPure() = 0;
	template <class T> void AddedTemplate(T k);
"""
_HARMLESS_MEMBERS = """	int Another;
	static const int kFolded = 5;
	friend int Befriended(int k);
	enum Kind { KIND_ONE = 1 };
	typedef int Id;
// BW1W120: 00500020 BW1M119: null
	void WithColons();
"""
_HARMLESS = """const float HeaderStep = 0.5f;
static float HeaderCopy = 0.5f;
struct Later;
extern "C" __declspec(dllimport) unsigned long __stdcall Imported(void);
inline void Room::Outside()
{
}
"""
ROOM_AFTER = (ROOM_BEFORE.replace(_KNOWN.format(3), "").replace("void Edited();", "void  Edited();")
              .replace("	int Member;\n", "	int Member;\n" + _NEW_MEMBERS + _HARMLESS_MEMBERS)
              + "extern int AddedGlobal;\nvoid AddedFunction(int k);\n" + _HARMLESS)
SOURCE = """#include "Room.h"
static const int Sizes[2][2] = { {0, 0}, {45, 60} };
static float Depth;
static const float Step = 0.5f;
static Point Centre(0.0f, 1.0f);
static int Namesake;
extern int Nowhere;
extern int HasPlace;
int HasPlace = 1;
int Room::Shared = 2;
static const int kCount = 5;
void Room::Placed()
{
	static int Local;
	extern int Inner;
}
"""
ADDED = {  # what the change adds, and the level of its fault
    "PR #2282: static table of a source": (ROOM_CPP, "Sizes", "ERROR"),
    "PR #2323: static variable of a source": (ROOM_CPP, "Depth", "ERROR"),
    "PR #2313: static const float of a source": (ROOM_CPP, "Step", "ERROR"),
    "block-scope static": (ROOM_CPP, "Room::Placed::Local", "ERROR"),
    "variable with constructor arguments": (ROOM_CPP, "Centre", "ERROR"),
    "static whose namesake in another file has an address": (ROOM_CPP, "Namesake", "ERROR"),
    "method": (ROOM_H, "Room::Added()", "ERROR"),
    "virtual method": (ROOM_H, "Room::AddedVirtual(int) const", "ERROR"),
    "static method": (ROOM_H, "Room::AddedStatic()", "ERROR"),
    "static member": (ROOM_H, "Room::AddedCount", "ERROR"),
    "inline method": (ROOM_H, "Room::AddedInline()", "ERROR"),
    "overload of a method with an address": (ROOM_H, "Room::Placed(int)", "ERROR"),
    "constructor": (ROOM_H, "Room::Room(int)", "ERROR"),
    "extern of a header": (ROOM_H, "AddedGlobal", "ERROR"),
    "function of a header": (ROOM_H, "AddedFunction(int)", "ERROR"),
    "comment taken away": (ROOM_H, "Room::Emptied()", "ERROR"),
    "pure virtual": (ROOM_H, "Room::AddedPure()", "REVIEW"),
    "template": (ROOM_H, "Room::AddedTemplate(T)", "REVIEW"),
    "extern of a source that no header has": (ROOM_CPP, "Nowhere", "REVIEW"),
    "edited method that had none before": (ROOM_H, "Room::Edited()", "REVIEW"),
}
SILENT = {
    "extern and definition of what a header has the address of": "HasPlace",
    "static member whose class has the address": "Room::Shared",
    "definition of a method": "Room::Placed()",
    "inline definition below the class": "Room::Outside()",
    "old method that nobody edits": "Room::Old()",
    "constant that the compiler folds": "kCount",
    "constant of a class that the compiler folds": "Room::kFolded",
    "member of an object": "Room::Another",
    "friend": "Room::Befriended(int)",
    "constant of a header": "HeaderStep",
    "static of a header": "HeaderCopy",
    "function of another program": "Imported(void)",

    "extern in a function": "Inner",
    "address with colons": "Room::WithColons()",
    "function of a library's header": "LibraryFunction()",
}


def missing(repo: Path) -> Table:
    _git(repo, "init", "-q")
    _commit(repo, "start", {
        M119: ".Known__Fv = .code0:0x01000000; // type:function size:0x4 scope:local\n", ROOM_H: ROOM_BEFORE, ROOM_CPP: "#include \"Room.h\"\n",
        OTHER: _KNOWN.format(9) + "static int Namesake;\n"})
    _commit(repo, "change", {ROOM_H: ROOM_AFTER, ROOM_CPP: SOURCE, "include/library.h": "void LibraryFunction();\n"})
    code, output = _run(repo, "--no-callees", "--range", "start..change")
    _, whole = _run(repo, "--no-callees", "--all")

    def said(text: str, path: str, what: str, level: str) -> bool:
        return sum(re.match(rf"  {re.escape(path)}:\d+: missing-address: {re.escape(what)}: no `", line) is not None for line in _lines(text, level)) == 1

    faults = {f"no address: {name}": not said(output, *case) for name, case in ADDED.items()}
    faults |= {
        "no address: a change that passes": code != 1,
        "no address: in a check of the whole tree": not all(said(whole, *ADDED[name]) for name in ("static member", "method", "PR #2282: static table of a source")),
    }
    controls = {f"no address needed: {name}": f"missing-address: {what}: " not in output for name, what in SILENT.items()}
    controls["no address needed: nothing else"] = output.count("missing-address: ") == len(ADDED)
    return faults, controls


# --- calls that CodeWarrior put into their caller ------------------------------------------------

# name -> what its body calls. SquareRoot and what follows it are at 0x01000000 and on.
MAC_CODE = {
    "SquareRoot__Ff": (), "GetNorme__5PointCFv": (), "GetLength__5PointCFv": (), "Update__5TimerFv": (), "Outer__5PointCFv": (),
    "Strange__Fv": (), "Wrong__5PointFv": (), "Unrelated__5PointFv": (),
    "Inlined__4RoomFv": ("SquareRoot__Ff",), "Nested__4RoomFv": ("SquareRoot__Ff",), "Wrapped__4RoomFv": ("SquareRoot__Ff",),
    "Timed__4RoomFv": ("SquareRoot__Ff",), "OutOfLine__4RoomFv": ("SquareRoot__Ff",), "NoInline__4RoomFv": ("SquareRoot__Ff",),
    "Leaf__4RoomFv": (), "Both__4RoomFv": ("SquareRoot__Ff",),
}
_MATH = """inline float SquareRoot(float x)
{
	return (float)sqrt(x);
}
class Point
{
	float GetNorme() const { return SquareRoot(x); }
	float GetLength() const { return sqrt(x); }
	float Outer() const { return GetNorme(); }
	void Wrong();
	void Unrelated() { Tick(); }
};
class Clock
{
	void Update() { SquareRoot(1.0f); }
};
class Timer
{
	void Update();
};
"""
CALLERS = {
    "Inlined": "Point p;\n\tp.GetNorme();", "Nested": "Point p;\n\tp.Outer();", "Wrapped": "Point p;\n\tp.GetLength();",
    "Timed": "Timer t;\n\tt.Update();", "OutOfLine": "Point p;\n\tp.Wrong();", "NoInline": "Strange();", "Leaf": "Point p;\n\tp.Unrelated();",
    "Both": "Point p;\n\tp.GetNorme();\n\tp.Wrong();",
}


def _mac_program(functions: dict[str, tuple[str, ...]] = MAC_CODE) -> tuple[bytes, str]:
    """A PEF container with these functions, each with what it calls, and its symbols.txt."""
    at, code, symbols = {name: 0x20 * n for n, name in enumerate(functions)}, b"", ""
    for name, calls in functions.items():
        words = [0x48000001 | (at[callee] - at[name] - 4 * n) & 0x03FFFFFC for n, callee in enumerate(calls)] + [0x4E800020]
        code += struct.pack(f">{len(words)}I", *words).ljust(0x20, b"\0")
        symbols += f".{name} = .code0:0x{0x01000000 + at[name]:08X}; // type:function size:0x{4 * len(words):X} scope:local\n"
    header = b"Joy!peffpwpc".ljust(0x20, b"\0") + struct.pack(">HHI", 1, 1, 0)
    return header + struct.pack(">iIIIIIBBBB", -1, 0, len(code), len(code), len(code), 68, 0, 0, 0, 0) + code, symbols


def inlined(repo: Path) -> Table:
    program, symbols = _mac_program()
    where = {name: f"{0x01000000 + 0x20 * n:08x}" for n, name in enumerate(MAC_CODE)}
    members = "".join(f"\t// BW1W120 {0x500000 + 0x10 * n:08x} BW1M119 {where[f'{name}__4RoomFv']}\n\tvoid {name}();\n" for n, name in enumerate(CALLERS))
    out_of_line = "void Point::Wrong()\n{\n\tSquareRoot(1.0f);\n}\nvoid Strange()\n{\n\tSquareRoot(1.0f);\n}\n"
    _git(repo, "init", "-q")
    _commit(repo, "start", {M119: symbols, MATH: _MATH, ROOM_H: f"class Room\n{{\n{members}}};\n", ROOM_CPP: "#include \"Room.h\"\n"})
    _commit(repo, "change", {ROOM_CPP: out_of_line + "".join(f"void Room::{name}()\n{{\n\t{body}\n}}\n" for name, body in CALLERS.items())})
    (repo / MAC_BINARY["BW1M119"]).parent.mkdir(parents=True)
    (repo / MAC_BINARY["BW1M119"]).write_bytes(program)
    faults, controls = {}, {}
    for how, flags in {"a change": ("--range", "start..change"), "the whole tree": ("--all",)}.items():
        _, output = _run(repo, *flags)
        found = {m[1]: m[2] for m in re.finditer(r": callees: Room::(\w+)\(\).*\n((?:        .*\n)*)", output)}

        def says(name: str, ours: str, mac: bool, found: dict[str, str] = found) -> bool:
            text = found.get(name, "")
            return f"ours calls, Mac does not: {ours} [" in text and ("Mac calls, ours does not: SquareRoot(float)" in text) is mac

        faults[f"wrong call beside an inlined one, in {how}"] = not says("Both", "Wrong", False)
        controls |= {f"wrong call still reported, in {how}: {name}": good for name, good in {
            "out of line, though its body calls what Mac calls": says("OutOfLine", "Wrong", True),
            "a function that is no inline": says("NoInline", "Strange", True),
            "of a class whose namesake is inline": says("Timed", "Update", True),
            "an inline that calls nothing of what Mac calls": says("Leaf", "Unrelated", False),
        }.items()}
        controls |= {f"call inside an inline function, in {how}: {name}": bool(output) and one not in found for name, one in {
            "PR #2282: GetNorme, which calls SquareRoot": "Inlined", "by another inline function": "Nested", "PR #2282: GetRange, which spells `sqrt`": "Wrapped",
        }.items()}
    return faults, controls


# --- every slot of a comment, and macros ---------------------------------------------------------

_CI = {"OnlyInCi__4RoomFv": 0x01700000, "Another__4RoomFv": 0x01700010, "Right__4RoomFv": 0x01700020}
SLOT_CASES = {  # method -> the rest of its comment after the slot of BW1M119, and the kind of its fault
    "BadAddress": ("BW1MCI119 0170ffff", "bad-address"), "BadName": ("BW1MCI119 01700010", "name"), "OnlyInCi": ("BW1MCI119 null", "false-null"),
    "BadModule": ("BW1MCI119 01000010 (Bogus Module)", "bad-address"), "Unread": ("BW1MCI119 017000", "missing-slot"),
    "Right": ("BW1MCI119 01700020", None), "InModule": ("BW1MCI119 01000010 (New Module)", None),
    "Neither": ("BW1MCI119 null", None), "OtherGame": ("BW1WCI inlined", None),
}
_WRAP = "#define WRAP_BELOW(value, low, period) \\\n\tif (value < low)                    \\\n\t{ value += period; }\n"
_DEFINES = _WRAP + "#define PLAIN (a, b)\n#define EMPTY()\n#define BLEND(from, to) ((from) + (to))\n#define SPLIT(first, \\\n\tsecond) first\n"
_LISTED = {
    "macro of several lines": "WRAP_BELOW(...) if (value < low) { value += period; }", "macro without parameters": "PLAIN (a, b)",
    "macro without a body": "EMPTY(...)", "macro whose body has parentheses": "BLEND(...) ((from) + (to))",
}


def slots(repo: Path) -> Table:
    def symbol(name: str, address: int) -> str:
        return f".{name} = .code0:0x{address:08X}; // type:function size:0x4 scope:local\n"

    data = "Claimed = .data0:0x01800000; // type:object size:0x4 scope:local\n"
    members = "".join(f"\t// BW1W120 {0x500000 + 0x10 * n:08x} BW1M119 {0x01000000 + 0x10 * n:08x} {rest}\n\tvoid {name}();\n"
                      for n, (name, (rest, _)) in enumerate(SLOT_CASES.items()))
    first = "// BW1WCI 00600000 BW1MCI119 01700020 BW1M119 0100ffff\nvoid Second();\n"
    _git(repo, "init", "-q")
    _commit(repo, "start", {
        M119: "".join(symbol(f"{name}__4RoomFv", 0x01000000 + 0x10 * n) for n, name in enumerate(SLOT_CASES)),
        MCI: "".join(symbol(*one) for one in _CI.items()) + data, WCI: "", MODULE: symbol("InModule__4RoomFv", 0x01000010),
        OTHER: "// BW1WCI 00600100 BW1MCI119 01800000 (found by hand)\nint Claimed;\n", ROOM_H: "\n", MATH: "\n"})
    _commit(repo, "change", {
        ROOM_H: f"class Room\n{{\n{members}}};\n{first}", MATH: _DEFINES,
        SLOTS: "// BW1WCI 00600200 BW1MCI119 null\nstatic int Claimed;\n"})
    _, output = _run(repo, "--no-callees", "--range", "start..change")
    errors, listed = "\n".join(_lines(output, "ERROR")), [m[1] for m in re.finditer(r"^  #define   (.*?)  \(src/", output, re.MULTILINE)]
    faults = {f"second slot: {kind} on Room::{name}()": f": {kind}: Room::{name}()" not in errors for name, (_, kind) in SLOT_CASES.items() if kind}
    faults |= {
        "second slot: BW1M119 behind BW1MCI119": ": bad-address: Second(): BW1M119 0100ffff" not in errors,
        "checklist: parameters in the body of a macro": any(re.search(r"\bperiod\)|\\|second\)", line) for line in listed),
    }
    controls = {
        f"second slot: Room::{name}()": bool(errors) and not re.search(rf": [\w-]+: Room::{name}\(\)", errors)
        for name, (_, kind) in SLOT_CASES.items() if not kind
    }
    controls |= {f"checklist: {name}": text in listed for name, text in _LISTED.items()}
    controls["a remark in parentheses is no module: its symbol has an owner"] = "false-null" not in errors.replace(": false-null: Room::OnlyInCi()", "")
    return faults, controls


# --- more files than a command line takes --------------------------------------------------------


def many_files(repo: Path) -> Table:
    program, symbols = _mac_program()
    files = {f"src/Black/{_LONG}{n:04d}.cpp": "#include \"Room.h\"\n" for n in range(_FILES)}
    known = next(n for n, name in enumerate(MAC_CODE) if name == "NoInline__4RoomFv")
    comment = f"\t// BW1W120 00500000 BW1M119 {0x01000000 + 0x20 * known:08x}\n"
    _git(repo, "init", "-q")
    others = {
        M119: symbols,
        ROOM_H: f"class Room\n{{\n{comment}\tvoid NoInline();\n}};\n",
        "src/Black/A.cpp": "void Room::NoInline()\n{\n\tStrange();\n}\n",
        "src/Zz.cpp": "// the last one\n",
    }
    _commit(repo, "start", files | others)
    (repo / MAC_BINARY["BW1M119"]).parent.mkdir(parents=True)
    (repo / MAC_BINARY["BW1M119"]).write_bytes(program)
    code, output = _run(repo, "--all")
    paths = ["src/Black/A.cpp", *files, "src/Zz.cpp"]
    try:
        first_and_last = Tree(repo, None).grep("-l", "-E", "Strange|the last one", paths=paths)
        by_pattern = Tree(repo, "HEAD").grep("-l", "-E", "|".join([*(f"{_LONG}{n}" for n in range(_FILES)), "the last one"]))
    except OSError:
        first_and_last = by_pattern = []
    faults = {
        "--all on many files: a crash": code != 0 or f"whole tree: {_FILES + 3} file(s)" not in output,
        "--all on many files: a wrong call": "ours calls, Mac does not: Strange" not in output,
        "a search in many files": first_and_last != [paths[0], paths[-1]],
        "a search for many words": by_pattern != [paths[-1]],
    }
    return faults, {"a search in no file": Tree(repo, None).grep("-l", "-E", "nothing like it", paths=paths[:2]) == []}


def change_tables() -> list[Table]:
    parts = []
    for table in (missing, inlined, slots, many_files):
        with short_temp_dir(f"dp-plants:bw1-{table.__name__.replace('_', '-')}") as repo:
            parts.append(table(repo))
    return parts
