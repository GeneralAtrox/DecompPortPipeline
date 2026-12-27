"""Planted faults and controls for ways past the Mac cross-check: declarations that its scanner would not see, comments
that are taken away, slots that can't be read, searches in no file, and constants that Mac folds.

`bw1_ref_plants.py` runs them. The checkouts are made here; nothing of them runs.
"""
from __future__ import annotations

import re
from pathlib import Path

from core.stamp import short_temp_dir
from projects.bw1_data_lint import is_number, lint_bw1_data
from projects.bw1_mac_change_plants import M119, MCI, OTHER, ROOM_CPP, ROOM_H, SLOTS, WCI, Table, _commit, _git, _lines, _run
from projects.bw1_mac_null import lint_bw1_mac_null
from projects.bw1_mac_source import Source
from projects.bw1_mac_tree import Tree

_SEVERAL = """// BW1W120 00500020 BW1M119 null
static int Placed = 1, SneakySecond = 2;
static const int kFolded = 1, SneakyTable[64] = {0};
static float SneakyDepth, *SneakyPointer, (*SneakyHook)(int a, int b);
static Pair<int, float> SneakyPair;
// BW1W120 00500040 BW1M119 null
static int PlacedLast = Max(1, 2),
// BW1W120 00500044 BW1M119 null
	PlacedToo = 3;
"""
_MACROS = """SOME_CPP_MACRO(Room)
static float AfterCppMacro = 1.0f;
SOME_CPP_MACRO(Room) static float BesideCppMacro = 1.0f;
SOME_CPP_MACRO(Room)
// BW1W120 00500060 BW1M119 null
static float PlacedAfterMacro = 1.0f;
"""
_PARENTHESIZED = """EXPORT(float) (*SneakyHook)(int a, int b) = 0;
EXPORT(float) (*SneakyRows)[4] = 0;
EXPORT(float) (SneakyParen) = 3.0f;
EXPORT(float) (SneakyBare);
EXPORT(float) (*HookA)(int), (*HookB)(int) = 0;
// BW1W120 00500064 BW1M119 null
EXPORT(float) (*PlacedHook)(int) = 0;
"""
_SPECIFIERS = """static EXPORT(float) SneakyStatic = 1.0f;
const EXPORT(float) SneakyConst = 2.0f;
static const EXPORT(float) FoldedConst = 2.0f;
static const EXPORT(int) FoldedInt = 2;
static EXPORT(float) MultiA, MultiB = 1.0f;
static EXPORT(float) (*StaticHook)(int) = 0;
"""
_DECORATED = """static __declspec(dllexport) EXPORT(int) X = 1;
static DECOR(api) EXPORT(float) Y = 1;
static __attribute__((aligned(16))) EXPORT(float) Attr = 1;
static alignas(16) EXPORT(float) Aligned = 1;
[[maybe_unused]] static EXPORT(int) Standard = 1;
static EXPORT(float) const Z = 1.0f;
extern EXPORT(float) const Ext;
static EXPORT(int) const FoldedAfter = 1;
// BW1W120 00500070 BW1M119 null
static DECOR(api) EXPORT(float) volatile PlacedDecorated = 1;
"""
_NESTED = """static EXPORT(float)
(*Wrapped)(int) = 0;
EXPORT(float) ((*Grid))[4] = 0;
EXPORT(float) (*(Inner))[4] = 0;
EXPORT(float) ((*Hook))(int) = 0;
EXPORT(float) (*First), ((*(SecondGrid)))[4];
// BW1W120 00500074 BW1M119 null
static EXPORT(float)
((*(PlacedGrid)))[4] = 0;
"""
_COMPOUND = """static const EXPORT(float*) Ptr = 0;
static const EXPORT(long double) Wide = 1.0L;
static EXPORT(const char*) Text = 0;
static const EXPORT(Pair<int, float>) PairValue = {};
static const EXPORT(unsigned long) FoldedLong = 1;
"""
_CALLS = """MACRO(x)(y);
WRITE_SAFE(a)(*b);
DECLARE_LIST(Room)
Notify(value);
WRITE_SAFE(a)(b);
LH_ASSERT(a != b);
NEW(116) CameraModeNew3(this);
DECLARE_LH_LINKED_LIST(Room);
STDMETHOD(QueryInterface)(REFIID iid, void** object);
STDMETHOD(Init)(IDirectMusicGraph* graph);
STDMETHOD_(ULONG, AddRef)();
"""
_ARMS = """#ifdef VERSION_BW1WCI
class Foo : public CIBase {
#else
class Foo : public Base {
#endif
public:
	int InFoo;
};
"""
_BODIES = """#ifdef VERSION_BW1WCI
static void Tick(int k) {
#else
static void Tick() {
#endif
	static int InTick;
	if (k) {
#ifdef DEBUG
		Log(); }
	else {
#endif
	}
}
"""
_SOURCES = {  # what stands in a source, and the variables in it that need an address
    "several declarators": (_SEVERAL, ("SneakySecond", "SneakyTable", "SneakyDepth", "SneakyPointer", "SneakyHook", "SneakyPair")),
    "a macro without `;`": (_MACROS, ("AfterCppMacro", "BesideCppMacro")),
    "a type macro": ("EXPORT(float) SneakyFirst, SneakySecond = 1.0f;\nEXPORT(int) Uno, Dos;\n", ("SneakyFirst", "SneakySecond", "Uno", "Dos")),
    "a type macro before parentheses": (_PARENTHESIZED, ("SneakyHook", "SneakyRows", "SneakyParen", "SneakyBare", "HookA", "HookB")),
    "uninitialized pointers": ("static EXPORT(float) (*Ptr);\nstatic EXPORT(float) (*Table[4]);\n", ("Ptr", "Table")),
    "a known type alone": ("EXPORT(float) (*Ptr);\n", ("Ptr",)),
    "a decorator beside a header extern": ("#define ALIGN(n) __declspec(align(n))\nstatic ALIGN(16) int Cache[4];\n", ("Cache",)),
    "specifiers and a type macro": (_SPECIFIERS, ("SneakyStatic", "SneakyConst", "FoldedConst", "MultiA", "MultiB", "StaticHook")),
    "attributes, stacked macros and qualifiers": (_DECORATED, ("X", "Y", "Attr", "Aligned", "Standard", "Z")),
    "wrapped and nested pointers": (_NESTED, ("Wrapped", "Grid", "Inner", "Hook", "First", "SecondGrid")),
    "compound type arguments": (_COMPOUND, ("Ptr", "Wide", "Text", "PairValue")),
    "statement and COM macros": (_CALLS, ()),
    "a class with two heads": (_ARMS + "static float SneakyAfterIfdef = 1.0f;\n", ("SneakyAfterIfdef",)),
    "a function with two heads": (_BODIES + "static float SneakyAfterBody = 1.0f;\n", ("Tick::InTick", "SneakyAfterBody")),
}
_PLACED = ("Placed", "PlacedLast", "PlacedToo", "PlacedAfterMacro", "PlacedHook", "PlacedExt", "FoldedInt", "kFolded", "InFoo")
_HEADER = """class Room
{
public:
	DECLARE_LH_LINKED_LIST(Room)
	void AfterMacroNoSemi();
	EXPORT(float) AfterExport();
	EXPORT(int) SneakyH1, SneakyH2;
	EXPORT(float) *SneakyPtrFn();
	EXPORT(int) &SneakyRefFn();
	virtual EXPORT(float) VirtFn();
	static EXPORT(int) StatMember;
};
extern EXPORT(int) ExtA, ExtB;
extern EXPORT(float) (*ExtHookA)(int), (*ExtHookB)(int);
extern __declspec(dllimport) EXPORT(int) Count;
__declspec(dllimport) EXPORT(int) Read();
// BW1W120 00500068 BW1M119 null
extern EXPORT(int) PlacedExt;
inline EXPORT(float) InlFn() { return 0.0f; }
""" + _ARMS + "extern int SneakyExtern;\nextern int SneakyOne, SneakyTwo;\n"
_IN_HEADER = ("Room::AfterMacroNoSemi()", "Room::AfterExport()", "SneakyExtern", "SneakyOne", "SneakyTwo",
              "Room::SneakyPtrFn()", "Room::SneakyRefFn()", "Room::VirtFn()", "Room::StatMember", "ExtA", "ExtB", "ExtHookA", "ExtHookB")


def declarations(repo: Path) -> Table:
    """What the scanner has to see behind a comma, a macro without a semicolon and an `#ifdef` with two heads."""
    _git(repo, "init", "-q")
    _commit(repo, "start", {M119: ".Known__Fv = .code0:0x01000000; // type:function size:0x4 scope:local\n", ROOM_H: "\n",
                            "src/Black/Other.h": "// BW1W120 00500000 BW1M119 null\nextern int Cache[4];\n"})
    files = {f"src/Black/Case{n}.cpp": text for n, (text, _) in enumerate(_SOURCES.values())}
    _commit(repo, "change", files | {ROOM_H: _HEADER, ROOM_CPP: "EXPORT(int) PlacedExt = 5;\n"})
    code, output = _run(repo, "--no-callees", "--range", "start..change")
    said = {(m[1], m[2]) for line in _lines(output, "ERROR") if (m := re.match(r"  src/Black/(\S+?):\d+: missing-address: (.*?): no `", line))}
    faults, controls = {"unseen declarations: a change that passes": code != 1}, {}
    header = Source(ROOM_H, _HEADER).decls
    data = [d.qualified() for d in header if d.kind == "data" and d.scope == ("Room",)]
    faults["lost imports before type macros"] = {d.name for d in header if "dllimport" in d.head} != {"Count", "Read"}
    controls["imported data and function need no address"] = not re.search(r"missing-address: (?:Count|Read)\b", output)
    faults["members after a type macro"] = data != ["Room::SneakyH1", "Room::SneakyH2", "Room::StatMember"]
    faults["an inline function after a type macro"] = not any("missing-address: InlFn():" in line for line in _lines(output, "REVIEW"))
    faults["chained dereference call taken for a variable"] = bool(Source(ROOM_CPP, "WRITE_SAFE(a)(*b);").decls)
    controls["extern survives a trailing qualifier"] = any("missing-address: Ext:" in line for line in _lines(output, "REVIEW"))
    controls["statement and COM macros declare no variables or functions"] = not Source(ROOM_CPP, _CALLS).decls
    controls["ordinary members and function declarations need no data address"] = not lint_bw1_data(_HEADER, ROOM_CPP)
    for n, (how, (text, names)) in enumerate(_SOURCES.items()):
        linted = [found.text.partition(": ")[0] for found in lint_bw1_data(text, f"Case{n}.cpp")]
        for name in names:
            faults[f"behind {how}: {name}"] = (f"Case{n}.cpp", name) not in said
            faults[f"behind {how}, by `lint_bw1_data`: {name}"] = linted.count(name) != 1
        controls[f"behind {how}: nothing else"] = sorted(linted) == sorted(names) == sorted(name for path, name in said if path == f"Case{n}.cpp")
    faults |= {f"in a header, behind a macro or two heads: {name}": ("Room.h", name) not in said for name in _IN_HEADER}
    controls |= {f"no address needed: {name}": bool(output) and not re.search(rf"missing-address: (?:\w+::)?{name}\b", output) for name in _PLACED}
    controls["in a header: nothing else"] = {name for path, name in said if path == "Room.h"} == set(_IN_HEADER)
    return faults, controls


_FORMS = ("// win1.41 {:08x} BW1M119 null", "//BW1W120 {:08x} BW1M119 null", "//  BW1W120 {:08x} BW1M119 null", "// BW1W120: {:08x} BW1M119: null")


def lost_comments(repo: Path) -> Table:
    """A comment that leaves one declaration while the change brings the very same one for another."""
    def room(changed: bool) -> str:
        members = ""
        for n, form in enumerate(_FORMS):
            comment = f"\t{form.format(0x500000 + 0x10 * n)}\n"
            members += ("" if changed else comment) + f"\tvoid GetX{n}();\n" + (f"{comment}\tvoid GetY{n}();\n" if changed else "")
        moved = f"\t{_FORMS[1].format(0x500100)}\n\tvoid Moved();\n"
        overload = f"\t{_FORMS[1].format(0x500110)}\n"
        overloads = f"{overload}\tvoid Overloaded(int a);\n\tvoid Overloaded(float b);\n" if changed else "\tvoid Overloaded(int a);\n"
        renamed = "\tvoid Renamed(long k);\n" if changed else "\tvoid Renamed(int k);\n"
        return f"class Room\n{{\n{'' if changed else moved}{members}{overloads}{renamed}{moved if changed else ''}}};\n"

    _git(repo, "init", "-q")
    _commit(repo, "start", {M119: ".Known__Fv = .code0:0x01000000; // type:function size:0x4 scope:local\n", ROOM_H: room(False)})
    _commit(repo, "change", {ROOM_H: room(True)})
    code, output = _run(repo, "--no-callees", "--range", "start..change")
    errors, reviews = ("\n".join(_lines(output, level)) for level in ("ERROR", "REVIEW"))
    faults = {f"comment taken away, and put above another: `{form}`": f"missing-address: Room::GetX{n}()" not in errors for n, form in enumerate(_FORMS)}
    faults |= {
        "comment taken away: a change that passes": code != 1,
        "a new overload beside an old one that gets its comment": "missing-address: Room::Overloaded(float)" not in errors,
    }
    controls = {f"comment put above another: GetY{n}": bool(output) and f"missing-address: Room::GetY{n}()" not in output for n in range(len(_FORMS))}
    controls |= {
        "the overload with a comment": bool(output) and "missing-address: Room::Overloaded(int)" not in output,
        "a declaration that moves with its comment": bool(output) and "missing-address: Room::Moved()" not in output,
        "another type of a parameter, where there was none before": "missing-address: Room::Renamed(long)" in reviews,
    }
    return faults, controls


def remarks(repo: Path) -> Table:
    """What stands in parentheses after an address, and a second slot of one version that can't be read."""
    def data(name: str, address: int) -> str:
        return f"{name} = .data0:0x{address:08X}; // type:object size:0x4 scope:local\n"

    remark = "// BW1WCI 00600100 BW1MCI119 01800000 (found by hand)\nextern int Claimed;\n"
    typo = "// BW1WCI 00600200 BW1MCI119 01000010 (New Modul)\nextern int InModule;\n"
    twice = {"short": "BW1M119 0100ff", "no address": "BW1M119", "word": "BW1M119 nul", "colon": "BW1M119: 0100ff"}
    slots = "".join(f"// BW1W120 {0x500000 + 0x10 * n:08x} BW1M119 01000000 {second}\nextern int Shared{n};\n" for n, second in enumerate(twice.values()))
    both = "// BW1W120 00500100 BW1M119 01000000 BW1WCI 00600300 BW1MCI119 01800000 (found by hand)\nextern int Both;\n"
    _git(repo, "init", "-q")
    _commit(repo, "start", {
        M119: data("Shared", 0x01000000), MCI: data("Claimed", 0x01800000), WCI: "",
        "config/BW1MCI119/New Module/symbols.txt": data("InModule", 0x01000010), ROOM_H: remark, OTHER: "\n"})
    _commit(repo, "change", {ROOM_CPP: "static void Edit()\n{\n}\n", SLOTS: remark.replace("Claimed", "ClaimedToo") + typo + slots + both})
    outputs = {"in a change": _run(repo, "--no-callees", "--range", "start..change")[1], "in the whole tree": _run(repo, "--no-callees", "--all")[1]}
    faults, controls = {}, {}
    for how, output in outputs.items():
        errors = "\n".join(_lines(output, "ERROR"))
        faults |= {f"a second BW1M119 that can't be read ({name}), {how}": f": missing-slot: Shared{n}:" not in errors for n, name in enumerate(twice)}
        faults[f"a module's name with a typo, {how}"] = ": bad-address: InModule: BW1MCI119 01000010 (New Modul)" not in errors
        for name in ("Claimed", "ClaimedToo", "Both"):
            controls[f"a remark in parentheses after `{name}`, {how}"] = bool(output) and not re.search(rf": [\w-]+: {name}:", output)
    return faults, controls


def _found(tree: Tree, *args: str) -> list[str]:
    try:
        return tree.grep(*args)
    except SystemExit as error:
        return [str(error.code)]


def searches(repo: Path) -> Table:
    """`git grep` in no file at all, which git takes for all of them, and a pattern that is too long for a command line."""
    _git(repo, "init", "-q")
    _commit(repo, "start", {ROOM_H: "needle\n", OTHER: "-f\n", "tools/needle.py": "needle\n"})
    long = "|".join(["needle", *(f"NothingLikeIt{n}" for n in range(1500))])
    faults, controls = {}, {}
    for how, tree in {"on disk": Tree(repo, None), "at a revision": Tree(repo, "HEAD")}.items():
        faults[f"a search in no file, {how}"] = tree.grep("-l", "-e", "needle", paths=()) != []
        faults[f"a long pattern behind `-e`, {how}"] = _found(tree, "-l", "-E", "-e", long) != [ROOM_H]
        controls |= {
            f"a search in the sources, {how}": tree.grep("-l", "-e", "needle") == [ROOM_H],
            f"a search in the whole repository, {how}": tree.grep("-l", "-e", "needle", paths=None) == [ROOM_H, "tools/needle.py"],
            f"a long pattern, {how}": _found(tree, "-l", "-E", long) == [ROOM_H],
        }
    return faults, controls


_NUMBERS = {
    "SoundMaxDistance": "static const float {} = 1200.0f;", "SoundScale": "static const float {} = -2.5e-3f, Second = 1.0f;",
    "Steps": "static const int {} = (1 << 4) - 1;",
    "Mask": "static const uint32_t {} = 0x10u;", "HighMask": "static const uint32_t {} = 0xFF00UL;",
}
_KEPT = {
    "array": "static const float {}[2] = {{1.0f, 2.0f}};", "no constant": "static float {} = 1.0f;", "value of a call": "static const float {} = Measure();",
    "array beside a number": "static const float {}[2] = {{0}}, Scale = 1.0f;", "pointer": "static const float* {} = 0;", "class": "static const Point {} = 1.0f;",
    "hex plus a call": "static const uint32_t {} = 0x10u + Measure();",
}


def folded(repo: Path) -> Table:
    """R8: Mac folds a `static const` number into the code that reads it, so that `null` is right."""
    kept = {f"Kept{n}": how for n, how in enumerate(_KEPT)}
    lines = [*_NUMBERS.items(), *zip(kept, _KEPT.values())]
    declared = "".join(f"// BW1W120 {0x900000 + 0x10 * n:08x} BW1M119 null\n{text.format(name)}\n" for n, (name, text) in enumerate(lines))
    user = f"// BW1W120 00500000 BW1M119 01000000\nfloat Sum()\n{{\n\treturn {' + '.join(f'Use({name})' for name, _ in lines)};\n}}\n"
    _git(repo, "init", "-q")
    _commit(repo, "start", {M119: ".Sum__Fv = .code0:0x01000000; // type:function size:0x4 scope:local\n"})
    _commit(repo, "change", {ROOM_CPP: declared + user})
    _, output = _run(repo, "--no-callees", "--range", "start..change")
    linted = "\n".join(found.text for found in lint_bw1_mac_null(declared + user, ROOM_CPP))
    numbers = {d.name for d in Source(ROOM_CPP, declared).decls if is_number(d)}
    faults, controls = {}, {}
    for name, _ in lines:
        checked, by_file = f": unjustified-null: {name} says" in output, f"null on data {name}, but Sum()" in linted
        if name in _NUMBERS:
            controls[f"`null` on a number that Mac folds: {name}"] = name in numbers and bool(output) and not checked
        else:
            faults[f"`null` on data that is read, {kept[name]}"] = not checked
            faults[f"the same by its file alone, {kept[name]}"] = not by_file
    return faults, controls


def bypass_tables() -> list[Table]:
    parts = []
    for table in (declarations, lost_comments, remarks, searches, folded):
        with short_temp_dir(f"dp-plants:bw1-{table.__name__.replace('_', '-')}") as repo:
            parts.append(table(repo))
    return parts
