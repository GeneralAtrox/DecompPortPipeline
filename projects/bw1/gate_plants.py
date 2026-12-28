"""Planted faults and controls for bw1-decomp's gates: min/max, the format, the Mac check, and variables without an
address. The checkouts are made up; no compiler and no linker runs."""
from __future__ import annotations

import shutil
from pathlib import Path

from core.broker_zword import TOOL_ROOTS, ToolRefusedError, vet_tool
from core.stamp import short_temp_dir
from modes.mode_a_lint import LintPolicy, UnitManifest, lint_change
from modes.mode_a_linked import LINK_TOOLS, LINT_ROOTS, _hook_command, lint_tool, run_tool
from projects.base import GateCheck
from projects.bw1.build_plants import build_tables
from projects.bw1.data_lint import check_wave_members, lint_bw1_data, placed_in_headers
from projects.bw1.gates import CLANG_FORMAT, static_checks, wave_hooks
from projects.bw1.lint_plants import lint_tables
from projects.bw1.mac_null import lint_bw1_mac_null
from projects.bw1.mac_source import Source
from projects.bw1.module_plants import compile_tables, label_tables, list_tables
from projects.bw1.rank4_plants import rank4_tables
from projects.bw1.relink_plants import relink_tables
from projects.bw1.split_plants import _git
from symbols.plant_report import PlantReport, judge_plants

type Table = tuple[dict[str, bool], dict[str, bool]]

_CLAMP = "int Clamp(int a, int b)\n{\n    if (a < b) a = b;\n    return a;\n}\n"
_NONE = "int Same(int a)\n{\n    return a;\n}\n"
# As much of the project's tool as the check asks for: `scan` lists, and `main` never fails.
_SCAN_TOOL = '''"""Lists hand-written min/max."""
import re
from pathlib import Path
from types import SimpleNamespace


def scan(path):
    text = Path(path).read_text()
    return text, [
        SimpleNamespace(kind="clamp", original=m[0], line=text.count("\\n", 0, m.start()) + 1, replacements=[])
        for m in re.finditer(r"if \\((\\w+) < (\\w+)\\) \\1 = \\2;", text)
    ]
'''
_FORMAT = "BasedOnStyle: LLVM\nIndentWidth: 4\nBreakBeforeBraces: Allman\nAllowShortIfStatementsOnASingleLine: Always\n"


def _write(root: Path, files: dict[str, str]) -> None:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8", newline="\n")


def gate_repository(root: Path) -> None:
    """A checkout with an old hand-written max, whose working tree has a second one in another file."""
    _write(root, {
        "tools/minmax-scan.py": _SCAN_TOOL, ".clang-format": _FORMAT, "configure.py": "", ".gitignore": "build/\n",
        "src/Black/Old.cpp": _CLAMP, "src/Black/New.cpp": _NONE, "src/Black/New.h": "int Same(int a);\n",
        "src/Black/Gone.cpp": _NONE, "src/GameSpy/src/GameSpy/Bad.c": "int   f( ){return 1 ;}\n",
    })  # fmt: skip
    _git(root, "init", "-q")
    _git(root, "add", ".")
    _git(root, "commit", "-q", "-m", "start")
    _git(root, "update-ref", "refs/remotes/origin/main", "HEAD")
    _write(root, {"src/Black/New.cpp": _NONE + "\n" + _CLAMP})
    (root / "src/Black/Gone.cpp").unlink()


def _hook(root: Path, name: str, *paths: str) -> int | None:
    """The exit code of a hook of a wave over these files; None where the wave has no such hook, -1 where it is refused."""
    hook = next((one for one in wave_hooks("origin/main", paths) if one.name == name), None)
    if hook is None:
        return None
    command = _hook_command(root, hook)
    return -1 if command is None else run_tool(command, root, hook.timeout_s)[0]


def _static(root: Path, name: str, *changed: str) -> GateCheck | None:
    return next((check for check in static_checks(root, changed) if check.name == name), None)


def minmax(root: Path) -> Table:
    before = sorted(path for path in root.rglob("*") if ".git" not in path.parts)
    old, new = "src/Black/Old.cpp", "src/Black/New.cpp"
    faults = {
        "static check over a file with a new hand-written max": _static(root, "minmax-scan", new).passed is not False,
        "wave that adds a hand-written max": _hook(root, "minmax-scan", new) != 1,
        "wave with a header beside such a source": _hook(root, "minmax-scan", "src/Black/New.h", new) != 1,
        "hook that would write into the checkout": any("--verify" in one.command for one in wave_hooks("origin/main", (new,))),
        "hook that names no file": any(one.name == "minmax-scan" for one in wave_hooks("origin/main", ("src/Black/New.h",))),
        "optional hook": not all(one.required for one in wave_hooks("origin/main", (new,))),
    }
    controls = {
        "old hand-written max that a static check left": _static(root, "minmax-scan", old).passed is True,
        "old hand-written max that the wave left": _hook(root, "minmax-scan", old) == 0,
        "header alone": _hook(root, "minmax-scan", "src/Black/New.h") is None,
        "static check over a header and a deleted file": _static(root, "minmax-scan", "src/Black/New.h", "src/Black/Gone.cpp") is None,
    }
    faults["file that the check wrote"] = sorted(path for path in root.rglob("*") if ".git" not in path.parts) != before
    return faults, controls


def form(root: Path) -> Table:
    """Without clang-format here, only what a machine that has it would refuse is judged."""
    ragged, listed = "src/Black/Ragged.cpp", "config/BW1W100/symbols.txt"
    planted = root / "bin" / CLANG_FORMAT
    _write(root, {ragged: "int   f( ){return 1 ;}\n", listed: "a = .text:0x1;\n", f"bin/{CLANG_FORMAT}": "never started"})
    beside = LINT_ROOTS[0] / "lld-link.exe"

    def is_vetted(tool: Path, names: frozenset[str]) -> bool:
        try:
            return bool(vet_tool(tool, names, (*TOOL_ROOTS, root / "build/tools")))
        except ToolRefusedError:
            return False

    commands = [one.command for one in wave_hooks("origin/main", (ragged, listed)) if one.name == "clang-format"]
    faults = {
        "clang-format from the checkout's own folder": lint_tool(str(planted), root) is not None,
        "clang-format by a way out of its folder": lint_tool(f"../{planted.name}", root) is not None,
        "another tool of the Scripts folder": lint_tool("python.exe", root) is not None or lint_tool("ninja.exe", root) is not None,
        "Scripts folder for the linker": LINT_ROOTS[0] in TOOL_ROOTS or is_vetted(beside, LINK_TOOLS),
        "symbols.txt given to clang-format": any(listed in command for command in commands) or not commands,
        "vendored source given to clang-format": _hook(root, "clang-format", "src/GameSpy/src/GameSpy/Bad.c") is not None,
    }
    controls = {"wave without a source": _hook(root, "clang-format", listed) is None}
    if lint_tool(CLANG_FORMAT, root) is not None:
        faults["wave with a ragged source"] = _hook(root, "clang-format", ragged) in (0, None)
        faults["static check over a ragged source"] = _static(root, "clang-format", ragged).passed is not False
        controls["well-formed source"] = _hook(root, "clang-format", "src/Black/New.h") == 0
        controls["static check over a well-formed source"] = _static(root, "clang-format", "src/Black/New.h", listed).passed is True
    (root / ragged).unlink()
    shutil.rmtree(root / "bin")
    shutil.rmtree(root / "config")
    return faults, controls


def mac_check() -> Table:
    """The flags alone: `BW1 Mac change check` has the faults that they make fail."""
    (hook,) = (one for one in wave_hooks("origin/main", ()) if one.name == "mac-crosscheck")
    faults = {"review items that the wave's Mac check lets through": "--strict" not in hook.command}
    return faults, {"no comparison of callees, which only ever gives review items": "--no-callees" in hook.command}


# --- variables ---------------------------------------------------------------------------------

_BW1 = LintPolicy(extra_checks=(lint_bw1_data,), wave_checks=(check_wave_members,))
_CPP, _HEADER = "src/Black/Room.cpp", "src/Black/Room.h"
_ROOM = "class Room\n{{\npublic:\n{}    static int Count;\n}};\n"
_ADDRESS = "// BW1W120 0x00c4f1a0\n"
BARE = {
    "variable": "int Count;\n",
    "static with a value": "static int Count = 5;\n",
    "pointer": "char* Name = 0;\n",
    "table": "static int Table[] = { 1, 2 };\n",
    "const float, which has a place": "static const float Step = 0.5f;\n",
    "const table": "const int Table[2] = { 1, 2 };\n",
    "second variable below one address": _ADDRESS + "int Count;\nint Other;\n",
    "variable in a namespace": "namespace\n{\nint Count;\n}\n",
    "extern with a value": "extern int Count = 3;\n",
    "global by its whole name": "int ::Count = 0;\n",
    "table of functions": "int (*Table[2])(int) = { 0, 0 };\n",
    "function pointer by its whole name": "int (*::Hook)(int) = 0;\n",
    "table below an enumeration": "enum Kind\n{\n    One = 0,\n};\nstatic Kind Kinds[2] = { One, One };\n",
    "variable of an enumeration without a name": "enum\n{\n    One = 1,\n} Kind;\n",
    "variable of an enum class": "enum class Kind { X = 0 } g_var = Kind::X;\n",
    "variable of an enum struct with a type": "enum  struct Kind : int\n{\n    X = 0\n} g_var;\n",
    "variable of a struct defined with it": "struct Pair { int x; } g_pair = { 1 };\n",
    "table of a struct defined with it": "static struct Pair\n{\n    int x;\n} s_table[] = { { 1 }, { 2 } };\n",
    "pointer to a class defined with it": "class Pair : public Base\n{\n    int x;\n} *g_pair = 0;\n",
    "variable of a union defined with it": "union Pair { int x; float y; } g_pair;\n",
    "variable of a struct without a name, with functions": "struct { int (*Get)(int); int Set() { return 1; } } g_pair;\n",
    "variable of a struct whose member has an address": "struct Pair\n{\n    " + _ADDRESS + "    int Get();\n} g_pair;\n",
    "global of a type of a class, with its name": "Foo::Info Info = { 0 };\n",
    "variable in a namespace with a name": "namespace Game\n{\nint Count;\n}\n",
    "template of a function type": "Box<int (*)(int)> Hook;\n",
    "global of a type of a class, by the word struct": "struct Foo::Info Info = { 0 };\n",
    "table of a type of a class, by the word struct": "static const struct Foo::Info Infos[2] = { { 0 }, { 1 } };\n",
    "variable of an aligned struct defined with it": "struct __declspec(align(16)) Pair { int x; } g_pair = { 1 };\n",
} | {f"in parentheses: {text}": text + "\n" for text in (
    "static int (g_paren) = 5;", "static const float (g_float) = 1.0f;", "int (g_uninit);", "int ((g_var)) = 1;",
    "int (g_table)[2] = { 1, 2 };", "int (::Count) = 0;", "unsigned long (g_long);", "uint32_t (g_word);",
    "Box<int> (g_box);", "static Foo (g_foo);", "struct Foo (g_foo) = { 0 };", "Foo (g_foo) = Foo::One;", "int (g_a), (g_b);",
    "void* (*g_paren_ptr) = 0;", "int (*(g_ptr)) = 0;", "int (*g_ptrs[2]) = { 0, 0 };", "int (Room::*g_offset) = 0;",
    "static EXPORT(float) (*Rows)[4] = 0;",
    "void* (*(g_fn))(int) = 0;", "int ((*g_fn)(int)) = 0;", "int (*(g_fns[2]))(int) = { 0, 0 };", "int (*(*(g_fn))(int))(int) = 0;",
)} | {f"pointer to a function with {word}": f"long ({word}* g_hook)(void*) = 0;\n" for word in (
    "__thiscall", "WINAPIV", "APIENTRY", "PASCAL", "CDECL", "STDMETHODCALLTYPE", "AILCALLBACK",
)} | {f"pointer to a function that returns {name}": text for name, text in {
    "a pointer": "void* (*Hook)(int) = 0;\n",
    "a pointer to const": "const char* (*Hook)(int) = 0;\n",
    "a pointer, const": "char* const (*Hook)(int) = 0;\n",
    "a reference": "int& (*Hook)(int) = 0;\n",
    "a template": "Box<int> (*Hook)(int) = 0;\n",
    "a pointer, of a class": "void* (Room::*Hook)(int) = 0;\n",
    "a pointer, in a table": "static void* (*Hook[2])(int) = { 0, 0 };\n",
    "such a pointer": "int (*(*Hook)(int))(int) = 0;\n",
}.items()}
PLACED = {
    "variable with its address": _ADDRESS + "int Count;\n",
    "address with a colon": "// BW1W120: 0x00c4f1a0\nstatic const float Step = 0.5f;\n",
    "extern": "extern int Count;\n",
    "macro": "#define COUNT 5\n",
    "const int that the compiler folds": "static const int kCount = 5;\n",
    "types": "struct Pair;\nstruct Point\n{\n    int x;\n    int y;\n};\nenum Kind\n{\n    One,\n};\ntypedef int Id;\n",
    "function and its locals": "int Get(int k)\n{\n    int last = 0;\n    int next = k;\n    return last + next;\n}\n",
    "member that its header has the address of": "int Room::Count = 0;\n",
    "enumeration with values": "enum Kind\n{\n    One = 0,\n    Two = (1 << 2),\n};\nenum\n{\n    Three = 3\n};\n",
    "enum class with values": "enum class Kind : int { X = 0 };\nenum class Other;\nenum struct Third : int;\n",
    "types with values and functions": "struct Pair\n{\n    enum { One = 1 };\n    int Get() { return x; }\n    int x;\n};\ntypedef struct Two { int y; } Two, *PTwo;\n",
    "variable of a struct defined with it, with its address": _ADDRESS + "struct Pair\n{\n    int x;\n} g_pair = { 1 };\n",
    "variable of an enum class, with its address": _ADDRESS + "enum class Kind { X = 0 } g_var = Kind::X;\n",
    "pointer to a function that returns a pointer, with its address": _ADDRESS + "void* (*Hook)(int) = 0;\n",
    "function that returns a pointer to a function": "void* (*GetHook(int id))(int)\n{\n    return 0;\n}\nint (*Other(int id))(int);\n",
    "functions that take a pointer to a function": "void* Set(void* (*hook)(int));\nvoid Reset(void* (*hook)(int) = 0);\n",
    "aligned struct": "struct __declspec(align(16)) Aligned { int x; };\n",
    "aligned struct with a base": "struct __declspec(align(16)) __declspec(novtable) Aligned : public Pair { int x; };\n",
    "variable in parentheses, with its address": _ADDRESS + "static int (Count) = 5;\n",
    "pointer to an array after a type macro, with its address": _ADDRESS + "static EXPORT(float) (*Rows)[4] = 0;\n",
    "extern in parentheses": "extern int (Count);\n",
    "const int in parentheses, which the compiler folds": "static const int (kCount) = 5;\n",
    "functions with their names in parentheses": "int (Get)(int k);\nint (Max)(int a, int b)\n{\n    return a;\n}\nvoid* (*(GetHook)(int id))(int);\n",
    "constructors and a macro": "class Town\n{\n    Town(Foo);\n    static Foo Get(Bar);\n};\nTown::Town(Foo)\n{\n}\nDECLARE(Town);\nstaticInit(Town);\n",
    "enumeration with a guard": "enum Kind\n{\n    One = 0,\n#ifdef VERSION_BW1WCI\n    Two = 1,\n#endif\n};\n",
} | {f"member: {name}": text for name, text in {
    "function pointer": "int (*Room::Count)(int) = 0;\n",
    "table of function pointers": "int (*Room::Count[2])(Data& data) = {\n    Room::Get, Room::Set};\n",
    "table of two dimensions": "int (*Room::Count[2][3])(int) = { 0 };\n",
    "function pointer by its whole name": "int (*:: Room::Count)(int) = 0;\n",
    "function pointer by its whole name, closed up": "int (*::Room::Count)(int) = 0;\n",
    "pointer to a member function": "int (Room::*Room::Count[2])(int) = { 0 };\n",
    "spaces around the colons": "int Room :: Count = 0;\n",
    "by its whole name": "int ::Room::Count = 0;\n",
    "of a template": "int Room<Pair<int> >::Count = 0;\n",
    "in a namespace": "namespace Game\n{\nint Room::Count = 0;\n}\n",
    "of a type of its class": "Room::Kind Room::Count = Room::One;\n",
    "pointer to a function that returns a pointer": "void* (*Room::Count)(int) = 0;\n",
    "pointer to a function that returns a template": "Box<int> (*Room::Count)(int) = 0;\n",
    "pointer to a member function that returns a pointer": "void* (Room::*Room::Count)(int) = 0;\n",
    "pointer to a function, of a template": "int (*Room<Pair<int> >::Count)(int) = 0;\n",
    "of a struct defined with it": "struct Pair { int x; } Room::Count = { 1 };\n",
    "of an aligned struct defined with it": "struct __declspec(align(16)) Aligned { int x; } Room::Count;\n",
    "in parentheses": "int (Room::Count) = 0;\n",
    "pointer to a function, in parentheses": "int (*(Room::Count))(int) = 0;\n",
}.items()}


def variables(root: Path) -> Table:
    manifest = UnitManifest(frozenset({"black/room.cpp", "black/room.h"}))

    def passes(files: dict[str, str], before: dict[str, str] | None = None, policy: LintPolicy = _BW1) -> bool:
        return all(one.passed for one in lint_change(files, manifest, policy, before).values())

    member = "#include \"Room.h\"\nint Room::Count;\n"
    _write(root, {"src/Black/Globals.h": _ADDRESS + "extern int Count;\nextern int Bare;\n"})
    _write(root, {"src/Black/Other.h": "extern void F();\n" + _ADDRESS + "static int Local;\n"})
    placed = LintPolicy(extra_checks=(lint_bw1_data,), excuse=placed_in_headers(root))
    bare_header, placed_header = _ROOM.format(""), _ROOM.format("    " + _ADDRESS)
    members = {name: text for name, text in PLACED.items() if name.startswith("member: ")}
    faults = {f"no address: {name}": passes({_CPP: text}) for name, text in BARE.items()}
    faults |= {f"no address in the header neither: {name}": passes({
        _CPP: text, _HEADER: "namespace Game {\n" + bare_header + "}\n" if "namespace Game" in text else bare_header,
    }) for name, text in members.items()}
    faults["no address in the header neither: table of function pointers there"] = passes({
        _CPP: members["member: table of function pointers"],
        _HEADER: "class Room\n{\n    static int (*Count[2])(Data& data);\n};\n"})
    faults["no address in the header neither: function that returns a pointer there"] = passes({
        _CPP: "void* (*Room::Count)(int) = 0;\n", _HEADER: "class Room\n{\n    static void* (*Count)(int);\n};\n"})
    marked = "// BW1W120 00c4f1a0 BW1M119 inlined\n{} = 0;\n"
    hooks = {"a word": "int (*Hook)(int)", "a pointer": "void* (*Hook)(int)", "a template": "Box<int> (*Hook)(int)"}
    faults |= {f"`inlined` on a pointer to a function that returns {name}": "data_marked_inlined" not in {
        one.rule for one in lint_bw1_mac_null(marked.format(text), _CPP)} for name, text in hooks.items()}
    typed = Source(_CPP, "struct Foo::Info Info = { 0 };\nclass Pair : public ns::Base\n{\n};\n")
    rows = Source(_CPP, "static int (*Rows)[4] = 0;\nint (*(Rows))[4] = 0;\nconst int (*Room::Get())[4]\n{\n    return 0;\n}\n")
    named = Source(_CPP, PLACED["functions with their names in parentheses"] + PLACED["constructors and a macro"])
    faults |= {
        "type of a variable among the classes with a base": ("Foo",) in typed.bases or ("Foo:",) in typed.bases,
        "word of a type taken for a function": any(d.name == "int" for d in rows.decls),
        "enum class among the classes with a base": bool(Source(_CPP, "enum class Kind : int { X = 0 };\n").bases),
        "address of a member taken for that of the variable": bool(
            Source(_CPP, BARE["variable of a struct whose member has an address"]).decls[-1].comments),
        "no address, in the header neither": passes({_CPP: member, _HEADER: _ROOM.format("")}),
        "no address, and the header's extern has none": passes({_CPP: "int Bare;\n"}, policy=placed),
        "static in a header beside an extern prototype": passes({_CPP: "static int Local = 1;\n"}, policy=placed),
        "static in a header beside a global definition": passes({_CPP: "int Local = 1;\n"}, policy=placed),
        "static definition beside a header extern": passes({_CPP: "static int Count = 1;\n"}, policy=placed),
        "address taken away": passes({_CPP: "int Count;\n"}, {_CPP: _ADDRESS + "int Count;\n"}),
        "variable added below old ones": passes({_CPP: "int Count;\nint Other;\n"}, {_CPP: "int Count;\n"}),
    }
    controls = {name: passes({_CPP: text}) for name, text in PLACED.items()}
    controls |= {f"address in the wave's header: {name}": passes({_CPP: text, _HEADER: placed_header}) for name, text in members.items()}
    controls |= {f"note for review: {name}": bool(lint_bw1_data(text, _CPP)) for name, text in members.items()}
    controls |= {
        "address in the wave's header": passes({_CPP: member, _HEADER: _ROOM.format("    " + _ADDRESS)}),
        "static definition with its own address": passes({_CPP: _ADDRESS + "static int Count = 1;\n"}, policy=placed),
        "address at the header's extern": passes({_CPP: "int Count;\n"}, policy=placed),
        "old variable in a changed file": passes({_CPP: "int Count;\n" + _NONE}, {_CPP: "int Count;\n"}),
        "class with a base in a namespace": {name: [base for _, base in found] for name, found in typed.bases.items()} == {
            ("Pair",): ["ns::Base"]},
        "pointer to a table, which is not read, and a function that returns one": [str(d) for d in rows.decls] == ["Room::Get()"],
        "functions with their names in parentheses, by name": [(d.kind, d.name) for d in named.decls] == [
            ("function", name) for name in ("Get", "Max", "GetHook", "__ct", "Get", "__ct")],
        "header": passes({_HEADER: "extern int Count;\nconst int kCount = 5;\n"}),
    }
    return faults, controls


def run_bw1_gate_plants() -> PlantReport:
    faults, controls = mac_check()
    with short_temp_dir("dp-plants:bw1-gates") as root:
        gate_repository(root)
        parts = [minmax(root), form(root)]
        faults["change in the checkout's files"] = _git(root, "status", "--porcelain").splitlines() != [
            "D src/Black/Gone.cpp", " M src/Black/New.cpp"]
    with short_temp_dir("dp-plants:bw1-build") as root:
        parts.append(build_tables(root))
    parts.append(rank4_tables())
    with short_temp_dir("dp-plants:bw1-modules") as root:
        parts.extend((compile_tables(root), list_tables(root), label_tables()))
    parts += relink_tables()
    parts += lint_tables()
    with short_temp_dir("dp-plants:bw1-data") as root:
        parts.append(variables(root))
    for own_faults, own_controls in parts:
        faults, controls = faults | own_faults, controls | own_controls
    return judge_plants(faults, controls)
