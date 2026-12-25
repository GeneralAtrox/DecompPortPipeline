"""Wrong functions of which a proof takes the elements of a row for longer or shorter than they are: a union whose members
disagree, pointers to members, which have the size that their class makes, and variables of one name. Beside them right
functions with the same types, also as variables of a function. Records of types that are cut short tell nothing.

The programs are linked as those of `msvc_loose_plants`. Nothing runs them.
"""
from __future__ import annotations

import struct
from pathlib import Path

from formats.base import SectionView
from formats.object_unit import ObjectUnit
from projects.msvc_alias_plants import Cases, joined
from projects.msvc_lost_plants import DECLARED, HELPERS, Case, cases_beside
from projects.msvc_types import RowTypes


def _of(name: str, what: str, body: str, far: str) -> dict[str, Case]:
    return {name: Case(what, f"?{name}@@YIHHH@Z", f"int {name}(int v, int w)", f"{name}(1, 2)", body, far)}


def _same(name: str, what: str, far: str, most: int, local: str = "") -> dict[str, Case]:
    """An index that is the same as some low bits."""
    return _of(name, what, f"if (v != (w & {most})) return w; {local}w += long_one(w); return @ + w;", far)


# --- the variables ---------------------------------------------------------------------------------

_TYPES = (
    "struct Spot { int x, y; };\nstruct Duo { int v, k; };\nstruct Left { int a; };\nstruct Right { int b; };\nstruct One { int a; int f(int); };\n"
    "struct Multi : Left, Right { int f(int); };\nstruct Virt : virtual Left { int f(int); };\n"
    "struct Late : One { virtual int g(int); };\nstruct Unseen;\ntemplate<class T> struct Box { T v; int k; };\n"
    "typedef int (One::*OneFn)(int);\ntypedef int (Multi::*MultiFn)(int);\ntypedef int (Virt::*VirtFn)(int);\n"
    "typedef int (Late::*LateFn)(int);\ntypedef int (Unseen::*UnseenFn)(int);\ntypedef int Virt::*VirtAt;\n"
    "union Both { Spot s[8]; int x[16]; };\nunion Same { Spot s[8]; Duo b[8]; };\ntypedef struct { int n; MultiFn f; } Held;\n"
)
# {variable: (its type, how many elements it has where it is right, and where it is cut)}
_ROWS = {
    "one_fn": ("OneFn", 16, 8), "multi_fn": ("MultiFn", 16, 8), "virt_fn": ("VirtFn", 16, 8), "late_fn": ("LateFn", 16, 8),
    "virt_at": ("VirtAt", 16, 8), "held_fn": ("Held", 16, 8),
}  # fmt: skip


def _users(number: int, first: str, later: str) -> str:
    """Two functions that tell where a variable is."""
    return (f"int fill_{number}(int v) {{ {first} = v; {later} = v; return v * {number + 3}; }}\n"
            f"int fold_{number}(int v) {{ return {first} * 3 + {later} * {number + 5} + v; }}\n")  # fmt: skip


def _at(name: str, at: int) -> str:
    return f"*(int*)&{name}[{at}]"


_SHAPED = _TYPES + "".join((
    "static Both g_both;\n", _users(10, "g_both.x[0]", "g_both.x[12]"),
    "static Same g_same;\n", _users(11, "g_same.s[0].x", "g_same.s[6].y"),
    "namespace SA { static Spot same_s[8]; }\n", _users(12, "SA::same_s[0].x", "SA::same_s[6].y"),
    "namespace SB { static int same_s[16]; }\n", _users(13, "SB::same_s[0]", "SB::same_s[12]"),
    *(f"static {kind} {name}[{size}];\n{_users(number, _at(name, 0), _at(name, 12))}"
      for number, (name, (kind, size, _)) in enumerate(_ROWS.items())),
))  # fmt: skip
_CUT = (
    ("{ Spot s[8]; int x[16]; };", "{ Spot s[4]; int x[8]; };"),
    ("static Both g_both;", "static Both g_both;\nstatic Both z_both;"), ("g_both.x[12]", "z_both.x[4]"),
    ("static int same_s[16];", "static int same_s[8];\nstatic int z_same_s[8];"), ("SB::same_s[12]", "SB::z_same_s[4]"),
    *(change for name, (kind, size, less) in _ROWS.items() for change in (
        (f"static {kind} {name}[{size}];", f"static {kind} {name}[{less}];\nstatic {kind} z_{name}[{size - less}];"),
        (_at(name, 12), _at(f"z_{name}", 4)),
    )),
)  # fmt: skip


def _own(kind: str, size: int, name: str = "own_row", more: str = "") -> str:
    """A `static` variable of the function itself."""
    return f"static {kind} {name}[{size}]; *(int*)&{name}[w & 7] = v; {more}"


_WRONG = {
    **_same("type_union_twice", "twice an index in the longer row of a union", "g_both.x[v * 2]", 7),
    **_same("type_multi_twice", "the same of pointers to members of a class with two bases", "*(int*)&multi_fn[v * 2]", 7),
    **_same("type_virt_twice", "the same where a base is `virtual`", "*(int*)&virt_fn[v * 2]", 7),
    **_same("type_late_twice", "the same where only the class has virtuals", "*(int*)&late_fn[v * 2]", 7),
    **_same("type_data_twice", "the same of pointers to data", "*(int*)&virt_at[v * 2]", 7),
    **_same("type_one_twice", "the same of a class without bases", "*(int*)&one_fn[v * 2]", 7),
    **_same("type_held_twice", "the same of one in a class", "*(int*)&held_fn[v * 2].f", 7),
    **_same("type_space_twice", "twice an index in one of two variables of one name", "SB::same_s[v * 2]", 7),
    **_same("type_multi_half", "the same of a variable of the file", "((int*)multi_fn)[v]", 31),
}  # fmt: skip
# {fault: (type of the function's variable, what it is, where it is read, how many bits its index has)}. Each has a unit
# of its own: the linker puts what follows a variable that was cut elsewhere.
_WRONG_OWN = {
    "type_own_twice": ("MultiFn", "twice an index in pointers to members that a function has", "*(int*)&own_row[v * 2]", 7),
    "type_own_half": ("MultiFn", "an index to halves of pointers to members that a function has", "((int*)own_row)[v]", 31),
    "type_own_spot_twice": ("Spot", "twice an index in a row of a class that a function has", "own_tab[v * 2].y", 7),
    "type_own_data_twice": ("VirtAt", "the same of pointers to data", "*(int*)&own_row[v * 2]", 7),
}  # fmt: skip
_EVERY = (*range(len(_ROWS)), *range(10, 14))
_RIGHT = {
    # The linker only keeps what is called.
    **_of("right_type_users", "", "return @ + w;", " + ".join(f"fill_{one}(v) + fold_{one}(w)" for one in _EVERY)),
    **_same("right_type_multi", "", "*(int*)&multi_fn[v]", 31),
    **_same("right_type_virt", "", "*(int*)&virt_fn[v]", 31),
    **_same("right_type_late", "", "*(int*)&late_fn[v]", 31),
    **_same("right_type_one", "", "*(int*)&one_fn[v]", 31),
    **_same("right_type_data", "", "*(int*)&virt_at[v]", 31),
    **_same("right_type_held", "", "*(int*)&held_fn[v].f", 31),
    **_same("right_type_same", "", "g_same.b[v].k", 15),
    **_same("right_type_space", "", "SA::same_s[v].y", 15),
    **_same("right_type_other_space", "", "SB::same_s[v]", 31),
    **_same("right_type_own_multi", "", "*(int*)&own_row[v]", 15, _own("MultiFn", 8)),
    **_same("right_type_own_spot", "", "own_row[v].y", 15, _own("Spot", 8)),
    **_same("right_type_own_box", "", "own_row[v].k", 15, _own("Box<int>", 8)),
    **_same("right_type_own_unnamed", "", "own_row[v].q", 15, _own("struct { int p, q; }", 8)),
    **_same("right_type_own_twice", "", "own_row[v].y + other", 15,
            _own("Spot", 8, more="int other; { static short own_row[8]; own_row[w & 7]++; other = own_row[1]; } ")),
}  # fmt: skip


# --- records that are cut short ---------------------------------------------------------------------

_INT = 0x74


def _unit(types: bytes, symbols: bytes) -> ObjectUnit:
    sections = tuple(
        SectionView(index, name, 0, len(data), 0, data, False, True, False)
        for index, (name, data) in enumerate(((".debug$T", types), (".debug$S", symbols)), 1)
    )  # fmt: skip
    return ObjectUnit("coff", "x86_32", "little", sections, (), {})


def _record(leaf: int, body: bytes, length: int | None = None) -> bytes:
    return struct.pack("<HH", len(body) + 2 if length is None else length, leaf) + body


def _variable(name: bytes, type_index: int, length: int | None = None) -> bytes:
    return _record(0x1008, struct.pack("<IIHB", type_index, 0, 0, len(name)) + name, length)


_HEAD = struct.pack("<I", 2)
_ARRAY = struct.pack("<IIH", _INT, _INT, 32) + b"\0"  # `int[8]`
_WHOLE_TYPES, _WHOLE_NAMES = _HEAD + _record(0x1003, _ARRAY), _HEAD + _variable(b"foo", 0x1000)
_CLASS = struct.pack("<HHIIIH", 1, 0, 0x1000, 0, 0, 8) + b"\x01S"
_DAMAGED = {
    "a variable's record that ends in its type": (_WHOLE_TYPES, _HEAD + struct.pack("<HH", 20, 0x1007) + b"\x74\x00"),
    "a class's record that ends in its first field": (
        _HEAD + struct.pack("<HH", 24, 0x1005) + b"\x01\x02\x03", _WHOLE_NAMES),
    "an array's record that ends behind its element": (
        _HEAD + struct.pack("<HHI", 14, 0x1003, _INT), _WHOLE_NAMES),
    "an array's record that is no longer than its element": (_HEAD + _record(0x1003, _ARRAY[:4]), _WHOLE_NAMES),
    "an array's record without its size": (_HEAD + _record(0x1003, _ARRAY[:8]), _WHOLE_NAMES),
    "an array's record without its name": (_HEAD + _record(0x1003, _ARRAY[:10]), _WHOLE_NAMES),
    "an array that is no whole number of elements": (
        _HEAD + _record(0x1003, struct.pack("<IIH", _INT, _INT, 30) + b"\0"), _WHOLE_NAMES),
    "a variable's name out of the next record": (
        _WHOLE_TYPES, _HEAD + struct.pack("<HHI", 6, 0x1008, _INT) + struct.pack("<HH", 12, 1) + b"\x03fooabcdefg"),
    "a variable's name that is longer than its record": (
        _WHOLE_TYPES, _HEAD + _record(0x1008, struct.pack("<IIHB", 0x1000, 0, 0, 9) + b"foo") + _record(1, b"abcdefg")),
    "a record of no length": (_HEAD + _record(0x1003, _ARRAY, 0), _WHOLE_NAMES),
    "a record of types behind a damaged one": (_WHOLE_TYPES + struct.pack("<HH", 24, 0x1005) + b"\1", _WHOLE_NAMES),
}  # fmt: skip


def _steps(types: bytes, symbols: bytes) -> frozenset[int] | None:
    """What the records tell of `foo`, or None if they can't be read without an error."""
    try:
        return RowTypes(_unit(types, symbols)).steps("_foo", 0)
    except Exception:  # noqa: BLE001 - any error at all is the fault that is looked for
        return None


def _record_cases() -> tuple[Cases, Cases]:
    faults = {f"{what} tells of a row": _steps(*held) != frozenset() for what, held in _DAMAGED.items()}
    types = _HEAD + _record(0x1005, _CLASS) + _record(0x1003, struct.pack("<IIH", 0x1000, _INT, 64) + b"\0")
    names = _HEAD + _variable(b"foo", 0x1001)
    faults["records that are cut anywhere give an error"] = any(
        _steps(*held) is None for held in (*((types[:end], names) for end in range(len(types))),
                                           *((types, names[:end]) for end in range(len(names))))
    )  # fmt: skip
    return faults, {"the records of a row that is whole": _steps(_WHOLE_TYPES, _WHOLE_NAMES) == {4}}


def _own_cases(root: Path) -> list[tuple[Cases, Cases]]:
    found = []
    for name, (kind, what, far, most) in _WRONG_OWN.items():
        row = "own_tab" if "own_tab" in far else "own_row"  # what it is called tells the compiler where to put it
        found.append(cases_beside(
            root / name, HELPERS, DECLARED + _TYPES, _same(name, what, far, most, _own(kind, 16, row)), {},
            cut=((f"static {kind} {row}[16];", f"static {kind} {row}[8];"),),
        ))  # fmt: skip
    return found


def type_cases(root: Path) -> tuple[Cases, Cases]:
    """(faults that were taken, right answers that were taken)"""
    return joined([
        cases_beside(root / "shaped", HELPERS, DECLARED + _SHAPED, _WRONG, _RIGHT, cut=_CUT), *_own_cases(root),
        _record_cases(),
    ])  # fmt: skip
