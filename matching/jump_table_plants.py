"""Jump tables that the real CodeWarrior makes, linked here into a small image as a game has them, and
arrays that only look like one, for gate 4 of `dp.py verify --plant`. Nothing is planted where no
`mwcceppc.exe` is installed.

Each compiler writes these tables to `.data`. For `.rodata` the same object has that section under
the other name, which is what some projects' linkers and splitters make of it.
"""
from __future__ import annotations

import dataclasses
import struct
from collections.abc import Callable, Iterator, Mapping, Sequence
from functools import lru_cache
from typing import NamedTuple

from core.schema import SliceRecord
from formats import BinaryImage, ObjectUnit
from formats.base import SectionView, SymbolDef
from matching.linked_target import LinkedTarget

CODE, CALLEE, DATA = 0x80004000, 0x80005000, 0x80200000
HIGH_DATA = 0xFFFF8000  # the sum of two halves that an instruction loads goes past 32 bits here
TABLE = DATA + 0x40
NAME = f"jumptable_{TABLE:08X}"
_DATA_SIZE = 0x200
Words = list[int]


class Pair(NamedTuple):
    name: str
    target: SliceRecord
    compiled: SliceRecord


def _cases(labels: Sequence[int], call: str = "return g({});") -> str:
    return " ".join(f"case {n}: {call.format(3 * i + 5)}" for i, n in enumerate(labels))


_HEAD = "extern int g(int); extern int use(void*); typedef int (*F)(int);\n"
_ORDER = (0, 1, 2, 3, 4, 5, 6, 7)
_SWAPPED = (0, 2, 1, 3, 4, 5, 6, 7)  # the same code, as only the table says which case is which
_SWITCH = "int f(int a) {{ switch (a) {{ {} }} return 0; }}\n"
_PLACES = "{ " + ", ".join(f"(char*)f + {4 * n}" for n in range(1, 5)) + " }"  # inside of `f` itself
SWITCH, OTHER_ORDER = (_HEAD + _SWITCH.format(_cases(one)) for one in (_ORDER, _SWAPPED))
TWO = _HEAD + "int f(int a) {{ int r = 0; switch (a) {{ {} }} switch (r) {{ {} }} return r; }}\n".format(
    _cases(_ORDER, "r = g({}); break;"), _cases(_SWAPPED, "r += g({}); break;")
)
# Not one is a jump table. In writable data each of them may have other values by the time of its use.
ARRAYS = {
    "numbers": "int f(int a) { int t[4] = { 1, 2, 3, 4 }; return use(t) + a; }\n",
    "pointers to other functions": "int f(int a) { F t[4] = { g, g, g, g }; return use(t) + a; }\n",
    "pointers to the function": "int f(int a) { F t[4] = { f, f, f, f }; return use(t) + a; }\n",
    "places in the function": f"int f(int a) {{ char* t[4] = {_PLACES}; return use(t) + a; }}\n",
    "places in the function, beside a `switch`": (
        f"int f(int a) {{ char* t[4] = {_PLACES}; switch (a) {{ {_cases(_ORDER)} }} return use(t); }}\n"
    ),
    "places in the function, of which one is called": (
        f"int f(int a) {{ char* t[4] = {_PLACES}; use(t); return ((F)t[a])(a); }}\n"
    ),
    "a `static` array of numbers": "int f(int a) { static int t[4] = { 1, 2, 3, 4 }; return t[a]++; }\n",
    "a `static` array of functions": (
        "int f(int a) { static F t[4] = { g, g, g, g }; return use(t) + t[a](a); }\n"
    ),
    "a `static` array of places": (
        f"int f(int a) {{ static char* t[4] = {_PLACES}; return use(t) + a; }}\n"
    ),
}


def compilers() -> list[str]:
    from matching.doctor.doctor_fixtures import MWCC_ROOT, MWCC_VERSIONS

    return [v for v in MWCC_VERSIONS if any(MWCC_ROOT.glob(f"compilers-*/GC/{v}/mwcceppc.exe"))]


@lru_cache(maxsize=None)
def _compiled(version: str, source: str) -> ObjectUnit:
    from matching.doctor.doctor_fixtures import MWCC_FLAGS, MWCC_ROOT
    from matching.multi_ver import Toolchain
    from matching.variant_compile import CompilerBackend

    path = sorted(MWCC_ROOT.glob(f"compilers-*/GC/{version}/mwcceppc.exe"))[-1]
    return CompilerBackend(Toolchain((path,)), MWCC_FLAGS).compile_one(source)


def _function(version: str, source: str, section: str) -> SliceRecord:
    """`f` as compiled, with what it refers to in the section of that name."""
    from matching.doctor.permuter_batch import symbol_of

    unit = _compiled(version, source)
    sections = tuple(
        dataclasses.replace(one, name=section, readonly=section == ".rodata")
        if one.name in (".data", ".rodata") else one
        for one in unit.sections
    )  # fmt: skip
    unit = dataclasses.replace(unit, sections=sections)
    return unit.slice_symbol(symbol_of(unit, "f"))


def _objects(record: SliceRecord) -> dict[str, Words]:
    """What the function refers to in data, as a linker writes it."""
    found = {}
    for site in record.relocs:
        if site.target_const_bytes:
            words = list(struct.unpack(f">{len(site.target_const_bytes) // 4}I", site.target_const_bytes))
            for entry in site.target_relocs:
                is_own = entry.target_kind == "self"
                words[entry.offset // 4] = CODE + entry.addend if is_own else CALLEE
            found.setdefault(site.target_name, words)
    return found


def _linked(
    record: SliceRecord, section: str, change: Callable[[Words], Words] = list, *,
    after: Words | None = None, before: Words | None = None, shift: int = 0, high: int = 0,
    symbols: Mapping[str, int] | None = None, size: int = 0, has_sections: bool = True,
    order: Callable[[list[int]], list[int]] = list, data_at: int = DATA,
    sized: Sequence[tuple[str, int, int]] = (),
) -> SliceRecord:  # fmt: skip
    """The function in the image. Its objects stand from TABLE on, the first after its `change`,
    with other words `before` and `after` them. The code refers to them at `shift` from there, in
    another `order`, and with `high` added to each upper half. `sized` are symbols that the image
    itself has: name, address, size. One for the function is where its size is taken from."""
    table = data_at + TABLE - DATA
    objects = _objects(record)
    words, starts = [], []
    for number, one in enumerate(objects.values()):
        starts.append(table + 4 * len(words))
        words += one if number else change(one)
    place_of = dict(zip(objects, order(starts)))
    data = bytearray(_DATA_SIZE)
    words = [*(before or []), *words, *(after or [])]
    first = TABLE - DATA - 4 * len(before or [])
    data[first : first + 4 * len(words)] = struct.pack(f">{len(words)}I", *words)
    code = bytearray(record.raw_bytes)
    for site in record.relocs:
        if site.kind == "R_PPC_REL24":
            code[site.offset : site.offset + 4] = struct.pack(
                ">I", 0x48000001 | CALLEE - CODE - site.offset & 0x3FFFFFC
            )
            continue
        address = place_of[site.target_name] + site.addend + shift
        is_high = site.kind == "R_PPC_ADDR16_HA"
        half = (address + 0x8000 >> 16) + high if is_high else address
        code[site.offset : site.offset + 2] = struct.pack(">H", half & 0xFFFF)
    name, is_sized = f"jumptable_{table:08X}", any(one[0] == record.symbol_id for one in sized)
    known = tuple(
        SymbolDef(one, None, int(va >= data_at), 0, va, length, "static")
        for one, va, length in (*sized, *([(name, table, size)] if size else []))
    )
    image = BinaryImage("dol", record.arch, "big", (
        SectionView(0, "text0", CODE, len(code), 0, bytes(code), executable=True, access_known=False),
        SectionView(1, "data0", data_at, _DATA_SIZE, 0, bytes(data), access_known=False),
    ), symbols=known)  # fmt: skip
    names = {name: table} if symbols is None else symbols
    called = {s.target_name: CALLEE for s in record.relocs if s.kind == "R_PPC_REL24"}
    sections = {section: (data_at, _DATA_SIZE)} if has_sections else None
    target = LinkedTarget(image, {record.symbol_id: CODE, **called, **names}, sections)
    return target.slice_for(record, va=CODE, size=None if is_sized else record.size)


def _with_entry(record: SliceRecord, **changes: object) -> SliceRecord:
    """The function as if its compiler had written another fourth entry into the table."""
    relocs = []
    for site in record.relocs:
        entries = list(site.target_relocs)
        if entries:
            entries[3] = dataclasses.replace(entries[3], **changes)
        relocs.append(dataclasses.replace(site, target_relocs=tuple(entries)))
    return dataclasses.replace(record, relocs=tuple(relocs))


def _each_own(here: int, elsewhere: int) -> list[tuple[str, int, int]]:
    """The `@14` of two files, which are of these sizes."""
    return [("@14", TABLE, here), ("@14", TABLE + 0x100, elsewhere)]


def _put(at: int, value: int) -> Callable[[Words], Words]:
    return lambda words: [value if n == at else word for n, word in enumerate(words)]


def table_faults() -> Iterator[Pair]:
    for version in compilers():
        for section in (".data", ".rodata"):
            good = _function(version, SWITCH, section)
            (words,) = _objects(good).values()
            size, inside = 4 * len(words), CODE + 0x10
            other = _function(version, OTHER_ORDER, section)
            two = _function(version, TWO, section)
            faults = {
                "two cases exchanged in the source": (_linked(good, section), other),
                "two entries exchanged": _linked(good, section, lambda w: [w[1], w[0], *w[2:]]),
                "one entry an instruction further": _linked(good, section, _put(2, words[2] + 4)),
                "an entry in another function": _linked(good, section, _put(3, CALLEE)),
                "an entry behind the function": _linked(good, section, _put(3, CODE + good.size)),
                "an entry before the function": _linked(good, section, _put(3, CODE - 4)),
                "an entry between two instructions": _linked(good, section, _put(3, words[3] + 2)),
                "the last entry is missing": _linked(good, section, _put(-1 % len(words), 0)),
                "the last entry is that of the next table": _linked(
                    good, section, symbols={NAME: TABLE, "jumptable_next": TABLE + size - 4}
                ),
                "one more entry behind": _linked(good, section, after=[inside]),
                "one more entry before": _linked(good, section, before=[inside], symbols={
                    f"jumptable_{TABLE - 4:08X}": TABLE - 4
                }),
                "a longer symbol": _linked(good, section, after=[7], size=size + 4),
                "a shorter symbol": _linked(good, section, size=size - 4),
                "a longer table with a name that another file's has": _linked(
                    good, section, after=[7], symbols={}, sized=_each_own(size + 4, size)
                ),
                "a longer table where a symbol without a size is too": _linked(
                    good, section, after=[7], symbols={},
                    sized=[("first", TABLE, 0), ("@14", TABLE, size + 4), ("last", TABLE, 0)],
                ),
                **{f"a part of {what}": _linked(good, section, symbols={}, sized=one, data_at=place)
                   for what, place, one in (
                    ("a longer object with a name", DATA, [("g_blob", TABLE - 16, size + 32)]),
                    ("one that ends inside", DATA, [("@13", TABLE - 16, 20)]),
                    ("one that ends with it", DATA, [("@13", TABLE - 16, size + 16)]),
                    ("one at the end of the address space", HIGH_DATA, [
                        ("g_blob", HIGH_DATA + 0x30, size + 32)
                    ]),
                )},
                "one more entry behind, at the end of the address space": _linked(
                    good, section, after=[inside], data_at=HIGH_DATA
                ),
                "a longer symbol, at the end of the address space": _linked(
                    good, section, after=[inside], size=size + 4, data_at=HIGH_DATA
                ),
                "the second entry for the start": _linked(good, section, shift=4),
                "the word before for the start": _linked(good, section, shift=-4),
                "another upper half": _linked(good, section, high=1),
                "each table for the other": (_linked(two, section, order=lambda a: a[::-1]), two),
                "one table for both": (_linked(two, section, order=lambda a: a[:1] * 2), two),
            }  # fmt: skip
            if section == ".data":
                faults["a variable that has a name"] = _linked(good, section, symbols={"g_table": TABLE})
                for what, change in {
                    "another function": {"target_kind": "extern", "target_name": "g__Fi", "addend": 0},
                    "the function's end": {"addend": good.size},
                    "the middle of an instruction": {"addend": 0x12},
                }.items():
                    record = _with_entry(good, **change)
                    faults[f"both tables lead to {what}"] = _linked(record, section), record
                for what, source in ARRAYS.items():
                    record = _function(version, _HEAD + source, section)
                    faults[f"no jump table: {what}"] = _linked(record, section), record
            for name, found in faults.items():
                target, compiled = found if isinstance(found, tuple) else (found, good)
                yield Pair(f"GC {version} {section}: {name}", target, compiled)


def sound_tables() -> Iterator[Pair]:
    for version in compilers():
        for section in (".data", ".rodata"):
            good, two = (_function(version, source, section) for source in (SWITCH, TWO))
            for name, target, compiled in (
                ("a `switch`", _linked(good, section), good),
                ("a table without a symbol", _linked(good, section, symbols={}), good),
                ("a table of a known size", _linked(good, section, size=32), good),
                ("a table in no known section", _linked(good, section, has_sections=False), good),
                ("another function's table behind", _linked(good, section, after=[CALLEE + 8]), good),
                ("two tables side by side", _linked(two, section), two),
                ("a table with a name that a shorter one of another file has", _linked(
                    good, section, symbols={}, sized=_each_own(32, 16)
                ), good),
                ("a table behind another of the function, which ends there", _linked(
                    good, section, before=[CODE + 0x10], symbols={}, sized=[("@13", TABLE - 4, 4)]
                ), good),
                ("a table at the end of the address space", _linked(
                    good, section, size=32, data_at=HIGH_DATA
                ), good),
                ("a function with a name that a shorter one of another file has", _linked(
                    good, section, sized=[(good.symbol_id, CODE, good.size), (good.symbol_id, CALLEE, 8)]
                ), good),
            ):
                yield Pair(f"GC {version} {section}: {name}", target, compiled)
