"""Planted faults in what `dp.py verify` is given, for `dp.py verify --plant`: lists that count from
sections, damaged lists, sizes, and the programs of a project. Every file is made here."""
from __future__ import annotations

import base64
import dataclasses
import json
import struct
from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path

from core.codec import SchemaError
from core.onboard.onboard import DREAMCAST_BASE
from core.onboard.symbols import SYMBOLS_SCHEMA
from core.schema import RelocSite, SliceRecord
from core.stamp import short_temp_dir
from formats.base import BinaryImage, SectionView, SymbolDef
from matching.address_plants import PPC, X86, row
from matching.fast_verify import verify_object_against_target, verify_slice
from matching.linked_target import LinkedTarget
from matching.reloc_compare import _is_bare_section, is_real_name
from matching.sh.fixtures import Content, Reloc, write_elf
from matching.verify_inputs import SymbolTable, load_inputs, load_target, parse_symbols, read_symbols
from symbols.function_starts import find_starts

_DC, _DOL_CODE = DREAMCAST_BASE, 0x80004000
_DOL_DATA = _DOL_CODE + 0x100
_WORK = _DC + 0x40
_BLANKS = ("", "   ")
_SPACED = ("vtable for Foo", "typeinfo name for Foo", "?f@?A0x1 b@@YAXXZ", "`anonymous namespace'::f")
_NOT_JSON = {
    "in UTF-16 with its mark": "{}".encode("utf-16"),
    "that starts with no UTF-8": b"\xff{}",
    "that is empty": b"",
    "of blanks": b"   ",
    "that is a list": b"[]",
    "that is null": b"null",
    "that is a number": b"123",
    "that is a text": b'"_a"',
}
Checks = dict[str, Callable[[], bool]]


def _refuses(
    text: str, action: Callable[[], object], error_type: type[ValueError] = ValueError
) -> Callable[[], bool]:
    """Whether it ends as a ValueError that says so, which `dp.py verify` turns into exit code 2."""

    def check() -> bool:
        try:
            action()
        except ValueError as error:
            return text in str(error) and isinstance(error, error_type)
        return False

    return check


def _done(check: Callable[[], bool]) -> bool:
    try:
        return check()
    except Exception:  # noqa: BLE001: a crash is neither the refusal nor the answer that was asked for
        return False


# --- lists of symbols -------------------------------------------------------------------------


def _mwcc(sections: Mapping[str, list[tuple[int, int, str, str]]]) -> bytes:
    lines = []
    for section, symbols in sections.items():
        lines += [f"{section} section layout", "  Starting        Virtual", "  address  Size   address"]
        lines += [f"  00000000 {size:06x} {va:08x}  4 {name} \t{unit}" for va, size, name, unit in symbols]
    return "\n".join(lines).encode()


def _parses(text: str | bytes) -> Callable[[], object]:
    return lambda: parse_symbols(text if isinstance(text, bytes) else text.encode(), "plant")


def _json(content: object, schema: str = SYMBOLS_SCHEMA) -> bytes:
    return json.dumps({"schema": schema, "builds": content}).encode()


def _list_faults() -> Checks:
    zeros = "".join(row(name, 0, 4, name) for name in (".bss", ".rodata", ".init"))
    module = {".text": [(0, 0x40, "f", "a.o")], ".data": [(0, 4, "x", "a.o")]}
    crossing = row("_a", 0x500000, 0x20, ".rdata") + row("_b", 0x500010, 4)
    below = row("_f", 0, 0x40, ".text", "function") + row("_g", 0x80, 0x40, ".text", "function")
    good = {"symbol_id": "0x00500000", "name": "_a"}
    damaged = {
        "builds that are a list": ([good], "no object of builds"),
        "build that is a list": ({"V1": [good]}, "no object of builds"),
        "names that are missing": ({"V1": {"build": "V1"}}, "`names` is no list"),
        "names that are an object": ({"V1": {"build": "V1", "names": good}}, "`names` is no list"),
        "name that is a text": ({"V1": {"build": "V1", "names": ["_a"]}}, "no name at an address"),
        "name that is a number": ({"V1": {"names": [{**good, "name": 7}]}}, "no name at an address"),
        "name that is a list": ({"V1": {"names": [{**good, "name": ["_a"]}]}}, "no name at an address"),
        "name that is empty": ({"V1": {"names": [{**good, "name": ""}]}}, "no name at an address"),
        "name of blanks": ({"V1": {"names": [good, {**good, "name": "   "}]}}, "no name at an address"),
        "address that is a number": ({"V1": {"names": [{**good, "symbol_id": 5}]}}, "no name at an address"),
        "address that is no number": ({"V1": {"names": [{**good, "symbol_id": "0xZZ"}]}}, "no name at an address"),
    }  # fmt: skip
    return {
        "one symbol at 0 in each section": _refuses("gives offsets", _parses(zeros)),
        "map of a module": _refuses("gives offsets", _parses(_mwcc(module))),
        "section inside one that starts at 0": _refuses("gives offsets", _parses(below + row("_a", 0x60, 4))),
        "variable inside one of another section": _refuses("gives offsets", _parses(crossing)),
        **{
            name: _refuses("plant: damaged symbols.json: ", _parses(data), SchemaError)
            for name, data in {
                "names nested without end": b'{"a":' + b"[" * 200_000,
                "symbols.json that ends early": _json({"V1": {"names": [good]}})[:-9],
                "symbols.json with more behind it": _json({}) + b"}",
                "symbols.json that is not UTF-8": _json({"V1": {}}).replace(b"V1", b"V\xff"),
                "symbols.json in UTF-16": _json({}).decode().encode("utf-16-le"),
                "symbols.json with a key twice": b'{"schema": 1, "schema": 1}',
                "symbols.json with a number that is none": b'{"schema": NaN}',
            }.items()
        },
        **{
            name: _refuses(text, _parses(_json(content)), SchemaError)
            for name, (content, text) in damaged.items()
        },
        "empty name taken for a real one": lambda: not any(map(is_real_name, _BLANKS)),
        "empty name taken for a section": lambda: not any(map(_is_bare_section, _BLANKS)),
        "two references without a name": lambda: not _nameless_match(),
    }


def _list_controls() -> Checks:
    behind = row("_f", 0x401000, 0x10, ".text", "function") + row("_a", 0x500000, 4, ".rdata")
    behind += row("$T267", 0x500010, 4, ".text") + row("_b", 0x500020, 4, ".rdata")
    anchors = _mwcc({
        ".sdata": [(0x80200000, 8, "a", "a.o"), (0x80208000, 0, "_SDA_BASE_", "linker")],
        ".sbss": [(0x80200008, 0x9000, "b", "a.o")],
    })  # fmt: skip
    listed = row("_SDA_BASE_", 0x80208000, 0, ".sdata") + row("a", 0x80200000, 8, ".sdata")
    listed += row("b", 0x80200008, 0x9000, ".sbss")
    onboarded = _json({"V1": {"build": "V1", "names": [{"symbol_id": "0x00500000", "name": "_a"}]}})
    return {
        "code that lies between constants": lambda: "$T267" in _parses(behind)().known,
        "map with the linker's `_SDA_BASE_`": lambda: "b" in _parses(anchors)().known,
        "list with `_SDA_BASE_`": lambda: "b" in _parses(listed)().known,
        "sizes of names, or of what is there": lambda: _sizes_are_found(),
        "names with a space": lambda: all(map(is_real_name, _SPACED)) and _keeps(_SPACED),
        "section's name alone": lambda: _is_bare_section(".data") and not _is_bare_section(".data+0x4"),
        "size of what has no name": lambda: _has_nameless_size(),
        "symbols.json with a byte-order mark": lambda: "_a" in _parses(b"\xef\xbb\xbf" + onboarded)().known,
    }


def _keeps(names: tuple[str, ...]) -> bool:
    rows = [{"symbol_id": f"0x{0x500000 + i:08X}", "name": name} for i, name in enumerate(names)]
    table = parse_symbols(_json({"V1": {"build": "V1", "names": rows}}), "symbols.json")
    return table.addresses == {name: {0x500000 + i} for i, name in enumerate(names)}


def _nameless_match() -> bool:
    """Whether two functions match that refer to something of which nothing is known."""
    record = _loads_constant("")
    sites = tuple(
        dataclasses.replace(site, target_kind="extern", target_const_bytes_b64=None) for site in record.relocs
    )
    record = dataclasses.replace(record, relocs=sites)
    return verify_slice(record, record).verified


def _nameless() -> SymbolTable:
    """What debug information says of a constant that it does not name."""
    return SymbolTable.of((name, _DOL_DATA, 4, "data", ".rodata") for name in _BLANKS)


def _has_nameless_size() -> bool:
    table = _nameless()
    return not table.addresses and table.size_of("_mine", _DOL_DATA) == 4 and ".rodata" in table.sections


def _sizes_are_found() -> bool:
    text = row("_f", 0x401000, 0x10, ".text", "function") + row("_g", 0x401010, 0x20, ".text", "function")
    table = _parses(text)()
    found = [table.size_of(*one) for one in (("_f",), ("_mine", 0x401010), ("_f", 0x401010), ("_mine",))]
    return found == [0x10, 0x20, 0x20, None]


# --- files -------------------------------------------------------------------------------------


def _dol(code: bytes, data: bytes) -> bytes:
    """One section of code and one of data. The file does not say whether the data is read-only."""
    offsets, addresses, sizes = [0] * 18, [0] * 18, [0] * 18
    offsets[0], addresses[0], sizes[0] = 0x100, _DOL_CODE, len(code)
    offsets[7], addresses[7], sizes[7] = 0x100 + len(code), _DOL_DATA, len(data)
    fields = [*offsets, *addresses, *sizes, 0, 0, _DOL_CODE]
    return struct.pack(">57I", *fields).ljust(0x100, b"\0") + code + data


def _loads_constant(name: str = "@5") -> SliceRecord:
    """lis r3, 1.0@ha; lfs f1, 1.0@l(r3); blr"""
    code, one = struct.pack(">3I", 0x3C600000, 0xC0230000, 0x4E800020), struct.pack(">f", 1.0)
    sites = tuple(
        RelocSite(at, kind, "const", name, 0, base64.b64encode(one).decode("ascii"))
        for at, kind in ((2, "R_PPC_ADDR16_HA"), (6, "R_PPC_ADDR16_LO"))
    )
    raw = base64.b64encode(code).decode("ascii")
    return SliceRecord("plant", "plant", PPC, "mine", 0, len(code), ".text", raw, sites)


# mov.l @(1,pc),r1; rts; nop; nop; .long work
_SH4 = struct.pack("<4HI", 0xD101, 0x000B, 0x0009, 0x0009, 0)
_SH4_LIST = row("f", _DC, len(_SH4), ".text", "function") + row("work", _WORK, 4)


def _project(root: Path, arch: str, programs: tuple[str, ...], hint: str | None) -> str:
    build = {
        "id": "V1", "role": "target", "format": "flat", "arch": arch,
        "binaries": [{"name": name, "path": name} for name in programs],
    }  # fmt: skip
    path = root / f"{arch}-{'-'.join(programs)}-{Path(hint or '').stem}.json"
    path.write_text(json.dumps({
        "schema": "decompile-pipeline-project/1", "name": "made", "adapter": "made", "primary_build": "V1",
        "builds": [build | ({"symbols_hint": hint} if hint else {})],
    }), encoding="utf-8")  # fmt: skip
    return str(path)


class _Files:
    """A project whose one build is a flat Dreamcast program, and a .dol."""

    def __init__(self, root: Path) -> None:
        self.root = root
        program = bytearray(0x80)
        program[: len(_SH4)] = _SH4[:8] + struct.pack("<I", _WORK)
        for name, work in (("a.bin", _WORK), ("b.bin", _WORK + 8)):
            struct.pack_into("<I", program, 8, work)
            (root / name).write_bytes(program)
        self.compiled = str(root / "f.o")
        content = Content(_SH4, {"f": 0}, (Reloc(8, "work"),))
        Path(self.compiled).write_bytes(write_elf(content, "<"))
        code = struct.pack(">3I", 0x3C608000, 0xC0230000 | _DOL_DATA & 0xFFFF, 0x4E800020)
        for name, value in (("one.dol", 1.0), ("two.dol", 2.0)):
            (root / name).write_bytes(_dol(code, struct.pack(">2f", value, 3.0)))
        listed = row("f", _DOL_CODE, 12, ".text", "function") + row("other", _DOL_DATA, 4, ".rodata")
        (root / "dol.txt").write_text(listed, encoding="utf-8")
        (root / "good.txt").write_text(_SH4_LIST, encoding="utf-8")
        (root / "damaged.txt").write_text(_SH4_LIST + "_x = .data:0xZZ;\n", encoding="utf-8")
        (root / "damaged.pdb").write_bytes(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0" + bytes(64))
        # Its `.bss` has addresses here, as in a linked file.
        debug = Content(_SH4, {}, statics={"Work": (_WORK, 4), "Far": (0x100, 4)})
        (root / "debug.elf").write_bytes(write_elf(debug, "<"))
        names = {"f": _DC, "work": _WORK}
        places = {"V1": _WORK, "V2": _WORK + 8, "V1/a.bin": _WORK, "V1/b.bin": _WORK + 8}
        both = {
            key: {"build": key[:2], "names": [
                {"symbol_id": f"0x{va:08X}", "name": name} for name, va in (names | {"work": work}).items()
            ]} for key, work in places.items()
        }  # fmt: skip
        for name, keys in (("builds.json", ("V1", "V2")), ("programs.json", ("V1/a.bin", "V1/b.bin"))):
            (root / name).write_bytes(_json({key: both[key] for key in keys}))
        (root / "second.json").write_bytes(_json({"V1/b.bin": both["V1/b.bin"]}))
        dols = {key.replace("a.bin", "one.dol").replace("b.bin", "two.dol"): both[key] for key in places if "/" in key}
        (root / "dols.json").write_bytes(_json(dols))
        onboarded = root / ".work" / "onboard"
        onboarded.mkdir(parents=True)
        (onboarded / "symbols.json").write_bytes((root / "programs.json").read_bytes())

    def file(self, name: str) -> str:
        return str(self.root / name)

    def loads_constant(self, program: str, name: str = "@5", **given: int) -> tuple[bool, str]:
        """A function that has another name in the .dol, given by its address alone."""
        found = load_inputs(
            self.file(program), self.compiled, "mine", symbols=self.file("dol.txt"), va=_DOL_CODE, **given
        )
        record = _loads_constant(name)
        # The size once from the list, and once from the prepared target.
        sizes = (found.size, None)
        reports = [verify_slice(found.target.slice_for(record, va=_DOL_CODE, size=n), record) for n in sizes]
        return all(one.verified for one in reports), " ".join(reports[0].reloc_mismatches)

    def loads_nameless(self, program: str) -> tuple[bool, str, set[str]]:
        """The same with a constant that has a place, but no name, in the list and in the program."""
        blanks = tuple(SymbolDef(name, ".data", 1, 0, _DOL_DATA, 4, "static") for name in _BLANKS)
        image, table = load_target(self.file(program)), _nameless()
        image = dataclasses.replace(image, symbols=(*image.symbols, *blanks))
        given = table.addresses | dict.fromkeys(_BLANKS, _DOL_DATA)
        target, record = LinkedTarget(image, given, table.sections, sizes=table.sizes), _loads_constant()
        found = target.slice_for(record, va=_DOL_CODE, size=record.size)
        report = verify_slice(found, record)
        names = {site.target_name for site in found.relocs}
        return report.verified, " ".join(report.reloc_mismatches), names

    def reads(self, data: bytes) -> object:
        path = self.root / "symbols.json"
        path.write_bytes(data)
        return read_symbols(path)

    def verifies(self, **given: str | int | None) -> bool:
        wanted = {"target": None, "build": "V1", "size": len(_SH4), **given}
        target, size = wanted.pop("target"), wanted["size"]
        found = load_inputs(target, self.compiled, "f", **wanted)
        return verify_object_against_target(found.target, found.compiled, "f", size=size).verified

    def names_of(self, program: str) -> set[int]:
        """Where the list has `work`, for a program that is given beside its project."""
        project = self.hint("good.txt", "one.dol", "two.dol")
        found = load_inputs(
            self.file(program), self.compiled, "f", project=project, build="V1", symbols=self.file("dols.json")
        )
        return set(found.target._vas_of["work"])

    def hint(self, name: str | None, *programs: str, arch: str = "sh4") -> str:
        return _project(self.root, arch, programs or ("a.bin",), name)


def _file_faults(files: _Files) -> Checks:
    one, both = files.hint("good.txt"), files.hint("good.txt", "a.bin", "b.bin")
    size = lambda n: lambda: files.verifies(project=one, size=n)  # noqa: E731
    says = "symbols.json: damaged symbols.json: "
    return {
        **{
            f"symbols.json {name}, {how}": _refuses(says, partial(action, data), SchemaError)
            for name, data in _NOT_JSON.items()
            for how, action in (("read", files.reads), ("parsed", partial(parse_symbols, source="symbols.json")))
        },
        "constant without a name that differs in a .dol": lambda: (
            "constant differs" in files.loads_nameless("two.dol")[1]
        ),
        "size of 0": _refuses("at least one byte", size(0)),
        "size below 0": _refuses("at least one byte", size(-4)),
        "constant that differs in a .dol": lambda: "constant differs" in files.loads_constant("two.dol")[1],
        "damaged list of the project": _refuses(
            "not a symbol", lambda: files.verifies(project=files.hint("damaged.txt"))
        ),
        "damaged PDB of the project": _refuses(
            "damaged.pdb", lambda: files.verifies(project=files.hint("damaged.pdb"))
        ),
        "PDB without its program": _refuses("damaged.pdb", lambda: load_inputs(
            files.file("a.bin"), files.compiled, "f", symbols=files.file("damaged.pdb"))),
        "names of the first program for the second": lambda: files.names_of("two.dol") != files.names_of("one.dol"),
        "list that only has the other program": _refuses("no build 'V1/a.bin'", lambda: files.verifies(
            project=both, symbols=files.file("second.json"))),
        "flat program of another processor": _refuses("only sh4", lambda: files.verifies(
            project=files.hint("good.txt", arch=X86))),
    }  # fmt: skip


def _section(code: bytes) -> SectionView:
    return SectionView(1, "image", _DC, len(code), 0, code, executable=True)


def _file_controls(files: _Files) -> Checks:
    one, both = files.hint("good.txt"), files.hint("good.txt", "a.bin", "b.bin")
    code, at = _SH4 + struct.pack("<5H", 0x2FE6, 0x4F22, 0, 0x000B, 0x0009), _DC + len(_SH4)
    return {
        "constant of a .dol in a listed `.rodata`": lambda: files.loads_constant("one.dol")[0],
        "constant without a name": lambda: (
            files.loads_nameless("one.dol") == (True, "", {f"0x{_DOL_DATA:08X}"})
        ),
        "Dreamcast program of a project": lambda: files.verifies(project=one, size=None),
        "Dreamcast program, `sh4_le`": lambda: files.verifies(
            project=files.hint("good.txt", arch="sh4_le"), size=None),
        "functions of a Dreamcast program": lambda: all(
            at in find_starts(BinaryImage("flat", arch, "little", (_section(code),))) for arch in ("sh4", "sh4_le")
        ),
        "list of several builds for a project": lambda: files.verifies(
            project=one, symbols=files.file("builds.json")),
        "list of several programs for a project": lambda: files.verifies(
            project=both, symbols=files.file("programs.json")),
        "given program that is the second of its build": lambda: files.names_of("two.dol") == {_WORK + 8},
        "second program of a build": lambda: files.verifies(project=both, build="V1/b.bin"),
        "debug information of a project's program": lambda: _has_debug_sizes(files),
    }  # fmt: skip


def _has_debug_sizes(files: _Files) -> bool:
    """Only what lies in the program, with its size."""
    found = load_inputs(None, files.compiled, "f", project=files.hint("debug.elf"), build="V1")
    return found.target._sizes_at.get(_WORK) == {("_Work", 4)} and "_Far" not in found.target._vas_of


# --- both together -----------------------------------------------------------------------------


def input_faults() -> list[tuple[str, str, bool]]:
    with short_temp_dir("verify-input-plants") as root:
        checks = _list_faults() | _file_faults(_Files(root))
        return [(PPC if ".dol" in name else X86, name, _done(check)) for name, check in checks.items()]


def input_controls() -> dict[str, bool]:
    with short_temp_dir("verify-input-plants") as root:
        checks = _list_controls() | _file_controls(_Files(root))
        return {name: _done(check) for name, check in checks.items()}
