"""Planted faults about the address behind a variable, for `dp.py verify --plant`.

The program is a loop over `_Infos` that stops at its end, where the next variable starts. Each
fault is a reference that a list of symbols does not prove, or a list that proves nothing. The
lists are read as `--symbols` and `--project` read them.
"""
from __future__ import annotations

import base64
import json
import struct
from collections.abc import Callable
from pathlib import Path
from typing import NamedTuple

from core.onboard_symbols import SYMBOLS_SCHEMA
from core.schema import RelocSite, SliceRecord
from core.stamp import short_temp_dir
from matching.fast_verify import VerifyReport, verify_slice
from matching.linked_target import LinkedTarget
from matching.verify_inputs import parse_symbols, project_inputs
from symbols.function_starts import flat_image

_X86, _PPC = "x86_32", "ppc_32_be"
_DIR32 = "IMAGE_REL_I386_DIR32"
CODE_VA, INFOS, SIZE = 0x401000, 0xD9D678, 0x2EE0
END = INFOS + SIZE
COPIES = 46  # of `_PI_OVER_2`: each file that includes its header has one
_REAL = {"target_const_bytes_b64": base64.b64encode(struct.pack("<f", 1.0)).decode("ascii")}
_OTHER = {"target_const_bytes_b64": base64.b64encode(struct.pack("<f", 2.0)).decode("ascii")}


class Ref(NamedTuple):
    name: str
    addend: int = 0
    storage: str = "bss"
    content: dict[str, str] = {}
    kind: str = _DIR32


START, STOP, NEXT = Ref("_Infos"), Ref("_Infos", SIZE), Ref("_Neighbor")


def _row(name: str, va: int, size: int, kind: str = "object", section: str = ".data") -> str:
    return f"{name} = {section}:0x{va:08X}; // type:{kind} size:0x{size:X}\n"


_FUNCTION = _row("_f", CODE_VA, 17, "function", ".text")
_INFOS = _FUNCTION + _row("_Infos", INFOS, SIZE)
LIST = _INFOS + _row("_Neighbor", END, 4) + _row("_Next", END + 4, 4)
MANY = _INFOS + "".join(_row("_PI_OVER_2", END + 0x40 * i, 4) for i in range(COPIES))


def x86_loop(*refs: Ref) -> SliceRecord:
    """mov esi, first; next: add esi, 10h; cmp esi, second; jb next; ret"""
    code = bytes.fromhex("be00000000 83c610 81fe00000000 72f5 c3")
    sites = [
        RelocSite(at, ref.kind, ref.storage, ref.name, ref.addend, **ref.content)
        for at, ref in zip((1, 10), refs)
    ]
    return _record(_X86, code, sites)


def ppc_loop(*refs: Ref) -> SliceRecord:
    """lis/addi r3, first; lis/addi r4, second; blr"""
    code = struct.pack(">5I", 0x3C600000, 0x38630000, 0x3C800000, 0x38840000, 0x4E800020)
    sites = [
        RelocSite(at + half, kind, ref.storage, ref.name, ref.addend)
        for at, ref in zip((2, 10), refs)
        for half, kind in ((0, "R_PPC_ADDR16_HA"), (4, "R_PPC_ADDR16_LO"))
    ]
    return _record(_PPC, code, sites)


def _record(arch: str, code: bytes, sites: list[RelocSite]) -> SliceRecord:
    encoded = base64.b64encode(code).decode("ascii")
    return SliceRecord("plant", "plant", arch, "_f", 0, len(code), ".text", encoded, tuple(sites))


def _objects(
    target: Ref, compiled: Ref, symbols: str | None = LIST, first: tuple[Ref, Ref] = (START, START),
    loop: Callable[..., SliceRecord] = x86_loop,
) -> VerifyReport:  # fmt: skip
    """A split object against a compiled one. Both refer to `first` before."""
    known = parse_symbols(symbols.encode(), "plant").known if symbols else None
    return verify_slice(loop(first[0], target), loop(first[1], compiled), known_symbols=known)


def _linked(stop: int, compiled: Ref = STOP, symbols: str = MANY) -> VerifyReport:
    """A linked program whose loop ends at the address `stop`."""
    code = struct.pack("<BI3sHIHB", 0xBE, INFOS, b"\x83\xc6\x10", 0xFE81, stop, 0xF572, 0xC3)
    table = parse_symbols(symbols.encode(), "plant")
    target = LinkedTarget(flat_image(code, CODE_VA, _X86, "plant"), table.addresses)
    unit = x86_loop(START, compiled)
    return verify_slice(target.slice_for(unit, size=table.size_of("_f")), unit)


def _wrong_references() -> dict[str, tuple[str, VerifyReport, str]]:
    """{name: (architecture, report, what the report has to say)}."""
    small = LIST + _row("_Small", END - 0x5000, 0x10) + _row("_kNeighbor", END, 4)
    small += _row("_kInside", INFOS + 0x10, 4)
    unsized = _INFOS + _row("_Neighbor", END, 0) + _row("_Alias", END, 0)
    ambiguous = f"ambiguous target symbol ({COPIES} addresses); verify against the linked binary"
    pi, wrong = Ref("_PI_OVER_2"), "refers to"
    twice = LIST + _row("_Infos", INFOS + 0x10000, SIZE)
    code = Ref("_Neighbor", 0, "function"), Ref("_Infos", SIZE, "function")
    counted = "IMAGE_REL_I386_SECREL"
    x86 = {
        "name of 46 addresses": (_objects(pi, STOP, MANY), ambiguous),
        "compiled name of two addresses": (_objects(NEXT, STOP, twice), "ambiguous compiled symbol"),
        "0x5000 behind another variable": (_objects(NEXT, Ref("_Small", 0x5000), small), wrong),
        "target 0x5000 behind another": (_objects(Ref("_Small", 0x5000), NEXT, small), wrong),
        "variable of unknown size": (
            _objects(NEXT, STOP, LIST.replace(f"size:0x{SIZE:X}", "size:0x0")), wrong,
        ),
        "two names of unknown size": (_objects(Ref("_Alias"), NEXT, unsized), wrong),
        "in front of a variable": (_objects(NEXT, Ref("_Next", -4)), wrong),
        "target in front of a variable": (_objects(Ref("_Next", -4), NEXT), wrong),
        "one element short": (_objects(NEXT, Ref("_Infos", SIZE - 4)), wrong),
        "the variable after the next": (_objects(Ref("_Next"), STOP), wrong),
        "no list of symbols": (_objects(NEXT, STOP, None), wrong),
        "name that the list lacks": (_objects(Ref("_Unlisted"), STOP), wrong),
        "variable for a constant": (_objects(Ref("_kNeighbor", 0, "const"), NEXT, small), wrong),
        "constant inside a variable": (
            _objects(Ref("_kInside", 0, "const"), Ref("_Infos", 0x10), small), wrong,
        ),
        "other content at one address": (
            _objects(Ref("_kNeighbor", 0, "const", _REAL), Ref("_Neighbor", 0, "const", _OTHER), small),
            wrong,
        ),
        "end of a function": (_objects(*code), wrong),
        "offset from a section": (
            _objects(NEXT._replace(kind=counted), STOP._replace(kind=counted)), wrong,
        ),
        "linked loop that ends later": (_linked(END + 4), wrong),
        "linked loop to another copy": (_linked(END + 0x40), wrong),
        "linked loop to the end of another": (_linked(END, Ref("_Small", 0x10), small), wrong),
    }  # fmt: skip
    ppc = {
        "name of 46 addresses, two halves": (_objects(pi, STOP, MANY, loop=ppc_loop), ambiguous),
        "one element short, two halves": (
            _objects(NEXT, Ref("_Infos", SIZE - 4), loop=ppc_loop), wrong,
        ),
    }  # fmt: skip
    return {
        name: (arch, *found)
        for arch, rows in ((_X86, x86), (_PPC, ppc))
        for name, found in rows.items()
    }


def _wrong_lists(root: Path) -> dict[str, tuple[Callable[[], object], str]]:
    """{name: (what reads the list, what the refusal has to say)}."""
    (root / "symbols.txt").write_text(LIST, encoding="utf-8")
    builds = [
        {"id": name, "role": "target", "format": "pe_coff", "arch": _X86,
         "binaries": [{"name": "game.exe", "path": "game.exe"}], "symbols_hint": "symbols.txt"}
        for name in ("V1", "V2")
    ]  # fmt: skip
    project = root / "project.json"
    project.write_text(json.dumps({
        "schema": "decompile-pipeline-project/1", "name": "made", "adapter": "made",
        "primary_build": "V1", "builds": builds,
    }), encoding="utf-8")  # fmt: skip
    names = [{"symbol_id": f"0x{INFOS:08X}", "name": "_Infos"}]
    content = {"V1": {"build": "V1", "names": names}, "V2": {"build": "V2", "names": names}}
    onboarded = json.dumps({"schema": SYMBOLS_SCHEMA, "builds": content}).encode()
    module = (_row("_Infos", 0, SIZE) + _row("_Small", SIZE + 8, 4)
              + _row("_Zero", SIZE, 4, section=".bss"))  # fmt: skip
    return {
        "build that is not there": (lambda: project_inputs(project, "V9"), "no build 'V9'"),
        "build that is not given": (lambda: project_inputs(project, None), "say which build"),
        "symbols.json of two builds": (
            lambda: parse_symbols(onboarded, "plant"), "holds several programs",
        ),
        "symbols.json without the build": (
            lambda: parse_symbols(onboarded, "plant", "V9"), "has no build 'V9'",
        ),
        "offsets in sections": (lambda: parse_symbols(module.encode(), "plant"), "gives offsets"),
    }  # fmt: skip


def _is_refused(action: Callable[[], object], text: str) -> bool:
    try:
        action()
    except ValueError as error:
        return text in str(error)
    return False


def past_end_faults() -> list[tuple[str, str, bool]]:
    """(architecture, name, whether it was rejected for the right reason) of each fault."""
    rows = [
        (arch, name, report.exact_bytes and not report.verified and report.match_ratio < 1
         and len(report.reloc_mismatches) == (2 if arch == _PPC else 1)
         and all(text in message for message in report.reloc_mismatches))
        for name, (arch, report, text) in _wrong_references().items()
    ]  # fmt: skip
    with short_temp_dir("past-end-plants") as root:
        lists = _wrong_lists(root)
        return rows + [(_X86, name, _is_refused(*given)) for name, given in lists.items()]


def _reads_project() -> bool:
    with short_temp_dir("past-end-plants") as root:
        _wrong_lists(root)
        _, table = project_inputs(root / "project.json", "V2", program=False)
        return [place[:2] for place in table.known["_Infos"]] == [(INFOS, SIZE)] and table.size_of("_f") == 17


def past_end_controls() -> dict[str, bool]:
    """Sound references, each with whether it was accepted."""
    inside = LIST + _row("_Inside", INFOS + 0x190, 4) + _row("_Alias", END, 4)
    edge = Ref("_Neighbor", 0, "const", _REAL)
    reports = {
        "linked end of a variable, name of 46 addresses": _linked(END),
        "end of a variable that is also used from its start": _objects(NEXT, STOP),
        "target that names the end": _objects(STOP, NEXT),
        "end first, then both names for themselves": _objects(NEXT, NEXT, first=(NEXT, STOP)),
        "start behind an end": _objects(START, START, first=(NEXT, STOP)),
        "end of a variable before a constant": _objects(edge, STOP),
        "place inside a variable": _objects(Ref("_Inside"), Ref("_Infos", 0x190), inside),
        "two names of one variable": _objects(Ref("_Alias"), NEXT, inside),
        "end of a variable in two halves": _objects(NEXT, STOP, loop=ppc_loop),
    }
    found = {name: report.verified for name, report in reports.items()}
    return found | {"list of a project's build": _reads_project()}
