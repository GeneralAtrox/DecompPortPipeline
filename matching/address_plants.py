"""Planted faults about one address for two names, for `dp.py verify --plant`: other sections of small
data, functions, storage, content, sizes and the end of the address space.

Each row is a target and a compiled reference, and the list of symbols that is said to prove them. The
rows of `BANK_FAULTS` are sections of a linked program that a register of small data does not reach.
"""
from __future__ import annotations

import base64
import struct
from typing import NamedTuple

from core.schema import RelocSite, SliceRecord
from formats.base import READ_ONLY_NAMES, BinaryImage, SectionView, SymbolDef
from formats.object_unit import ObjectUnit
from matching.fast_verify import VerifyReport, verify_slice
from matching.linked_target import LinkedTarget
from matching.verify_inputs import parse_symbols

X86, PPC = "x86_32", "ppc_32_be"
DIR32, SDA21 = "IMAGE_REL_I386_DIR32", "R_PPC_EMB_SDA21"
_AT, _CODE_AT = 0x500000, 0x401000


class Ref(NamedTuple):
    name: str
    addend: int = 0
    storage: str = "extern"
    content: bytes | None = None
    is_local: bool = False
    pointers: tuple[RelocSite, ...] = ()


class Case(NamedTuple):
    target: Ref
    compiled: Ref
    symbols: str
    arch: str = X86


def row(name: str, va: int, size: int, section: str = ".data", kind: str = "object") -> str:
    return f"{name} = {section}:0x{va:08X}; // type:{kind} size:0x{size:X}\n"


def _record(ref: Ref, arch: str) -> SliceRecord:
    """mov eax, reference; ret. Or addi r3, r0, reference; blr."""
    code = bytes.fromhex("b800000000c3" if arch == X86 else "386000004e800020")
    place, kind = (1, DIR32) if arch == X86 else (0, SDA21)
    encoded = None if ref.content is None else base64.b64encode(ref.content).decode("ascii")
    site = RelocSite(
        place, kind, ref.storage, ref.name, ref.addend, encoded, ref.pointers, is_local=ref.is_local
    )
    raw = base64.b64encode(code).decode("ascii")
    return SliceRecord("plant", "plant", arch, "_f", 0, len(code), ".text", raw, (site,))


def verified(case: Case) -> VerifyReport:
    known = parse_symbols(case.symbols.encode(), "plant").known
    ours, theirs = (_record(ref, case.arch) for ref in (case.target, case.compiled))
    return verify_slice(ours, theirs, known_symbols=known)


def _pair(section: str, other: str) -> str:
    return row("_A", _AT, 8, section) + row("_B", _AT + 8, 4, other)


def _same(section: str, size: int = 4, other: int = 4, kind: str = "object") -> str:
    return row("_A", _AT, size, section, kind) + row("_B", _AT, other, section, kind)


ONE, TWO = struct.pack("<f", 1.0), struct.pack("<f", 2.0)
_END, _NEXT, _A, _B = Ref("_A", 8), Ref("_B"), Ref("_A"), Ref("_B")
_FUNCTIONS = row("_g", _CODE_AT, 16, ".text", "function") + row("_h", _CODE_AT + 16, 16, ".text", "function")
_FOLDED = _same(".text", 16, 16, "function")
_STRUCT = row("_Big", _AT, 8, ".rdata") + row("_Part", _AT + 4, 4, ".rdata")
_OVER = row("_Low", 0, 4) + row("_High", 0xFFFFFFF0, 0x10) + row("_Over", 0xFFFFFFF8, 0x10)
_WIDE = row("_A", _AT, 8) + row("_Wide", _AT + 4, 8) + row("_Tail", _AT + 4, 4)


_CONSTANTS = row("_A", _AT, 8, ".rdata") + row("_B", _AT + 8, 8, ".rdata")
_POINTER = (RelocSite(0, DIR32, "extern", "_x"),)


def _const(name: str, content: bytes | None, addend: int = 0, **more: object) -> Ref:
    return Ref(name, addend, "const", content, **more)


def _splat(kind: str) -> str:
    """A `symbol_addrs.txt`, which names no sections: two of one kind, the second behind the first."""
    rows = (("_A", _AT, 8), ("_B", _AT + 8, 4))
    return "".join(f"{name} = 0x{va:08X}; // type:{kind} size:0x{size:X}\n" for name, va, size in rows)


_CODE_TYPES = ("func", "label", "code", "jtbl_label")
FAULTS = {
    "small data for small constants": Case(_NEXT, _END, _pair(".sdata", ".sdata2"), PPC),
    "small data for data that no register reaches": Case(_NEXT, _END, _pair(".sdata", ".data"), PPC),
    "small constants for data": Case(_B, _A, _same(".data"), PPC),
    "end of an `extern` function": Case(Ref("_h"), Ref("_g", 16), _FUNCTIONS),
    "place in an `extern` function": Case(Ref("_B", 4), Ref("_A", 4), _FOLDED),
    "two `extern` functions that the linker folded": Case(_B, _A, _FOLDED),
    "end of a function that only the list tells": Case(Ref("_h", 0, "data"), Ref("_g", 16, "data"), _FUNCTIONS),
    "object that is listed between functions": Case(_NEXT, _END, _pair(".text", ".text")),
    "constant for an `extern` variable": Case(_B, _const("_A", None), _same(".data")),
    "`extern` constant for a variable": Case(_B, Ref("_A", 0, "bss"), _same(".rdata")),
    "`extern` names in an unknown section": Case(_B, _A, _same(".pidata1")),
    "target of unknown storage": Case(Ref("_B", 0, "unclassified"), _A, _same(".data")),
    "end before unknown storage": Case(Ref("_B", 0, "unclassified"), _END, _pair(".data", ".data")),
    "end of a `static` variable": Case(_NEXT, Ref("_A", 8, "bss", None, True), _pair(".data", ".data")),
    "`static` of the target": Case(Ref("_B", 0, "data", None, True), _A, _same(".data")),
    "constant cut short": Case(_const("_B", ONE + TWO), _const("_A", ONE), _same(".rdata", 8, 8)),
    "constant without content": Case(_const("_B", ONE), _const("_A", b""), _same(".rdata")),
    "constant that differs before the place": Case(
        _const("_B", ONE + TWO, 4), _const("_A", TWO + TWO, 4), _same(".rdata", 8, 8)
    ),
    "member that differs": Case(_const("_Part", ONE), _const("_Big", ONE + TWO, 4), _STRUCT),
    "constant with a pointer": Case(
        _const("_B", bytes(4), pointers=(RelocSite(0, DIR32, "extern", "_x"),)),
        _const("_A", bytes(4)), _same(".rdata"),
    ),
    "end before a constant that is too short": Case(
        _const("_B", ONE), _END, row("_A", _AT, 8, ".rdata") + row("_B", _AT + 8, 8, ".rdata")
    ),
    "constant cut short for an `extern` one": Case(_B, _const("_A", ONE), _same(".rdata", 8, 8)),
    "target's constant cut short for an `extern` one": Case(_const("_B", ONE), _A, _same(".rdata", 8, 8)),
    "empty constant for an `extern` one": Case(_B, _const("_A", b""), _same(".rdata")),
    "constant with a pointer for an `extern` one": Case(
        _B, _const("_A", bytes(4), pointers=_POINTER), _same(".rdata")
    ),
    "member of a constant that is cut short": Case(Ref("_Part"), _const("_Big", ONE, 4), _STRUCT),
    "end before an object that was not expanded": Case(Ref("_B", 0, "unexpanded"), _END, _CONSTANTS),
    "end of an object that was not expanded": Case(_NEXT, Ref("_A", 8, "unexpanded"), _CONSTANTS),
    **{f"end of an `extern` {kind} without a section": Case(_NEXT, _END, _splat(kind)) for kind in _CODE_TYPES},
    "small variable for a large one": Case(_A, _B, _same(".data", 4, 64)),
    "end for the middle of another": Case(Ref("_Wide", 4), Ref("_A", 8), _WIDE),
    "end for the end of a member": Case(Ref("_Tail", 4), Ref("_A", 8), _WIDE),
    "variables that overlap in part": Case(Ref("_Wide"), Ref("_A", 4), _WIDE),
    "place behind the start of a member": Case(Ref("_Tail", 2), Ref("_A", 6), _WIDE),
    "end of the address space for its start": Case(Ref("_Low"), Ref("_High", 16), _OVER),
    "variable that leaves the address space": Case(Ref("_Low"), Ref("_Over", 8), _OVER),
}  # fmt: skip
CONTROLS = {
    "end of an `extern` variable": Case(_NEXT, _END, _pair(".data", ".data")),
    "end before a constant": Case(_const("_B", ONE), _END, _pair(".data", ".rdata")),
    "end in a section of another name": Case(_NEXT, _END, _pair(".pidata1", ".pidata1")),
    "`extern` for a zeroed variable": Case(_B, Ref("_A", 0, "bss"), _same(".data")),
    "constant for an `extern` constant": Case(_B, _const("_A", ONE), _same(".rdata")),
    "two names of one constant": Case(_const("_B", ONE + TWO, 4), _const("_A", ONE + TWO, 4), _same(".rdata", 8, 8)),
    "member with a name of its own": Case(_const("_Part", TWO), _const("_Big", ONE + TWO, 4), _STRUCT),
    "`extern` for a whole constant": Case(_const("_B", ONE), _A, _same(".rdata")),
    "`extern` member of a whole constant": Case(Ref("_Part"), _const("_Big", ONE + TWO, 4), _STRUCT),
    "end of a constant before a whole one": Case(_const("_B", ONE + TWO), _END, _CONSTANTS),
    **{f"end of a {kind} without a section": Case(_NEXT, _END, _splat(kind)) for kind in ("object", "u32")},
    "end of the last variable but one": Case(
        _NEXT, _END, row("_A", 0xFFFFFFF0, 8) + row("_B", 0xFFFFFFF8, 8)
    ),
}  # fmt: skip


class Bank(NamedTuple):
    """A variable of a linked program that `register` leads to, and what says which section it is in."""

    register: int
    section: str
    by: str  # "list" of sections, the "file" itself, or "nothing"
    name: str = "_A"  # what the compiled function calls it


_BANKS = {2: (".sdata2", ".sbss2"), 13: (".sdata", ".sbss")}
_BEYOND = {2: (".sdata", ".sbss", ".data", ".rodata"), 13: (".sdata2", ".sbss2", ".data", ".bss")}


_CALLED = {"": "_A", ", for a name that states the address": f"lbl_{_AT:08X}"}


def _banks(sections: dict[int, tuple[str, ...]]) -> dict[str, Bank]:
    return {
        f"r{register} for `{name}`, which the {by} names{told}": Bank(register, name, by, called)
        for register, names in sections.items() for name in names for by in ("list", "file")
        for told, called in _CALLED.items()
    }  # fmt: skip


BANK_FAULTS = _banks(_BEYOND)
BANK_CONTROLS = _banks(_BANKS) | {
    f"r{register} for {name} of a .dol without a list{told}": Bank(register, section, "nothing", called)
    for register in _BANKS for name, section in (("data", ".data5"), ("the one `.bss`", ".bss"))
    for told, called in _CALLED.items()
}


def _linked(bank: Bank) -> VerifyReport:
    """addi r3, register, 0; blr, and start-up code that sets both registers to the variable's address."""
    high, low = _AT >> 16, _AT & 0xFFFF
    start_up = (0x3C400000 | high, 0x38420000 | low, 0x3DA00000 | high, 0x39AD0000 | low)
    code = struct.pack(">6I", 0x38600000 | bank.register << 16, 0x4E800020, *start_up)
    is_bss, is_named = "bss" in bank.section, bank.by == "file"
    # A .dol names nothing but its `.bss`, which holds all the zeroed sections in one.
    name = bank.section if is_named or bank.by == "nothing" else ".bss" if is_bss else ".data5"
    sections = (
        SectionView(0, ".text", _CODE_AT, len(code), 0, code, executable=True),
        SectionView(1, name, _AT, 8, 0, b"" if is_bss else bytes(8), bss=is_bss,
                    readonly=is_named and name in READ_ONLY_NAMES, access_known=is_named or is_bss),
    )  # fmt: skip
    image = BinaryImage("elf" if is_named else "dol", PPC, "big", sections)
    listed = {bank.section: (_AT, 8)} if bank.by == "list" else None
    record = _record(Ref(bank.name), PPC)
    target = LinkedTarget(image, {"_f": _CODE_AT, "_A": _AT}, listed)
    return verify_slice(target.slice_for(record, size=record.size), record)


def _bss_unit() -> ObjectUnit:
    """mov eax, _Static; mov eax, _Public; ret, with both of them in `.bss`."""
    code = bytes.fromhex("b800000000b800000000c3")
    sections = (
        SectionView(1, ".text", 0, len(code), 0, code, executable=True),
        SectionView(2, ".bss", 0, 16, 0, b"", bss=True),
    )
    symbols = (
        SymbolDef("_f", ".text", 1, 0, 0, len(code), "external", True),
        SymbolDef("_Static", ".bss", 2, 0, 0, 8, "static"),
        SymbolDef("_Public", ".bss", 2, 8, 8, 8, "external"),
    )
    sites = tuple(RelocSite(at, DIR32, "extern", name) for at, name in ((1, "_Static"), (6, "_Public")))
    return ObjectUnit("coff", X86, "little", sections, symbols, {1: sites})


def initializer_slice(name: str, body: bytes, destination: str, addend: int = 0) -> SliceRecord:
    """A caller in a separate section. Only the assembler knows the initializer's branch."""
    code = bytes.fromhex("6800000000c3")
    end = len(body)
    sections = (
        SectionView(1, ".text", 0, len(code), 0, code, executable=True),
        SectionView(2, ".text", 0, end + 1, 0, body + b"\xc3", executable=True),
    )
    symbols = (
        SymbolDef("_f", ".text", 1, 0, 0, len(code), "external", True),
        SymbolDef(name, ".text", 2, 0, 0, end, "static", True),
        SymbolDef(destination, ".text", 2, end, end, 1, "external", True),
    )
    site = RelocSite(1, DIR32, "extern", name, addend)
    return ObjectUnit("coff", X86, "little", sections, symbols, {1: (site,)}).slice_symbol("_f")


def repeated_initializer(name: str, addend: int, body: bytes = b"\xc3") -> SliceRecord:
    """A pointer to a pair of references to the same local function."""
    code = bytes.fromhex("6800000000c3")
    sections = (
        SectionView(1, ".text", 0, len(code), 0, code, executable=True),
        SectionView(2, ".rdata", 0, 8, 0, bytes(8), readonly=True),
        SectionView(3, ".text", 0, len(body) + 1, 0, body + b"\xc3", executable=True),
    )
    symbols = (
        SymbolDef("_f", ".text", 1, 0, 0, len(code), "external", True),
        SymbolDef("_pair", ".rdata", 2, 0, 0, 8, "static"),
        SymbolDef(name, ".text", 3, 0, 0, len(body), "static", True),
        SymbolDef("_next", ".text", 3, len(body), len(body), 1, "external", True),
    )
    sites = {1: (RelocSite(1, DIR32, "extern", "_pair"),),
             2: (RelocSite(0, DIR32, "extern", name), RelocSite(4, DIR32, "extern", name, addend))}
    return ObjectUnit("coff", X86, "little", sections, symbols, sites).slice_symbol("_f")


def address_faults() -> list[tuple[str, str, bool]]:
    """(architecture, name, whether it was rejected as another reference) of each fault."""
    found = []
    reports = [(case.arch, name, verified(case)) for name, case in FAULTS.items()]
    reports += [(PPC, name, _linked(bank)) for name, bank in BANK_FAULTS.items()]
    for family in ("_$E", "$L"):
        for k in (-1, 1, 2):
            pair = [repeated_initializer(family + n, k) for n in ("1", "2")]
            reports.append((X86, f"{family} repeated with addend {k}", verify_slice(*pair)))
        for body, addend in (("c3", -1), ("c3", 1), ("eb00", 0), ("e800000000", 0),
                             ("e900000000", 0), ("0f8400000000", 0)):
            left = initializer_slice(family + "1", bytes.fromhex(body), "_good", addend)
            right = initializer_slice(family + "2", bytes.fromhex(body), "_wrong", addend)
            reports.append((X86, f"{family} {body} with addend {addend}", verify_slice(left, right)))
    for arch, name, report in reports:
        is_told = len(report.reloc_mismatches) == 1 and "refers to" in report.reloc_mismatches[0]
        found.append((arch, name, report.exact_bytes and not report.verified and is_told))
    is_static, _ = (site.is_local for site in _bss_unit().slice_symbol("_f").relocs)
    return [*found, (X86, "`static` variable in `.bss` taken for a public one", is_static)]


def address_controls() -> dict[str, bool]:
    _, is_static = (site.is_local for site in _bss_unit().slice_symbol("_f").relocs)
    found = {name: verified(case).verified for name, case in CONTROLS.items()}
    found |= {name: _linked(bank).verified for name, bank in BANK_CONTROLS.items()}
    for family in ("_$E", "$L"):
        pair = [initializer_slice(family + n, b"\xeb\x00", "_good") for n in ("1", "2")]
        found[f"{family} same branch destination"] = verify_slice(*pair).verified
        pair = [repeated_initializer(family + n, 0) for n in ("1", "2")]
        found[f"{family} repeated initializer"] = verify_slice(*pair).verified
    return found | {"public variable in `.bss`": not is_static}
