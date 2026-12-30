"""Planted faults: known wrong answers that the verifier must reject (`dp.py verify --plant`).

Each fault has to be rejected for its own reason, and a separately built correct answer has to
pass, so a verifier that rejects everything does not pass this test either.
"""
from __future__ import annotations

import base64
import dataclasses
import itertools
import struct
from typing import Callable, Iterator, NamedTuple

from arch import get_adapter
from core.schema import RelocSite, SliceRecord
from matching.alignment import MismatchClass
from matching.doctor.evidence import Evidence
from matching.fast_verify import VerifyReport, verify_slice
from matching.jump_flow_plants import flow_faults, sound_flows
from matching.jump_table_plants import compilers, sound_tables, table_faults
from matching.address_plants import address_controls, address_faults
from matching.ppc.nintendo_plants import nintendo_controls, nintendo_faults
from matching.past_end_plants import past_end_controls, past_end_faults
from matching.verify_input_plants import input_controls, input_faults
from matching.win64_plants import win64_controls, win64_faults
from matching.win32.win32_plants import win32_controls, win32_faults

ONE, ONE_AND_ONE_ULP = 0x3F800000, 0x3F800001
_X86, _PPC = "x86_32", "ppc_32_be"
GATES = {
    1: "changed bit outside the relocated fields",
    2: "wrong symbol or base register, same encoding",
    3: "float constant one ULP off",
    4: "wrong jump-table entry",
    5: "wrong stack-frame size",
}


class Fault(NamedTuple):
    gate: int
    arch: str
    name: str
    target: SliceRecord
    compiled: SliceRecord
    shown: Callable[[VerifyReport], bool]  # the report says what is wrong


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _record(arch: str, code: bytes, relocs: list[RelocSite]) -> SliceRecord:
    frame = get_adapter(arch).analyze_frame(code, relocs)
    return SliceRecord(
        build_id="plant", binary_id="plant", arch=arch, symbol_id="f", va=0,
        size=len(code),
        section=".text",
        raw_bytes_b64=_b64(code),
        relocs=tuple(relocs),
        frame_bytes=frame.stack_size,
        saved_regs=frame.saved_regs,
    )


def _table(kind: str, cases: tuple[int, ...]) -> dict:
    """A jump table: zeroed entries, each with a relocation to a place in the function."""
    entries = tuple(RelocSite(4 * i, kind, "self", "f", case) for i, case in enumerate(cases))
    return {"target_const_bytes_b64": _b64(bytes(4 * len(cases))), "target_relocs": entries}


def x86_sample(
    real: int = ONE,
    real_name: str = "__real@4@3fff8000000000000000",
    table: str = "$L100",
    cases: tuple[int, ...] = (16, 21),
    callee: str = "_callee",
    data: str = "_counter",
    frame: int = 0x24,
    pcrel: str = "IMAGE_REL_I386_REL32",
    real_kind: str = "const",
    **callee_facts: str | bool,
) -> SliceRecord:
    """sub esp, 24h; fld [real]; jmp [eax*4+table]; call callee; inc [counter]; add esp, 24h; ret"""
    code = bytes.fromhex(
        f"83ec{frame:02x} d90500000000 ff248500000000 e800000000 ff0500000000 83c4{frame:02x} c3"
    )
    absolute = "IMAGE_REL_I386_DIR32"
    constant = _b64(struct.pack("<I", real))
    relocs = [
        RelocSite(5, absolute, real_kind, real_name, 0, constant),
        RelocSite(12, absolute, "const", table, 0, **_table(absolute, cases)),
        RelocSite(17, pcrel, "extern", callee, **callee_facts),
        RelocSite(23, absolute, "extern", data),
    ]
    return _record(_X86, code, relocs)


def _two_constants(first: str, second: str) -> SliceRecord:
    """fld [first]; fld [second]; ret, where both hold 1.0."""
    one = _b64(struct.pack("<I", ONE))
    absolute, names = "IMAGE_REL_I386_DIR32", {2: first, 8: second}
    relocs = [RelocSite(at, absolute, "const", name, 0, one) for at, name in names.items()]
    return _record(_X86, bytes.fromhex("d90500000000 d90500000000 c3"), relocs)


def _own_slot(place: int = 0, **facts: bool) -> tuple[SliceRecord, SliceRecord]:
    """push [slot]; ret, in a scalar destructor. The slot of its class's table leads to itself: the
    object asks for the vector destructor there, whose default is the scalar one."""
    scalar, vector = "??_GThing@@UAEPAXI@Z", "??_EThing@@UAEPAXI@Z"
    code, kind = bytes.fromhex("ff3500000000 c3"), "IMAGE_REL_I386_DIR32"
    linked = RelocSite(0, kind, "self", scalar, place, **facts)
    asked = RelocSite(0, kind, "extern", vector, 0, weak_default=scalar)
    return tuple(
        _record(_X86, code, [RelocSite(2, kind, "const", "??_7Thing@@6B@", 0, _b64(bytes(4)), (one,))])
        for one in (linked, asked)
    )


def ppc_sample(
    real: int = ONE,
    real_name: str = "@12",
    table: str = "@20",
    cases: tuple[int, ...] = (24, 28),
    callee: str = "callee",
    high: str = "",
    low: str = "",
    frame: int = 0x30,
    register: int = 0,
) -> SliceRecord:
    """stwu; mflr; lfs f1, real@sda21; lis/addi r3, table; bl callee; addi r1; blr

    `register` is rA of the lfs: 0 as compiled, 2 as linked. `high` and `low` replace the table's
    name in one half of its address.
    """
    code = struct.pack(
        ">8I",
        *(0x94210000 | -frame & 0xFFFF, 0x7C0802A6, 0xC0200000 | register << 16, 0x3C600000),
        *(0x38630000, 0x48000001, 0x38210000 | frame, 0x4E800020),
    )
    content = _table("R_PPC_ADDR32", cases)
    constant = _b64(struct.pack(">I", real))
    relocs = [
        RelocSite(8, "R_PPC_EMB_SDA21", "const", real_name, 0, constant),
        RelocSite(14, "R_PPC_ADDR16_HA", "const", high or table, 0, **content),
        RelocSite(18, "R_PPC_ADDR16_LO", "const", low or table, 0, **content),
        RelocSite(20, "R_PPC_REL24", "extern", callee),
    ]
    return _record(_PPC, code, relocs)


def _bit_flips(good: SliceRecord, target: SliceRecord) -> Iterator[Fault]:
    """Every bit that the linker does not write, one at a time."""
    adapter = get_adapter(good.arch)
    kept = bytearray(adapter.mask_relocs(b"\xff" * good.size, good.relocs))
    for site in good.relocs:
        if site.kind == "R_PPC_EMB_SDA21":
            kept[(site.offset & ~3) + 1] &= 0xE0  # the base register: planted under gate 2
    for bit in range(8 * good.size):
        if kept[bit // 8] >> bit % 8 & 1:
            code = bytearray(good.raw_bytes)
            code[bit // 8] ^= 1 << bit % 8
            bad = dataclasses.replace(good, raw_bytes_b64=_b64(bytes(code)))
            name = f"byte {bit // 8:#x} bit {bit % 8}"
            yield Fault(1, good.arch, name, target, bad, lambda r: not r.exact_bytes)


def _wrong_reference(report: VerifyReport) -> bool:
    return not report.exact_relocs and bool(report.reloc_mismatches)


def _only_reference(report: VerifyReport) -> bool:
    return report.exact_bytes and _wrong_reference(report)


def _frame_off_by(delta: int) -> Callable[[VerifyReport], bool]:
    return lambda report: not report.exact_bytes and report.frame_delta == delta


def _classified(name: str) -> Callable[[VerifyReport], bool]:
    def shown(report: VerifyReport) -> bool:
        # Classification survives even if no listing text reaches the doctor.
        seen = Evidence(dataclasses.replace(report, diff_lines=()))
        return (any("rows in hunk" in line for line in report.diff_lines)
                and getattr(seen.mismatch_class, name, False))
    return shown


def _mismatch_faults() -> Iterator[Fault]:
    left, right = "40" * 75, "41" * 75
    for name, a, b in (
        ("regalloc_only", left * 2, right * 2),
        ("schedule_perm", left + "48" * 75, "49" * 75 + right),
        ("frame_layout", "8b4424048b44240c" * 75, "8b4424088b442410" * 75),
        ("x87_stack_swap", "d8e1" * 150, "d8e9" * 150),
        ("inline_budget_or_helper", left + "0f31 e800000000 0fa2" + left,
         right + "0f31 9090909090 0fa2" + right),
    ):
        target, compiled = (_record(_X86, bytes.fromhex(code), []) for code in (a, b))
        yield Fault(1, _X86, name, target, compiled, _classified(name))


def _mismatch_controls() -> dict[str, bool]:
    def compared(a, b):
        sides = [_record(_X86, bytes.fromhex(code), []) for code in (a, b)]
        return verify_slice(*sides).mismatch_class or MismatchClass()

    return {
        "non-bijective rename hidden in the middle": not compared(
            "40" * 151, "41" * 75 + "42" + "41" * 75
        ).regalloc_only,
        "different stack deltas": not compared("8b442404 8b442408", "8b442408 8b442410").frame_layout,
        "different blocks": not compared("40 c3 48", "49 c3 41").schedule_perm,
        "short expansion": not compared("e800000000", "90909090").inline_budget_or_helper,
        "different x87 operations": not compared("d8e1", "d8f9").x87_stack_swap,
    }


def embedded_table(wrong: bool) -> tuple[SliceRecord, SliceRecord]:
    """The PE addresses decode as more instructions than the object's section offsets."""
    def table(data: str, case: int) -> SliceRecord:
        site = RelocSite(1, "IMAGE_REL_I386_DIR32", "self", "f", case)
        return _record(_X86, bytes.fromhex("c3 " + data), [site])

    return table("40 41 40 00", 0), table("00 00 00 00", int(wrong))


def _initializer(name: str, **changes) -> SliceRecord:
    nested = RelocSite(1, "IMAGE_REL_I386_REL32", "extern", "_atexit")
    slot = name.startswith("_$S")
    site = RelocSite(1, "IMAGE_REL_I386_DIR32", "data" if slot else "code", name,
                     target_const_bytes_b64=_b64(bytes.fromhex("e800000000c3")), target_relocs=(nested,),
                     is_local=True, target_section=".CRT$XCU" if slot else ".text")
    return _record(_X86, bytes.fromhex("6800000000c3"), [dataclasses.replace(site, **changes)])


def planted_faults() -> Iterator[Fault]:
    x86, ppc = x86_sample(), ppc_sample(register=2)
    yield Fault(4, _X86, "embedded .text switch", *embedded_table(True), _only_reference)
    yield from _bit_flips(x86_sample(), x86)
    yield from _bit_flips(ppc_sample(), ppc)

    wrong = RelocSite(1, "IMAGE_REL_I386_REL32", "extern", "_wrong")
    for issue, changes in {
        "different section": dict(target_section=".text$other"), "offset": dict(addend=4),
        "nonlocal": dict(is_local=False), "wrong family": dict(target_name="$L51"),
        "wrong kind": dict(target_kind="data"), "wrong target": dict(target_relocs=(wrong,)),
        "wrong code": dict(target_const_bytes_b64=_b64(bytes(6))),
        "missing proof": dict(target_const_bytes_b64=None, target_relocs=()),
        "different address": dict(target_name="_$E_0072E110"),
    }.items():
        yield Fault(2, _X86, "initializer " + issue, _initializer("_$E_0072E100"),
                    _initializer("_$E52", **changes), _only_reference)

    named = x86_sample(table="_table")
    swaps = {
        "DIR32": (x86, x86_sample(data="_other")),
        "DIR32, equal content": (named, x86_sample(table="_other")),
        "REL32": (x86, x86_sample(callee="_other")),
        "REL32 against PCREL32": (x86_sample(pcrel="PCREL32"), x86_sample(callee="_other")),
    }
    for name, (target, bad) in swaps.items():
        yield Fault(2, _X86, name, target, bad, _only_reference)
    scalar, vector = "??_GThing@@UAEPAXI@Z", "??_EThing@@UAEPAXI@Z"
    destructors = {
        "scalar for vector destructor": (vector, scalar),
        "other class's destructor": (scalar, "??_EOther@@UAEPAXI@Z"),
    }
    for name, (wanted, wrong) in destructors.items():
        target = x86_sample(callee=wanted)
        yield Fault(2, _X86, name, target, x86_sample(callee=wrong), _only_reference)
    weak = x86_sample(callee=vector, weak_default=scalar)
    twins = x86_sample(callee=scalar, has_vector_twin=True)
    yield Fault(2, _X86, "vector destructor with a body", x86_sample(callee=scalar),
                x86_sample(callee=vector), _only_reference)  # fmt: skip
    yield Fault(2, _X86, "target has both destructors", twins, weak, _only_reference)
    for name, (slot, wrong) in {
        "destructor with a twin elsewhere": _own_slot(has_vector_twin=True),
        "slot behind the destructor's start": _own_slot(4),
    }.items():
        yield Fault(2, _X86, name, slot, wrong, _only_reference)
    for name in ("__real@4@3fff8000000000000000", "lbl_00403000", "0x00403000"):
        variable = x86_sample(real_name=name, real_kind="data")
        yield Fault(2, _X86, f"literal for variable {name}", variable, x86, _only_reference)
    one, other = _two_constants("lbl_00402000", "lbl_00402004"), _two_constants("_kA", "_kA")
    yield Fault(2, _X86, "one constant for two", one, other, _only_reference)
    one, other = _two_constants("lbl_00402000", "lbl_00402000"), _two_constants("_kA", "_kB")
    yield Fault(2, _X86, "two constants for one", one, other, _only_reference)
    named = ppc_sample(table="table", register=2)
    swaps = {
        "R_PPC_REL24": (ppc, ppc_sample(callee="other")),
        "R_PPC_ADDR16_HA": (named, ppc_sample(table="table", high="other")),
        "R_PPC_ADDR16_LO": (named, ppc_sample(table="table", low="other")),
        "R_PPC_EMB_SDA21": (
            ppc_sample(real_name="one", register=2),
            ppc_sample(real_name="other"),
        ),
    }
    for name, (target, bad) in swaps.items():
        yield Fault(2, _PPC, name, target, bad, _only_reference)
    for register in range(1, 32):
        if register != 2:
            bad = ppc_sample(register=register)
            yield Fault(2, _PPC, f"SDA21 rA=r{register}", ppc, bad, _wrong_reference)
    for register in {*range(1, 32)} - {2, 13}:
        linked = ppc_sample(register=register)
        yield Fault(2, _PPC, f"SDA21 linked r{register}", linked, ppc_sample(), _wrong_reference)

    # The made-up and the public name of the constant: neither may hide its value.
    for name in ("__real@4@3fff8000000000000000", "$T7"):
        bad = x86_sample(real=ONE_AND_ONE_ULP, real_name=name)
        yield Fault(3, _X86, name, x86, bad, _only_reference)
    for name in ("@12", "@99"):
        bad = ppc_sample(real=ONE_AND_ONE_ULP, real_name=name)
        yield Fault(3, _PPC, name, ppc, bad, _only_reference)

    for name, cases in {"entry": (16, 24), "order": (21, 16), "length": (16, 21, 21)}.items():
        yield Fault(4, _X86, name, x86, x86_sample(cases=cases), _only_reference)
    for name, cases in {"entry": (24, 24), "order": (28, 24), "length": (24, 28, 28)}.items():
        yield Fault(4, _PPC, name, ppc, ppc_sample(cases=cases), _only_reference)
    for name, target, bad in itertools.chain(table_faults(), flow_faults()):
        yield Fault(4, _PPC, name, target, bad, _only_reference)

    for size, delta in {0x28: 4, 0x1C: -8}.items():
        name = f"sub esp, {size:#x}"
        yield Fault(5, _X86, name, x86, x86_sample(frame=size), _frame_off_by(delta))
    for size, delta in {0x38: 8, 0x28: -8}.items():
        name = f"stwu r1, -{size:#x}(r1)"
        yield Fault(5, _PPC, name, ppc, ppc_sample(frame=size), _frame_off_by(delta))


def correct_answers() -> dict[str, tuple[SliceRecord, SliceRecord]]:
    """Pairs that must pass, although made-up names, kinds and the linked register differ."""
    return {
        "embedded .text switch": embedded_table(False),
        "local thunk": (_initializer("_$E50"), _initializer("_$E52")),
        "relabelled thunk": (_initializer("_$E_0072E100"), _initializer("_$E52")),
        "relabelled slot": (_initializer("_$S_00A4784C"), _initializer("_$S52")),
        "local code": (_initializer("$L1"), _initializer("$L42")),
        "x86": (x86_sample(), x86_sample(table="$L7")),
        "x86 resolved call": (x86_sample(pcrel="PCREL32"), x86_sample()),
        "x86 weak destructor": (
            x86_sample(callee="??_GThing@@UAEPAXI@Z"),
            x86_sample(
                callee="??_EThing@@UAEPAXI@Z", weak_default="??_GThing@@UAEPAXI@Z"
            ),
        ),
        "x86 destructor in its own table": _own_slot(),
        "x86 equal constants": (
            _two_constants("lbl_00402000", "lbl_00402004"),
            _two_constants("_kA", "_kB"),
        ),
        "ppc": (ppc_sample(), ppc_sample(real_name="@7", table="@8")),
        "ppc linked r2": (ppc_sample(register=2), ppc_sample()),
        "ppc linked r13": (ppc_sample(register=13), ppc_sample()),
        **{name: (target, compiled) for name, target, compiled in itertools.chain(
            sound_tables(), sound_flows()
        )},
    }


def run_planted_self_test() -> dict:
    rows = {
        (gate, arch): {"gate": gate, "fault": text, "arch": arch, "planted": 0, "rejected": 0}
        for gate, text in GATES.items()
        for arch in (_X86, _PPC)
    }
    survived = []
    for fault in itertools.chain(planted_faults(), _mismatch_faults()):
        report = verify_slice(fault.target, fault.compiled)
        rejected = not report.verified and report.match_ratio < 1.0 and fault.shown(report)
        row = rows[fault.gate, fault.arch]
        row["planted"] += 1
        row["rejected"] += rejected
        if not rejected:
            survived.append(f"gate {fault.gate} {fault.arch}: {fault.name}")
    for arch, name, rejected in itertools.chain(
        past_end_faults(), address_faults(), input_faults(), win32_faults(), nintendo_faults()
    ):
        rows.setdefault((2, arch), dict(gate=2, fault=GATES[2], arch=arch, planted=0, rejected=0))
        rows[2, arch]["planted"] += 1
        rows[2, arch]["rejected"] += rejected
        if not rejected:
            survived.append(f"gate 2 {arch}: {name}")
    answers = {name: verify_slice(*pair).verified for name, pair in correct_answers().items()}
    answers |= past_end_controls() | address_controls() | input_controls() | _mismatch_controls()
    answers |= win32_controls() | nintendo_controls() | win64_controls()
    win64 = dict(win64_faults())
    survived.extend(name for name, rejected in win64.items() if not rejected)
    refused = [name for name, accepted in answers.items() if not accepted]
    unplanted = [f"gate {gate} {arch}" for (gate, arch), row in rows.items() if not row["planted"]]
    return {
        "passed": not (survived or refused or unplanted),
        "planted": sum(r["planted"] for r in rows.values()) + len(win64),
        "rejected": sum(r["rejected"] for r in rows.values()) + sum(win64.values()), "win64": win64,
        "survived": survived,
        "correct_answers": len(answers),
        "correct_answers_refused": refused,
        "gates": list(rows.values()),
        "codewarriors": compilers(),
    }
