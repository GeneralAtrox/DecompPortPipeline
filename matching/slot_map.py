"""Diagnostic stack displacements relative to the entry SP. Never a verification key."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING

from arch import ArchError, get_adapter
from core.schema import FastVerifyResult, SliceRecord

if TYPE_CHECKING:
    from matching.alignment import Listing


@dataclass(frozen=True)
class SlotAccess:
    insn_index: int
    cfa_offset: int
    width: int
    base_reg: str


@dataclass(frozen=True)
class SlotMapReport:
    slot_neutral_opcodes_equal: bool
    is_bijection: bool
    swaps: tuple[tuple[int, int], ...]
    splits: tuple[tuple[int, tuple[int, ...]], ...]
    merges: tuple[tuple[tuple[int, ...], int], ...]
    residual_non_slot_insns: int
    summary: str


# Only a single base and a constant. In particular, leave indexed addresses intact.
_NUM = r"(?:0x[0-9a-f]+|[0-9]+)"
_SLOT = re.compile(
    rf"\[(\w+)(?:([+-]{_NUM}))?\]"                         # Intel
    rf"|\[(\w+),#?(-?{_NUM})\]"                            # ARM
    rf"|@\((-?{_NUM}),(r\d+)\)"                            # SH
    rf"|(?<![\w+-])(-?{_NUM})\((\$?\w+)\)"                 # PPC/MIPS
    r"|@(r\d+)(?=,|$)"                                     # SH zero displacement
)
_BASES = {
    "x86_32": ("esp", "ebp"), "x86_64": ("rsp", "rbp"),
    "ppc": ("r1", "r31"), "mips": ("sp", "fp", "s8"),
    "sh": ("r15", "r14"), "arm": ("sp", "fp", "r11", "r7"),
    "arm64": ("sp", "fp", "x29"),
}
_ALIASES = {"arm": "arm_32_le", "thumb": "thumb_32_le", "arm64": "arm_64_le",
            "aarch64": "arm_64_le", "sh2": "sh2_be", "sh4": "sh4_le"}


def _width(op, args):
    for size, width in (("zmmword", 64), ("ymmword", 32), ("xmmword", 16), ("tbyte", 10),
                        ("qword", 8), ("dword", 4), ("word", 2), ("byte", 1)):
        if size + "ptr" in args:
            return width
    if op.endswith((".b", "rb", "rbz")) or op in ("lb", "lbu", "sb", "lbz", "stb"):
        return 1
    if op.endswith("rh") or op in ("mov.w", "lh", "lhu", "sh", "lhz", "sth"):
        return 2
    if args.startswith("q"):
        return 16
    if op in ("ld", "sd", "std", "ldc1", "sdc1") or args.startswith(("x", "d")):
        return 8
    return 4


def _step(op, args, bases, sp, frames, word):
    parts = args.replace("$", "").split(",")
    dst, src = parts[0], parts[-1].lstrip("#")
    if sp in ("esp", "rsp") and op in ("push", "pop"):
        bases[sp] += (-1 if op == "push" else 1) * word
        if op == "push":
            return
    if op == "leave" and frames[0] in bases:
        bases[sp] = bases.pop(frames[0]) + word
    if sp in ("esp", "rsp") and dst in ("ebp", "bp", "bpl") and dst not in frames:
        if op not in ("cmp", "test"):
            bases.pop(frames[0], None)
    if dst == "w29":
        bases.pop("x29", None)
    if sp == "r15":
        if args.endswith(",@-r15"):
            bases[sp] -= _width(op, args)
        elif args.startswith("@r15+,"):
            bases[sp] += _width(op, args)
        dst, src = parts[-1], parts[0].lstrip("#")
    if sp == "sp" and op in ("push", "pop") and args.startswith("{"):
        bases[sp] += (-4 if op == "push" else 4) * len(parts)
        if op == "pop":
            for reg in args.strip("{}").split(","):
                if reg in frames:
                    bases.pop(reg, None)
    if dst != sp and dst not in frames:
        return
    if op in ("mov", "mr", "move") and src in bases:
        bases[dst] = bases[src]
    elif sp in ("esp", "rsp") and dst in frames:
        if op not in ("cmp", "test"):
            bases.pop(dst, None)
    elif op in ("sub", "add", "addi", "addiu", "daddiu", "sub.w", "add.w") and re.fullmatch(
        rf"-?{_NUM}", src
    ) and (base := parts[1] if len(parts) == 3 else dst) in bases:
        bases[dst] = bases[base] + (-1 if op.startswith("sub") else 1) * int(src, 0)
    elif dst in frames and not op.startswith(("st", "cmp", "test", "tst", "sw", "sd", "sb", "sh")):
        bases.pop(dst, None)


def _scan(side: Listing):
    arch = side.adapter.name
    family = next((k for k in _BASES if arch.startswith(k)), None)
    if arch == "arm_64_le":
        family = "arm64"
    elif arch.startswith("thumb"):
        family = "arm"
    if not family:
        return [], []
    sp, *frames = _BASES[family]
    bases = {sp: 0}
    keys, accesses = [], []
    targets = set(side.branch_targets.values())
    for index, insn in enumerate(side.insns):
        op, args = insn.mnemonic, insn.op_str.replace(" ", "")
        if insn.offset in targets:
            bases = {sp: 0}
        key = side._masked[insn.offset:insn.offset + insn.size]
        # A writeback displacement changes the frame itself. Keep it in the key.
        if match := _SLOT.search(args):
            intel, delta, arm, imm, sh_disp, sh, disp16, risc, indirect = match.groups()
            base = (intel or arm or sh or risc or indirect).lstrip("$")
            disp = int(delta or imm or sh_disp or disp16 or "0", 0)
            if base == sp and (args.endswith("!") or op in ("stwu", "stdu")):
                bases[sp] += disp
            elif base == sp and args[match.end():].startswith(",#"):
                update = args[match.end() + 2:]
                if re.fullmatch(rf"-?{_NUM}", update):
                    bases[sp] += int(update, 0)
            elif base in bases and not args[match.end():].startswith((",#", "!")):
                width = _width(op, args)
                accesses.append(SlotAccess(index, bases[base] + disp, width, base))
                key = (op, args[:match.start()], base, width, args[match.end():])
        keys.append(key)
        _step(op, args, bases, sp, frames, 8 if arch == "x86_64" else 4)
        if op.startswith(("j", "ret", "loop")) and op != "jal":
            bases = {sp: 0}
    return keys, accesses


def _summary(swaps, splits, merges, residual):
    def show(value):
        if isinstance(value, int):
            return str(value)
        return "[" + ",".join(map(str, value[:4])) + (",..." if len(value) > 4 else "") + "]"

    parts = []
    for name, pairs in (("swaps", swaps), ("splits", splits), ("merges", merges)):
        if pairs:
            shown = ", ".join(f"{show(a)}->{show(b)}" for a, b in pairs[:4])
            parts.append(f"{name} {shown}" + (" ..." if len(pairs) > 4 else ""))
    if residual:
        parts.append(f"{residual} residual")
    return "Stack slots (CFA): " + (", ".join(parts) or "identity")


def compare_listings(target: Listing, compiled: Listing, bad_refs=()) -> SlotMapReport | None:
    left, ours = _scan(target)
    right, theirs = _scan(compiled)
    if not (ours or theirs) or not left or not right:
        return None
    different = {i for i, (a, b) in enumerate(zip(left, right)) if a != b}
    different.update(bad_refs)
    residual = len(different) + abs(len(left) - len(right))
    forward, reverse = defaultdict(set), defaultdict(set)
    # Pair accesses by occurrence so inserted pushes still expose a changed CFA.
    for a, b in zip(ours, theirs):
        if left[a.insn_index] == right[b.insn_index]:
            forward[a.cfa_offset].add(b.cfa_offset)
            reverse[b.cfa_offset].add(a.cfa_offset)
    splits = tuple((a, tuple(sorted(bs))) for a, bs in sorted(forward.items()) if len(bs) > 1)
    merges = tuple((tuple(sorted(xs)), b) for b, xs in sorted(reverse.items()) if len(xs) > 1)
    swaps = tuple((a, b) for a, bs in sorted(forward.items()) for b in bs
                  if a != b and len(bs) == len(reverse[b]) == 1)
    equal = residual == 0
    return SlotMapReport(equal, equal and not (splits or merges), swaps, splits, merges,
                         residual, _summary(swaps, splits, merges, residual))


def analyze_slot_mapping(target: SliceRecord, compiled: SliceRecord) -> SlotMapReport | None:
    """Standalone diagnostic using the verifier's checked fields and reference comparison."""
    from matching.fast_verify import _Side, _compare_references

    try:
        a, b = (_Side(s, get_adapter(_ALIASES.get(s.arch, s.arch))) for s in (target, compiled))
        if a.adapter is not b.adapter or not target.executable or not compiled.executable:
            return None
        found = _compare_references(a, b)
        bad = {side.listing.index_at[at] for side, offsets in (
            (a, found.target_offsets), (b, found.compiled_offsets)) for at in offsets}
        return compare_listings(a.listing, b.listing, bad)
    except (ArchError, NotImplementedError):
        return None


SlotDiff = tuple[FastVerifyResult, SliceRecord, SliceRecord]


def dossier_slots(diff: SlotDiff | None) -> list[str]:
    if diff and not diff[0].verified and not diff[0].exact_bytes:
        report = analyze_slot_mapping(diff[1], diff[2])
        if report and (report.swaps or report.splits or report.merges):
            return [report.summary]
    return []
