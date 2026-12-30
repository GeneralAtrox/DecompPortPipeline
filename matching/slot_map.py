"""Diagnostic stack displacements relative to the entry SP. Never a verification key."""
from __future__ import annotations

import re
from collections import defaultdict, deque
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
    frame_size_or_push_diff: bool = False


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
    x86 = sp in ("esp", "rsp")
    if x86:
        if op in ("push", "pop"):
            if sp in bases:
                bases[sp] += (-1 if op == "push" else 1) * word
            if op == "push":
                return
        if op == "leave":
            bases.pop(sp, None)
            if frames[0] in bases:
                bases[sp] = bases.pop(frames[0]) + word
            return
        if op in ("cmp", "test"):
            return
        if op in ("call", "lcall") and sp == "esp":
            bases.pop(sp, None)  # unknown callee cleanup
            return
        if op == "enter" or (dst in ("ebp", "bp", "bpl") and dst not in frames):
            bases.pop(frames[0], None)
        if op == "enter" or (dst in ("esp", "sp", "spl") and dst != sp):
            bases.pop(sp, None)
        if op == "xchg":
            bases.pop(src, None)
    if dst == "w29":
        bases.pop("x29", None)
    if sp == "r15":
        if sp in bases and args.endswith(",@-r15"):
            bases[sp] -= _width(op, args)
        elif sp in bases and args.startswith("@r15+,"):
            bases[sp] += _width(op, args)
        dst, src = parts[-1], parts[0].lstrip("#")
    if sp == "sp" and op in ("push", "pop") and args.startswith("{"):
        if sp in bases:
            bases[sp] += (-4 if op == "push" else 4) * len(parts)
        if op == "pop":
            for reg in args.strip("{}").split(","):
                if reg in frames:
                    bases.pop(reg, None)
    if dst != sp and dst not in frames:
        return
    if op in ("mov", "mr", "move") and src in bases:
        bases[dst] = bases[src]
    elif x86 and dst in frames:
        bases.pop(dst, None)
    elif op in ("sub", "add", "addi", "addiu", "daddiu", "sub.w", "add.w") and re.fullmatch(
        rf"-?{_NUM}", src
    ) and (base := parts[1] if len(parts) == 3 else dst) in bases:
        bases[dst] = bases[base] + (-1 if op.startswith("sub") else 1) * int(src, 0)
    elif x86 or not op.startswith(("st", "cmp", "test", "tst", "sw", "sd", "sb", "sh")):
        bases.pop(dst, None)


def _entry_bases(side, sp, frames, ops):
    """Keep a base only when every incoming path agrees on its entry-SP offset."""
    edges = [[] for _ in ops]
    for field, target in side.branch_targets.items():
        edges[side.index_at[field]].append(side.index_at[target])
    for index, (op, _, _) in enumerate(ops[:-1]):
        jump = op in ("jmp", "ljmp", "j", "jr", "b", "br", "bra") or (op == "blr" and sp == "r1")
        if not jump and not op.startswith("ret"):
            edges[index].append(index + 1)
    states = {0: {sp: 0}}
    pending = deque(states)
    while pending:
        index = pending.popleft()
        op, args, match = ops[index]
        bases = states[index].copy()
        if match and sp in bases:
            _, _, arm, imm, _, _, disp, risc, _ = match.groups()
            if (arm == sp and args.endswith("!")) or (risc == sp and op in ("stwu", "stdu")):
                bases[sp] += int(imm or disp, 0)
            elif match[1] == sp and args[match.end():].startswith(",#"):
                update = args[match.end() + 2:]
                if re.fullmatch(rf"-?{_NUM}", update):
                    bases[sp] += int(update, 0)
        _step(op, args, bases, sp, frames, 8 if sp == "rsp" else 4)
        for dest in edges[index]:
            if dest in states:
                old = states[dest]
                merged = {reg: n for reg, n in old.items() if bases.get(reg) == n}
                if old == merged:
                    continue
                states[dest] = merged
            else:
                states[dest] = bases.copy()
            pending.append(dest)
    return states


def _scan(side: Listing):
    arch = side.adapter.name
    family = next((k for k in _BASES if arch.startswith(k)), None)
    if arch == "arm_64_le":
        family = "arm64"
    elif arch.startswith("thumb"):
        family = "arm"
    if not family or not side.insns:
        return [], [], False
    sp, *frames = _BASES[family]
    ops = []
    for insn in side.insns:
        args = insn.op_str.replace(" ", "")
        ops.append((insn.mnemonic, args, _SLOT.search(args)))
    states = _entry_bases(side, sp, frames, ops)
    keys, accesses = [], []
    unknown_sp = False
    for index, insn in enumerate(side.insns):
        op, args, match = ops[index]
        bases = states.get(index, {})
        key = side._masked[insn.offset:insn.offset + insn.size]
        # A writeback displacement changes the frame itself. Keep it in the key.
        if match:
            intel, delta, arm, imm, sh_disp, sh, disp16, risc, indirect = match.groups()
            base = (intel or arm or sh or risc or indirect).lstrip("$")
            disp = int(delta or imm or sh_disp or disp16 or "0", 0)
            unknown_sp |= base == sp and base not in bases
            writeback = op in ("stwu", "stdu") or args[match.end():].startswith((",#", "!"))
            if base in bases and not writeback and not (op == "lea" and args.startswith(sp + ",")):
                width = _width(op, args)
                accesses.append(SlotAccess(index, bases[base] + disp, width, base))
                key = (op, args[:match.start()], base, width, args[match.end():])
        keys.append(key)
    return keys, accesses, unknown_sp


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


def _frame_change(target, compiled, left, right):
    """Allow a changed x86 allocation only when it explains all residual instructions."""
    if not target.adapter.name.startswith("x86"):
        return False

    def allocation(side, keys):
        body, saved, size, pushes = [], [], 0, 0
        restored = False
        prologue = True
        for insn, key in zip(side.insns, keys):
            op, args = insn.mnemonic, insn.op_str
            if prologue and op == "push" and re.fullmatch(r"[er]\w+", args):
                saved.append(args)
                pushes += 1
                continue
            if re.fullmatch(rf"[er]sp, {_NUM}", args):
                amount = int(args.split(", ")[1], 0)
                if prologue and op == "sub" and not size:
                    size = amount
                    continue
                if op == "add" and size and size == amount and not restored:
                    restored = True
                    continue
            if op == "pop" and saved and saved[-1] == args:
                saved.pop()
                continue
            if op != "mov" or args not in ("ebp, esp", "rbp, rsp"):
                prologue = False
            body.append(key)
        return body, (size, pushes)

    a, first = allocation(target, left)
    b, second = allocation(compiled, right)
    return a == b and first != second


def compare_listings(target: Listing, compiled: Listing, bad_refs=()) -> SlotMapReport | None:
    left, ours, unknown_left = _scan(target)
    right, theirs, unknown_right = _scan(compiled)
    unknown = unknown_left or unknown_right
    if not (ours or theirs or unknown) or not left or not right:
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
    changed = (not equal and bool(swaps) and not (bad_refs or unknown or splits or merges)
               and _frame_change(target, compiled, left, right))
    return SlotMapReport(equal, equal and not (splits or merges or unknown), swaps, splits, merges,
                         residual, _summary(swaps, splits, merges, residual), changed)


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
