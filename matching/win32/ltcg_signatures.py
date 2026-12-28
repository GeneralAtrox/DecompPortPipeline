"""A negative /GL calling-convention check. Equal signatures alone prove no match."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import NamedTuple

import capstone as cs
from capstone import x86_const as x86

from arch import get_adapter
from matching.x360.flow import successors, written_registers


class Signature(NamedTuple):
    entry_read_regs: tuple[str, ...]  # first-use order matters for register exchanges
    ret_pop_bytes: int


# Track subregister writes separately: setting AL does not define AH or all of EAX.
_PARTS = {}
for _full in ("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp"):
    _PARTS[_full] = (_full, 15)
    _PARTS[_full[1:]] = (_full, 3)
    if _full.endswith("x"):
        _PARTS[_full[1] + "l"] = (_full, 1)
        _PARTS[_full[1] + "h"] = (_full, 2)
for _i in range(8):
    _PARTS[f"xmm{_i}"] = (f"xmm{_i}", 1)
    _PARTS[f"mm{_i}"] = (f"mm{_i}", 1)


def _branch(ins) -> bool:
    # Capstone lists LOOP/LOOPE/LOOPNE only as relative branches.
    return ins.group(cs.CS_GRP_JUMP) or ins.id in (
        x86.X86_INS_LOOP, x86.X86_INS_LOOPE, x86.X86_INS_LOOPNE)


def _x86_entry(instructions) -> tuple[str, ...]:
    defined = defaultdict(int)
    inputs = {}
    for ins in instructions:
        reads, writes = ins.regs_access()
        op = ins.operands
        if ins.mnemonic == "mov" and len(op) == 2 and op[0].type == op[1].type == x86.X86_OP_REG:
            if op[0].reg == op[1].reg:  # hotpatch padding, e.g. mov edi,edi
                continue
        clear = (ins.mnemonic in ("xor", "sub", "sbb", "pxor", "xorps", "xorpd")
                 and len(op) == 2 and op[0].type == op[1].type == x86.X86_OP_REG
                 and op[0].reg == op[1].reg)
        saved = None
        if ins.mnemonic == "push" and op[0].type == x86.X86_OP_REG:
            saved = ins.reg_name(op[0].reg)
        elif (ins.mnemonic == "mov" and op[0].type == x86.X86_OP_MEM
              and op[0].mem.base in (x86.X86_REG_ESP, x86.X86_REG_EBP)
              and not op[0].mem.index and op[1].type == x86.X86_OP_REG):
            saved = ins.reg_name(op[1].reg)
        for reg in reads:
            part = ins.reg_name(reg)
            if clear or part not in _PARTS or part == saved and part in ("ebx", "esi", "edi", "ebp"):
                continue
            name, mask = _PARTS[part]
            if mask & ~defined[name]:
                inputs[name] = None
        for reg in writes:
            if pair := _PARTS.get(ins.reg_name(reg)):
                defined[pair[0]] |= pair[1]
        if _branch(ins) or ins.group(cs.CS_GRP_CALL) or ins.group(cs.CS_GRP_RET):
            break
    return tuple(inputs)


def _x86(code: bytes) -> Signature:
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
    md.detail = True
    body = {i.address: i for i in md.disasm(code, 0)}
    if sum(i.size for i in body.values()) != len(code):
        raise ValueError("incomplete x86 instruction")
    cleanups = set()
    pending, visited = [0], set()
    while pending:
        at = pending.pop()
        if at in visited:
            continue
        visited.add(at)
        ins = body.get(at)
        if ins is None or ins.group(cs.CS_GRP_INT) or ins.mnemonic in ("ud2", "hlt"):
            raise ValueError("unresolved x86 exit")
        if ins.id == x86.X86_INS_RET:
            cleanups.add(ins.operands[0].imm if ins.operands else 0)
            continue
        if ins.group(cs.CS_GRP_RET):
            raise ValueError("unsupported far return")
        if _branch(ins):
            if ins.operands[0].type != x86.X86_OP_IMM:
                raise ValueError("unresolved x86 branch")
            pending.append(ins.operands[0].imm)
            if ins.id == x86.X86_INS_JMP:
                continue
        pending.append(at + ins.size)
    if len(cleanups) != 1:
        raise ValueError("missing or inconsistent x86 cleanup")
    return Signature(_x86_entry(body.values()), cleanups.pop())


_PPC_REG = re.compile(r"\b[rfv]\d+\b")


def _xenon_entry(body) -> tuple[str, ...]:
    defined = {"r1", "r2", "r13"}  # stack and platform registers
    inputs = {}
    for ins in body:
        word = int.from_bytes(ins.raw_bytes, "big")
        opcode = word >> 26
        if opcode in (16, 18, 19) and (opcode != 19 or word >> 1 & 1023 in (16, 528)):
            break
        regs = _PPC_REG.findall(ins.op_str)
        if not regs:
            continue
        writes = {f"r{i}" for i in written_registers(word)}
        mnemonic = ins.mnemonic.rstrip(".")
        first = regs[0]
        store = mnemonic.startswith("st")
        if first.startswith(("f", "v")) and not store and not mnemonic.startswith("fcmp"):
            writes.add(first)
        # A destination may also occur as a source, e.g. add r3,r3,r4.
        dest = first in writes and not store and mnemonic not in ("rlwimi", "rldimi")
        reads = regs[int(dest):]
        if store and "(r1)" in ins.op_str and int(first[1:]) >= 14:
            reads = reads[1:]  # nonvolatile register save
        if mnemonic in ("xor", "vxor", "vxor128") and len(reads) == 2 and reads[0] == reads[1]:
            reads = []
        for reg in reads:
            if reg not in defined:
                inputs[reg] = None
        defined.update(writes)
    return tuple(inputs)


def _xenon(code: bytes) -> Signature:
    body = get_adapter("ppc_xenon_be").disasm(code)
    if len(code) % 4 or len(body) * 4 != len(code):
        raise ValueError("incomplete Xenon instruction")
    words = [int.from_bytes(i.raw_bytes, "big") for i in body]
    pending, visited = [0], set()
    returned = False
    while pending:
        at = pending.pop()
        if at in visited:
            continue
        visited.add(at)
        if not 0 <= at < len(words) or body[at].mnemonic.startswith("."):
            raise ValueError("unresolved Xenon instruction or exit")
        word = words[at]
        if word == 0x4E800020:  # blr has no return-pop operand
            returned = True
            continue
        if (word >> 26 in (16, 18) and word & 2 or
                word >> 26 == 19 and word >> 1 & 1023 in (16, 528) and not word & 1):
            raise ValueError("unresolved Xenon branch")
        pending.extend(successors(words, at, {}, ()))
    if not returned:
        raise ValueError("missing Xenon return")
    return Signature(_xenon_entry(body), 0)


def signature_scan(code: bytes, arch: str = "x86_32") -> Signature:
    """Read the entry block up to the first transfer and bound every reachable return."""
    if arch == "x86_32":
        return _x86(code)
    if arch == "ppc_xenon_be":
        return _xenon(code)
    raise ValueError(f"unsupported /GL architecture: {arch}")


def signatures_match(reference: bytes, reduced: bytes, arch: str = "x86_32") -> bool:
    """Refuse incomplete evidence even if both sides are equally incomplete."""
    try:
        return signature_scan(reference, arch) == signature_scan(reduced, arch)
    except ValueError:
        return False
