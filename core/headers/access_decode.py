"""Decode a single base-plus-displacement access from file-backed target code."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from functools import partial

import capstone as cs

from arch import get_adapter
from core.headers.promotion import Access
from formats.base import BinaryImage

_PPC = {"lbz": 1, "stb": 1, "lha": 2, "lhz": 2, "sth": 2, "lwz": 4, "lwa": 4,
        "stw": 4, "lfs": 4, "stfs": 4, "ld": 8, "std": 8, "lfd": 8, "stfd": 8}
_MIPS = {"lb": 1, "lbu": 1, "sb": 1, "lh": 2, "lhu": 2, "sh": 2, "lw": 4,
         "lwu": 4, "sw": 4, "lwc1": 4, "swc1": 4, "ld": 8, "sd": 8, "ldc1": 8, "sdc1": 8}
_ARM = {"b": 1, "sb": 1, "h": 2, "sh": 2, "sw": 4}
_REG = {"b": 1, "h": 2, "r": 4, "w": 4, "s": 4, "x": 8, "d": 8, "q": 16}


def _sh(data: bytes, va: int) -> Access | None:
    if len(data) < 2 or va % 2:
        return None
    word = int.from_bytes(data[:2], "little")
    if word >> 12 in (1, 5):
        width, disp = 4, (word & 15) * 4
    elif word >> 8 in (0x80, 0x81, 0x84, 0x85):
        width = 1 + ((word >> 8) & 1)
        disp = (word & 15) * width
    elif word >> 12 in (2, 6) and word & 15 <= 2:
        width, disp = 1 << (word & 15), 0
    else:
        return None
    insn, = get_adapter("sh4_le").disasm(data[:2], va)
    return Access(f"{insn.mnemonic} {insn.op_str}", disp, width)


def _mode(arch: str, order: str):
    endian = cs.CS_MODE_BIG_ENDIAN if order == "big" else 0
    if arch in ("x86_32", "x86_64", "x86", "x64"):
        return cs.CS_ARCH_X86, cs.CS_MODE_64 if arch.endswith("64") else cs.CS_MODE_32, 1
    if arch.startswith("ppc"):
        return cs.CS_ARCH_PPC, endian | (cs.CS_MODE_64 if "64" in arch else cs.CS_MODE_32), 4
    if arch.startswith("mips"):
        return cs.CS_ARCH_MIPS, endian | cs.CS_MODE_MIPS64, 4
    if arch in ("arm_64_le", "aarch64", "arm64"):
        return cs.CS_ARCH_ARM64, endian, 4
    if arch in ("arm_32_le", "arm", "thumb_32_le"):
        thumb = arch.startswith("thumb")
        return cs.CS_ARCH_ARM, endian | (cs.CS_MODE_THUMB if thumb else 0), 2 if thumb else 4
    return None


def _operand(insn, kind):
    op = insn.mnemonic
    if kind == cs.CS_ARCH_X86:
        # LEA, prefetch and multi-address string instructions are not field evidence.
        if not re.fullmatch(r"mov(?:sx|sxd|zx|ss|sd|d|q)?|cmp|test|add|sub|and|or|xor|inc|dec", op):
            return None
        memory = [o for o in insn.operands if o.type == cs.x86.X86_OP_MEM]
        if len(memory) != 1:
            return None
        field, = memory
        mem = field.mem
        if mem.index or mem.segment or not mem.base or insn.reg_name(mem.base) in ("rip", "eip"):
            return None
        return mem.disp, field.size
    if len(insn.operands) != 2:
        return None
    reg, addr = insn.operands
    if kind in (cs.CS_ARCH_PPC, cs.CS_ARCH_MIPS):
        width = (_PPC if kind == cs.CS_ARCH_PPC else _MIPS).get(op)
        if not width or addr.type != cs.CS_OP_MEM or not addr.mem.base:
            return None
        if insn.reg_name(addr.mem.base) in ("r0", "zero"):
            return None
        return addr.mem.disp, width
    match = re.fullmatch(r"(?:ldr|str|ldur|stur)(sb|sh|sw|b|h)?(?:\.w)?", op)
    if not match or insn.writeback or addr.type != cs.CS_OP_MEM or reg.type != cs.CS_OP_REG:
        return None
    if not addr.mem.base or addr.mem.index or insn.reg_name(addr.mem.base) == "pc":
        return None
    width = _ARM.get(match[1]) or _REG.get(insn.reg_name(reg.reg)[0])
    return (addr.mem.disp, width) if width else None


def decode_access(image: BinaryImage, va: int) -> Access | None:
    sections = [s for s in image.sections if s.va <= va < s.va + s.size]
    if len(sections) != 1 or not sections[0].executable:
        return None
    section, = sections
    offset = va - section.va
    data = section.data[offset:min(offset + 15, section.size)]
    if image.arch in ("sh4", "sh4_le"):
        return _sh(data, va)
    mode = _mode(image.arch, image.endianness)
    if not mode or va % mode[2]:
        return None
    decoder = cs.Cs(*mode[:2])
    decoder.detail = True
    insn = next(decoder.disasm(data, va, count=1), None)
    if insn and (operand := _operand(insn, mode[0])):
        return Access(f"{insn.mnemonic} {insn.op_str}", *operand)
    return None


def _instruction(images, build_id: str, va: int) -> Access | None:
    candidates = images.get(build_id, ())
    if isinstance(candidates, BinaryImage):
        candidates = (candidates,)
    owners = [im for im in candidates if any(s.va <= va < s.va + s.size for s in im.sections)]
    return decode_access(owners[0], va) if len(owners) == 1 else None


def instruction(images: Mapping[str, BinaryImage | Sequence[BinaryImage]]):
    """Bind host images once. Ambiguous addresses across modules never count."""
    return partial(_instruction, images)
