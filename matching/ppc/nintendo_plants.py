"""Synthetic operand and register faults for verify --plant. No toolchain required."""
from __future__ import annotations

import struct

from core.schema import RelocSite
from formats.base import SectionView, make_slice
from matching.fast_verify import verify_slice

_CASES = {
    "arm_32_le": ((0xEBFFFFFE,), (0xEAFFFFFE,), ("R_ARM_CALL",)),
    "thumb_32_le": ((0xFFFEF7FF,), (0xBFFEF7FF,), ("R_ARM_THM_CALL",)),
    "arm_64_le": (
        (0x90000002, 0x91000043), (0x90000002, 0x91000063),
        ("R_AARCH64_ADR_PREL_PG_HI21", "R_AARCH64_ADD_ABS_LO12_NC"),
    ),
    "mips_32_be": (
        (0x3C020000, 0x24420000), (0x3C020000, 0x24620000),
        ("R_MIPS_HI16", "R_MIPS_LO16"),
    ),
}


def _cases(bad: bool):
    for arch, (good, broken, kinds) in _CASES.items():
        order = ">" if arch == "mips_32_be" else "<"
        code = struct.pack(order + "I" * len(good), *(broken if bad else good))
        section = SectionView(1, ".text", 0, len(code), 0, code, executable=True)
        sites = [RelocSite(i * 4, kind, "extern", "dest") for i, kind in enumerate(kinds)]
        record = make_slice(arch, section, code, 0, "entry", sites, "plant", "plant")
        # Identical bytes and metadata isolate the instruction proof from byte equality.
        yield arch, verify_slice(record, record)


def nintendo_faults():
    for arch, report in _cases(True):
        yield arch, "wrong opcode or source register", not report.verified and not report.exact_relocs


def nintendo_controls():
    return {f"{arch} valid operand": report.verified for arch, report in _cases(False)}
