"""Machine-code controls and seeded faults through the same decoder and judge as real jobs."""
from __future__ import annotations

import struct

from core.stamp import short_temp_dir
from modes.mode_c_cli import Backend32, Decoder
from modes.mode_c_mutants import Mutant
from modes.mode_c_oracle import judge_mode_c
from modes.mode_c_vectors import Parameter
from modes.mode_c_x86 import Contract, Stub
from symbols.plant_report import judge_plants

VA, HELPER = 0x401000, 0x402000
PARAMS = (Parameter("buffer", size=8), Parameter("int"))


def x86(change):
    # fastcall (p, x): store x, call helper(p, x), return zero.
    code = bytearray()
    if change == "coverage":
        code += bytes.fromhex("81 fa 78 56 34 12 75 01 42")  # increment only for one rare value
    code += bytes.fromhex("89 11" if change != "write" else "89 51 04")
    if change != "missing":
        code += bytes.fromhex("51 52" if change == "swap" else "52 51")
        code += b"\xe8" + struct.pack("<i", HELPER - (VA + len(code) + 5))
        code += bytes.fromhex("83 c4 08")
    result = {"junk": "8b 44 24 f0", "return": "31 c0 40", "survivor": "b8 00 00 00 00"}
    return bytes(code) + bytes.fromhex(result.get(change, "31 c0") + " c3")


def mips(change):
    words = [0x27BDFFE0, 0xAFBF001C]  # 32-byte frame, save ra
    if change == "coverage":
        words += [0x3C081234, 0x14A80002, 0, 0x24A50001]
    words.append(0xAC850004 if change == "write" else 0xAC850000)
    if change == "swap":
        words += [0x00804021, 0x00A02021, 0x01002821]
    if change != "missing":
        words += [0x0C000000 | (HELPER >> 2), 0]
    result = {"junk": 0x8FA20010, "return": 0x24020001, "survivor": 0x00001021}
    words += [result.get(change, 0x24020000), 0x8FBF001C, 0x03E00008, 0x27BD0020]
    return struct.pack(f"<{len(words)}I", *words)


class Planted(Backend32):
    def mutants(self, source):
        changes = ["return", "write", "swap", "missing"]
        if source == "weak":
            changes.append("survivor")
        return [Mutant("const", i, ("good", name), name) for i, name in enumerate(changes)]


def run_plants():
    controls, faults = {}, {}
    with short_temp_dir("plant-mode-c32") as folder:
        decoder = Decoder(folder)
        for arch, abi in (("x86_32", "fastcall"), ("mips32", "o32"), ("r5900", "eabi32")):
            code = x86 if arch == "x86_32" else mips
            spec = Contract(abi, stubs={HELPER: Stub("helper", 2)})

            def judge(change, original="good"):
                backend = Planted(decoder, arch, VA, code(original), spec, PARAMS, "work", code)
                return judge_mode_c(backend, change, seed=37)

            good = judge("good")
            controls[arch] = (good.accepted and good.blocks_hit == good.blocks_total > 0
                              and [v for _, v in good.mutants] == ["killed"] * 4)
            for change, expected in (("return", "returned"), ("write", "arg0+"), ("swap", "call 0"),
                                     ("missing", "0 calls"), ("junk", "returned")):
                report = judge(change)
                # A decoder error or generic rejection cannot satisfy a behavioral plant.
                caught = any(expected in f.text for f in report.failures)
                if change == "junk":
                    caught &= any("holds junk" in s for s in report.reasons)
                faults[f"{arch} {change}"] = report.accepted or not caught
            report = judge("coverage", "coverage")
            faults[f"{arch} coverage"] = report.accepted or not any("below 90%" in s for s in report.reasons)
            report = judge("weak")
            faults[f"{arch} surviving mutant"] = report.accepted or "survived" not in dict(report.mutants).values()
    return judge_plants(faults, controls)
