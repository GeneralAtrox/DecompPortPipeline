"""VC71 secondary-base adjustor thunks. Only the thunk COMDAT is a candidate."""
from dataclasses import dataclass

from matching.win32_dispatch import _pad


@dataclass(frozen=True)
class Adjustor:
    displacement: int

    def source(self):
        if not 4 <= self.displacement <= 65536 or self.displacement % 4:
            raise ValueError("invalid secondary base offset")
        pad = _pad(self.displacement - 4)
        return (
            "struct Primary { virtual void *run(unsigned); " + pad + "};\n"
            "struct Secondary { virtual void *run(unsigned); };\n"
            "struct Self : Primary, Secondary { void *run(unsigned); };\n"
            "Self instance;\n"
        )


def identify(instructions):
    """Return a layout hypothesis and the required external method binding."""
    if len(instructions) != 2:
        return
    adjust, jump = instructions
    if (adjust.mnemonic != "sub" or adjust.size not in (3, 6)
            or adjust.operands[0].type != 1 or adjust.reg_name(adjust.operands[0].reg) != "ecx"
            or adjust.operands[1].type != 2 or jump.mnemonic != "jmp"
            or jump.address != adjust.address + adjust.size
            or jump.size != 5 or jump.bytes[0] != 0xe9):
        return
    amount = adjust.operands[1].imm
    target = jump.operands[0].imm
    if adjust.address <= target < jump.address + jump.size:
        return
    if 4 <= amount <= 65536 and amount % 4 == 0:
        return Adjustor(amount), {"?run@Self@@UAEPAXI@Z": target}
