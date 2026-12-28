"""VC71 short-circuit checks with a byte result and a failure counter."""
from dataclasses import dataclass

from matching.win32_dispatch import _field, _pad


@dataclass(frozen=True)
class CheckedCounter:
    context: int
    counter: int

    def source(self):
        if not (0 <= self.context < self.counter <= 65536
                and self.context % 4 == self.counter % 4 == 0):
            raise ValueError("invalid counter layout")
        return (
            'extern "C" unsigned char __fastcall check(int, int);\n'
            "struct Self {\n"
            f"    {_pad(self.context)}int context;\n"
            f"    {_pad(self.counter-self.context-4, 'gap')}unsigned counter;\n"
            "    unsigned char run(int argument);\n"
            "};\n"
            "unsigned char Self::run(int argument) {\n"
            "    unsigned value = counter;\n"
            "    if (value) return (unsigned char)value;\n"
            "    unsigned char result = check(context, argument);\n"
            "    if (!result) ++counter;\n"
            "    return result;\n"
            "}\n"
        )


def identify(s):
    if " ".join(i.mnemonic for i in s) != (
            "push mov mov test jne mov mov call test jne inc pop ret"):
        return
    if any(s[j].op_str != op for j, op in (
            (0, "esi"), (1, "esi, ecx"), (3, "eax, eax"), (5, "edx, dword ptr [esp + 8]"),
            (8, "al, al"), (11, "esi"), (12, "4"))):
        return
    if any(s[j].operands[0].type != 2 for j in (4, 7, 9)):
        return
    if any(s[j].operands[0].imm != s[11].address for j in (4, 9)):
        return
    if not (s[2].op_str.startswith("eax, ") and s[6].op_str.startswith("ecx, ")):
        return
    context = _field(s[6], 1, "esi")
    counter = _field(s[2], 1, "esi")
    if context is None or counter is None or context >= counter or _field(s[10], 0, "esi") != counter:
        return
    target = s[7].operands[0].imm
    if not s[0].address <= target < s[-1].address + s[-1].size:
        return CheckedCounter(context, counter), {"@check@8": target}
