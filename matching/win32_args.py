"""Candidate 32-bit MSVC argument layouts for a byte-matching translator.

The decoder supplies reachable instructions, function boundaries and ESP
constraints. These rules suggest source forms and do not establish a prototype.
"""
from dataclasses import dataclass


def entry_reads(instructions):
    """Collect full GPR live-ins in the first basic block of detailed x86 instructions."""
    live = {"eax", "ecx", "edx", "esi", "edi", "ebx", "ebp"}
    found = {}
    for ins in instructions:
        op = ins.mnemonic
        if op in ("call", "ret") or op.startswith("j"):
            break
        reads, writes = ins.regs_access()
        args = ins.operands
        if (op in ("xor", "sub") and len(args) == 2
                and args[0].type == args[1].type == 1 and args[0].reg == args[1].reg):
            reads = ()
        # A nonvolatile save or PUSH ECX reserving a slot is insufficient evidence.
        if op != "push" or ins.op_str not in ("esi", "edi", "ebx", "ebp", "ecx"):
            for reg in reads:
                name = ins.reg_name(reg)
                if name in live:
                    found.setdefault(name, ins.address)
        live.difference_update(ins.reg_name(reg) for reg in writes)
        if not live.intersection(("eax", "ecx", "edx")):
            break
    return found


@dataclass(frozen=True)
class RegisterPair:
    stack_bytes: int

    def arguments(self, read, stack):
        """Use the caller's checked register reader, retaining stack order."""
        if 4 * len(stack) != self.stack_bytes:
            raise ValueError("fastcall cleanup")
        return [read("ecx"), read("edx"), *stack]


def register_pair(reads, returns, *, complete):
    """Only a closed body with unanimous RET operands can supply cleanup."""
    pops = set(returns)
    if not complete or set(reads) != {"ecx", "edx"} or len(pops) != 1:
        return None
    size = pops.pop()
    if size < 0 or size > 128 or size % 4:
        return None
    return RegisterPair(size)


def caller_discard(signature, slots, following):
    """Recognize a single immediate POP after ESP solving for a direct cdecl call."""
    return (signature == (False, 0) and slots == 1 and following is not None
            and following.mnemonic == "pop" and following.op_str == "ecx")
