"""Win32 frame layout helpers for the register-based C++ emitter."""
from dataclasses import dataclass


@dataclass(frozen=True)
class StackField:
    base: int
    displacement: int
    size: int

    def render(self, word, address=False):
        """Use the same backing word for every overlapping access."""
        if self.displacement:
            ptr = f"((B*)&{word} + {self.displacement})"
            if address:
                return "(U)" + ptr
            return "*" + ("(H*)" if self.size == 2 else "") + ptr
        if address:
            return "(U)&" + word
        if self.size == 4:
            return word
        return ("*(B*)&" if self.size == 1 else "*(H*)&") + word


def stack_field(offset, size, address=False):
    """Entry ESP points to the return address and arguments start at +4."""
    if size not in (1, 2, 4):
        return None
    base = offset // 4 * 4
    displacement = offset - base
    if base == 0 or (not address and displacement + size > 4):
        return None
    return StackField(base, displacement, size)


def fixed_allocation(seq):
    """Locate one fixed block below entry ESP, before pushes or transfers."""
    for ins in seq:
        if ins.mnemonic == "sub" and ins.op_str.startswith("esp,"):
            value = ins.operands[1]
            if value.type == 2 and 4 <= value.imm <= 65536 and not value.imm % 4:
                return value.imm
            return 0
        if (ins.mnemonic in ("push", "pop", "call", "ret", "leave", "enter")
                or ins.mnemonic.startswith("j") or ins.op_str.startswith("esp,")):
            break
    return 0


def stack_bound(seq):
    """Conservative ceiling from explicit pushes and constant stack reserves."""
    bound = 0
    for i in seq:
        if i.mnemonic == "push":
            bound += 4
        elif i.mnemonic == "sub" and i.op_str.startswith("esp,"):
            operand = i.operands[1]
            if operand.type == 2 and 0 < operand.imm <= 65536:
                bound += operand.imm
    return max(1024, bound)


def receiver_argument(seq, index, depth):
    """A callee consuming one just-pushed ECX can receive this as an argument."""
    if index + 1 >= len(seq):
        return False
    push, call = seq[index:index + 2]
    return (push.mnemonic == "push" and push.op_str == "ecx" and call.mnemonic == "call"
            and push.address + push.size == call.address
            and depth.get(call.address) == depth[push.address] + 4
            and depth.get(call.address + call.size) == depth[push.address])


def loop_entry(seq, edges, index, defined):
    """Recover live-ins at a loop prefix initially skipped by a forward jump.

    Use only values defined on entry that survive every path to a backedge.
    The emitter validates reads after the merge and verifies the compiled body.
    """
    if not 0 < index < len(seq):
        return None
    jump = seq[index - 1]
    if jump.mnemonic != "jmp" or len(edges[jump.address]) != 1:
        return None
    start = seq[index].address
    header = edges[jump.address][0]
    back = [i.address for i in seq[index:] if start in edges[i.address]]
    if not back or not start < header <= max(back):
        return None
    end = max(back)
    if header not in {i.address for i in seq[index:] if i.address <= end}:
        return None
    live = set(defined)
    for i in seq:
        if not start <= i.address <= end:
            if i is not jump and any(start <= dst <= end for dst in edges[i.address]):
                return None
        elif i.mnemonic == "call":
            live.difference_update({"eax", "ecx", "edx"})
            live.difference_update(f"xmm{n}" for n in range(8))
        elif i.mnemonic == "pop":
            live.discard(i.op_str)
    return live


def deferred_words(following, depth, pending, labels):
    """Infer how many earlier pushes the next callee consumes.

    The outer call may receive pushes on both sides of an inner no-pop
    call. Only count a contiguous suffix at the current ESP. Reject joins,
    stack pivots and explicit cleanup before that outer call.
    """
    if not following or not pending:
        return 0
    initial = depth[following[0].address]
    pushes = 0
    for i in following:
        if (i.address in labels or i.mnemonic.startswith(("j", "loop"))
                or i.mnemonic in ("leave", "ret", "pop", "enter")
                or i.op_str.startswith("esp,")):
            return 0
        if depth[i.address] != initial + 4 * pushes:
            return 0
        if i.mnemonic == "push":
            pushes += 1
        if i.mnemonic == "call":
            after = depth.get(i.address + i.size)
            if after is None or after >= initial or (initial - after) % 4:
                return 0
            words = (initial - after) // 4
            return words if words <= pending else 0
    return 0
