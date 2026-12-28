"""R5900 candidate lifting rules for the PS2 expression and block emitter."""

# Private IR slot beyond the GPR, FPR, HI/LO pairs and FP condition flag.
ACC = 69
_ACC_OPS = {"adda.s": "f+", "suba.s": "f-", "mula.s": "f*"}
_COMBINE = {"madd.s": "f+", "msub.s": "f-", "madda.s": "f+", "msuba.s": "f-"}


def register(index):
    return ("r", index) if index else ("c", 0)


def extended_set(decoded):
    """Return (destination, expression) or None to defer to the ordinary lifter."""
    op = decoded[0]
    if decoded[:3] == ("mmi", 9, 14):
        _, _, _, dst, high, low = decoded
        return dst, ("pack64", register(high), register(low))
    if op in _ACC_OPS:
        _, left, right = decoded
        return ACC, ("b", _ACC_OPS[op], register(left), register(right))
    if op in _COMBINE:
        if op in ("madda.s", "msuba.s"):
            _, left, right = decoded
            dst = ACC
        else:
            _, dst, left, right = decoded
        product = ("b", "f*", register(left), register(right))
        return dst, ("b", _COMBINE[op], register(ACC), product)
    return None


# The EE is little-endian. A union preserves both lanes without an unsupported
# 128-bit shift in CodeWarrior. The compiler may spill it, so verify the object.
PACK_SOURCE = """union Pair128 {
  u128 value;
  unsigned long long lane[2];
  static u128 pack(unsigned long long hi, unsigned long long lo) {
    Pair128 p;
    p.lane[0] = lo;
    p.lane[1] = hi;
    return p.value;
  }
};
"""


def _based_on_sp(expr):
    if expr == ("r", 30):
        return ("r", 29)
    if isinstance(expr, tuple):
        return tuple(_based_on_sp(item) for item in expr)
    return expr


def frame_alias(blocks):
    """Fold a fixed FP alias only for a single save, establishment and restore.

    Run before ordinary frame removal. A variable stack, a second FP writer,
    or branching around the save or restore must keep the original refusal.
    """
    live = [block for block in blocks if block.term[0] != "dead"]
    if not live or live[-1].term[0] != "ret" or any(b.term[0] == "ret" for b in live[:-1]):
        return False
    if getattr(live[0], "pred", ()):
        return False
    ops = [op for block in live for op in block.ops]
    writes = [op for op in ops if op.k == "set" and op.dst in (29, 30)]
    if len(writes) != 5 or [op.dst for op in writes] != [29, 30, 29, 30, 29]:
        return False
    alloc, setup, reset, restore, free = writes
    if setup not in live[0].ops or reset not in live[-1].ops:
        return False
    if alloc.ex[:2] != ("+i", ("r", 29)) or alloc.ex[2] >= 0:
        return False
    if free.ex != ("+i", ("r", 29), -alloc.ex[2]):
        return False
    if setup.ex != ("r", 29) or reset.ex != ("r", 30):
        return False
    if restore.ex[:3] != ("ld", "Q", ("r", 29)):
        return False
    saves = [op for op in ops if op.k == "st" and op.val == ("r", 30)
             and op.T == "Q" and op.ex == (("r", 29), restore.ex[3])]
    if len(saves) != 1 or not ops.index(alloc) < ops.index(saves[0]) < ops.index(setup):
        return False
    for op in ops[ops.index(setup) + 1:ops.index(reset)]:
        op.ex = _based_on_sp(op.ex)
        op.val = _based_on_sp(op.val)
    live[0].ops.remove(setup)
    live[-1].ops.remove(reset)
    return True


def scalar_pack_operand(expr):
    """Project a packed temporary onto the low lane for scalar GPR consumers.

    An ordinary R5900 integer operation reads at most 64 bits. Do not apply
    this to SQ, POR, calls, or any other whole-register use.
    """
    if expr[0] != "b" or expr[1] not in ("&", "|", "^", "==", "!=", "+", "-", "<", "<u"):
        return expr

    def pure(value):
        if not isinstance(value, tuple):
            return True
        return value[0] not in ("ld", "call") and all(pure(x) for x in value[1:])

    def low(x):
        return x[2] if x[0] == "pack64" and pure(x[1]) else x

    return (*expr[:2], low(expr[2]), low(expr[3]))
