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
    if op == "por" and decoded[2] and decoded[3]:
        _, dst, left, right = decoded
        return dst, ("por128", register(left), register(right))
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
    if expr[0] == "pack64":
        # PCPYLD takes the low doubleword from each source.
        return ("pack64", *(_low_or(x) for x in expr[1:]))
    if expr[0] != "b" or expr[1] not in ("&", "|", "^", "==", "!=", "+", "-", "d+", "d-", "<", "<u"):
        return expr

    def pure(value):
        if not isinstance(value, tuple):
            return True
        return value[0] not in ("ld", "call") and all(pure(x) for x in value[1:])

    def low(x):
        return x[2] if x[0] == "pack64" and pure(x[1]) else _low_or(x)

    return (*expr[:2], low(expr[2]), low(expr[3]))


def _low_or(x):
    """Project POR only at a consumer that discards the upper doubleword."""
    if x[0] != "por128":
        return x
    return ("b", "|", _low_or(x[1]), _low_or(x[2]))


def leaf_preserves(blocks):
    """Return volatile scalar registers provably untouched by a lifted leaf.

    Requires the complete CFG including delay slots. A tail transfer or any
    nested call invalidates this local proof. Exclude ABI result registers.
    """
    available = set(range(4, 16)) | {24, 25} | set(range(33, 52))
    returns = False
    for block in blocks:
        if block.term == ("dead",):
            continue
        if block.term == ("ret",):
            returns = True
        elif block.term[0] not in ("go", "br"):
            return frozenset()
        for op in block.ops:
            if op.k == "set":
                available.discard(op.dst)
            elif op.k not in ("cond", "st"):
                return frozenset()
    return frozenset(available) if returns else frozenset()


def preserved_mask(targets, definitions):
    """Keep definitions only when every possible callee preserves the register."""
    shared = None
    for preserved in targets:
        shared = preserved if shared is None else shared.intersection(preserved)
        if not shared:
            return 0
    mask = 0
    for register_id in shared or ():
        mask |= definitions.get(register_id, 0)
    return mask


def packed_word_leaf(seq):
    """Recover a little-endian word access split around JR's delay slot."""
    if len(seq) != 3 or seq[1] != ("jr", 31):
        return None
    first, last = seq[0], seq[2]
    if not first or len(first) != 4:
        return None
    op, reg, base, offset = first
    if base != 4 or not 0 <= offset <= 32764:
        return None
    if (op, reg) == ("lwr", 2) and last == ("lwl", 2, base, offset + 3):
        body = "int me_X(Field *p) { return p->value; }"
    elif (op, reg) == ("swr", 5) and last == ("swl", 5, base, offset + 3):
        body = "void me_X(Field *p, int x) { p->value = x; }"
    else:
        return None
    pad = f"char pad[{offset}]; " if offset else ""
    return f"#pragma pack(1)\nstruct Field {{ {pad}int value; }};\n#pragma pack()\n{body}\n"


def wide_integer_leaf(seq):
    """Emit candidate C++ for low-bit masks, argument widening and signed differences."""
    if not seq or not seq[0]:
        return None
    if len(seq) == 3 and seq[0] == ("dsll32", 4, 4, 0) and seq[1][0] == "j":
        if seq[2] not in (("dsrl32", 4, 4, 0), ("dsra32", 4, 4, 0)):
            return None
        sign = "unsigned " if seq[2][0] == "dsrl32" else ""
        name = f"fn_{seq[1][1]:x}"
        return (f"int {name}({sign}long long);\n"
                f"int me_X({sign}int a) {{ return {name}(a); }}\n")
    if len(seq) == 6 and seq[0][:3] == ("lw", 3, 4) and seq[1][:3] == ("lw", 2, 4):
        if list(seq[2:]) != [("subu", 2, 3, 2), ("dsll32", 2, 2, 0),
                             ("jr", 31), ("dsra32", 2, 2, 0)]:
            return None
        left, right = seq[0][3], seq[1][3]
        if min(left, right) < 0 or left % 4 or right % 4:
            return None
        return (f"long long me_X(int *a) {{ return (int)((unsigned int)a[{left // 4}]"
                f" - (unsigned int)a[{right // 4}]); }}\n")
    if len(seq) not in (3, 5) or seq[0][0] != "dsll32":
        return None
    _, tmp, arg, shift = seq[0]
    if arg != 4 or not 0 <= shift < 32 or seq[2] != ("dsrl32", tmp, tmp, shift):
        return None
    expr = f"(a & {(1 << (32 - shift)) - 1:#x}ULL)"
    if len(seq) == 3:
        if tmp != 2 or seq[1] != ("jr", 31):
            return None
    else:
        if (tmp != 3 or seq[1][:2] != ("lui", 2) or seq[3] != ("jr", 31)
                or seq[4] != ("or", 2, 3, 2)):
            return None
        high = seq[1][2] & 0xFFFF
        upper = (high - 65536 if high >= 32768 else high) << 16
        expr += f" | {upper & ((1 << 64) - 1):#x}ULL"
    return f"unsigned long long me_X(unsigned long long a) {{ return {expr}; }}\n"


def rebase_stack_value(expr, local, saved_end, frame):
    """Express a frame-base value relative to a local above saved registers.

    The anchor is a layout hypothesis to check by recompilation. Direct
    stack accesses must never be disguised as address calculations.
    """
    if not 0 < saved_end <= local < frame or frame % 16:
        raise ValueError("invalid frame anchor")

    def visit(node):
        if not isinstance(node, tuple) or not node:
            return node
        if node[0] == "ld" and node[2][0] == "spa":
            width = {"b": 1, "B": 1, "h": 2, "H": 2, "w": 4, "W": 4,
                     "f": 4, "q": 8, "Q": 16}.get(node[1])
            if not width or not saved_end <= node[2][1] + node[3] <= frame - width:
                raise ValueError("stack access outside locals")
            return node
        if node == ("spa", 0):
            return ("frame_base", ("spa", local))
        if node[0] == "spa" and not saved_end <= node[1] < frame:
            raise ValueError("unexpected saved register address")
        return tuple(visit(x) for x in node)

    return visit(expr)


def preserve_stack_fields(blocks):
    """Guard against eliminating stores inside an address-taken local.

    In low-optimization code a 16-byte aligned store from an argument
    register can also initialize a later field of an aggregate passed by
    address. Keep the stack representation as a recompilation candidate.
    """
    sp = ("r", 29)
    stores, bases = set(), {}
    for op in blocks[0].ops:
        if op.k == "call":
            return any(address < slot and address in stores
                       for address in bases.values() for slot in stores if slot % 16 == 0)
        if op.k == "st" and op.ex[0] == sp and op.val[0] == "r":
            if 4 <= op.val[1] <= 11 or 44 <= op.val[1] <= 51:
                stores.add(op.ex[1])
        if op.k == "set" and 4 <= op.dst <= 11:
            bases.pop(op.dst, None)
            if op.ex[:2] == ("+i", sp):
                bases[op.dst] = op.ex[2]
    return False
