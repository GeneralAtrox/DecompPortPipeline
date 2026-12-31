"""Little-endian SH-4 single-precision lifting. No translator or source-text stage."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from arch.sh_insns import branch_of, pool_load

from .idioms import fold_hir_division
from .sh4_ops import Value, _decode, _read, const

GPRS = tuple(f"r{i}" for i in range(4, 8))
FPRS = tuple(f"fr{i}" for i in range(4, 12))
_VOLATILE = ("r0", "r1", "r2", "r3", *GPRS, "fr0", "fr1", "fr2", "fr3", *FPRS, "T", "mach", "macl", "fpul", "pr")


@dataclass
class Block:
    pc: int
    values: list[Value] = field(default_factory=list)
    edges: tuple[int, ...] = ()
    condition: Value | None = None
    result: Value | None = None
    state: dict = field(default_factory=dict, repr=False)
    inputs: dict = field(default_factory=dict, repr=False)
    result_reads: set[Value] = field(default_factory=set, repr=False)
    calls: dict[Value, set[str]] = field(default_factory=dict, repr=False)
    restores: list[Value] = field(default_factory=list, repr=False)
    read_pr: bool = False
    rts_pr: Value | None = field(default=None, repr=False)
    last_result: str | None = None


@dataclass
class Sh4HirFunction:
    va: int
    blocks: dict[int, Block] = field(default_factory=dict)
    param_regs: tuple[str, ...] = ()
    field_accesses: set[tuple[str, int]] = field(default_factory=set)
    callees: set[int] = field(default_factory=set)
    return_kind: str = "void"
    unsupported_opcodes: list[tuple[int, int]] = field(default_factory=list)
    pool_words: set[int] = field(default_factory=set)
    unused_params: frozenset[str] = frozenset()


def address(v):
    offset = 0
    while v.op == "+" and v.args[1].op == "const":
        offset += v.args[1].args[0]
        v = v.args[0]
    return v, offset


def _available(b):
    return {k for k in GPRS + FPRS if k in b.state and b.state[k].op != "clobber"}


def _call(b, target, result=None):
    # Snapshot before killing the registers. Resolve prefix lengths after CFG discovery.
    if result not in (None, "int", "float", "void"):
        raise ValueError(f"unsupported SH-4 callee return kind: {result}")
    touched = _available(b)
    call = Value("call", (target, *(_read(b, k) for k in GPRS + FPRS)), result or "int")
    b.calls[call] = touched
    b.values.append(call)
    for k in _VOLATILE:
        b.state[k] = Value("clobber", (call, k))
    if result == "float":
        b.state["fr0"] = call
    elif result != "void":
        b.state["r0"] = call
        if result is None:
            b.state["fr0"] = Value("call_fresult", (call,), "float")
    b.last_result = result or "int"


def _propagate_args(blocks):
    """Only the first call in each block can see arguments from predecessors."""
    outgoing = {pc: _available(b) for pc, b in blocks.items()}
    work = list(blocks)
    while work:
        pc = work.pop()
        for dst in blocks[pc].edges:
            calls = blocks[dst].calls
            if calls:
                next(iter(calls.values())).update(outgoing[pc])
            elif not outgoing[pc] <= outgoing[dst]:
                outgoing[dst].update(outgoing[pc])
                work.append(dst)


def abi_counts(regs):
    """Each argument bank extends through its highest occupied ABI slot."""
    return tuple(max((i for i, k in enumerate(bank, 1) if k in regs), default=0)
                 for bank in (GPRS, FPRS))


def _actuals(call, touched, arities):
    target, *args = call.args
    counts = arities.get(target.args[0]) if target.op == "const" else None
    if counts is None:
        counts = abi_counts(touched)
    g, f = (counts, 0) if isinstance(counts, int) else counts
    if not (0 <= g <= len(GPRS) and 0 <= f <= len(FPRS)):
        raise ValueError("unsupported SH-4 call arity")
    return (target, *args[:g], *args[len(GPRS):len(GPRS)+f])


def _ssa(fn, exits, arities, returns):
    """Demand-driven phi placement. An input never read in a successor needs no phi."""
    _propagate_args(fn.blocks)
    # Call-only fragments can omit the frame. Explicit PR traffic requires
    # proof at every RTS. An untouched block inherits its incoming link, even
    # when the slot has since overwritten the block's final register state.
    prove_pr = any(b.read_pr or b.restores for b in fn.blocks.values())
    if prove_pr:
        for b in returns:
            if b.rts_pr is None:
                b.rts_pr = b.inputs.setdefault("pr", Value("input"))
    preds = {pc: [] for pc in fn.blocks}
    preds[fn.va].append(None)
    for b in fn.blocks.values():
        for dest in b.edges:
            preds[dest].append(b.pc)
    params = {}
    todo = list(fn.blocks.values())
    done = set()
    while todo:
        b = todo.pop()
        for key, v in list(b.inputs.items()):
            if v in done:
                continue
            done.add(v)
            incoming = []
            for p in preds[b.pc]:
                if p is None:
                    arg = params.setdefault(key, Value("param", (key,), v.kind))
                else:
                    parent = fn.blocks[p]
                    if key not in parent.state:
                        todo.append(parent)
                    arg = _read(parent, key)
                    if key.startswith("stack") and arg.op == "input":
                        arg.kind = v.kind
                incoming.append((p, arg))
            v.op, v.args = "phi", tuple(incoming)
    aliases = {}

    def resolve(v):
        path = []
        while v in aliases:
            path.append(v)
            v = aliases[v]
        for p in path:
            aliases[p] = v
        return v

    changed = True
    while changed:
        changed = False
        for v in done - aliases.keys():
            choices = {resolve(a) for _, a in v.args} - {v}
            if len(choices) == 1:
                aliases[v] = choices.pop()
                changed = True
    # Both hardware return registers refer to one effect. Select the ABI once,
    # including reads discovered while wiring successor inputs to predecessors.
    reads = set().union(*(b.result_reads for b in fn.blocks.values()))
    for v in reads:
        if v.op == "call_fresult":
            call, = v.args
            if call in reads:
                raise ValueError("ambiguous SH-4 call return registers")
            call.kind = "float"
            aliases[v] = call
    if (prove_pr or "pr" in params) and any(
            b.rts_pr is None or resolve(b.rts_pr) is not params.get("pr") for b in returns):
        raise ValueError("unproven procedure register at rts")
    live, todo = set(), []
    for b in fn.blocks.values():
        if any(resolve(v) is not params.get("pr") for v in b.restores):
            raise ValueError("unproven procedure register restore")
        b.rts_pr = None
        b.restores.clear()
        for v in b.values:
            v.args = tuple(resolve(a) for a in v.args)
            if v.op == "call":
                v.args = _actuals(v, b.calls[v], arities)
        if b.pc in exits and fn.return_kind != "void":
            b.result = resolve(b.state["fr0" if fn.return_kind == "float" else "r0"])
            todo.append(b.result)
        if b.condition:
            b.condition = resolve(b.condition)
            todo.append(b.condition)
        todo.extend(v for v in b.values if v.op in ("store", "call"))
    for b in fn.blocks.values():
        for v in reversed(b.values):
            fold_hir_division(v)
    while todo:
        v = todo.pop()
        if v.op == "clobber":
            raise ValueError(f"caller-saved register read after call: {v.args[1]}")
        if v in live or v.op in ("const", "param"):
            live.add(v)
            continue
        live.add(v)
        if v.op == "phi":
            v.args = tuple((p, resolve(a)) for p, a in v.args)
            todo.extend(a for _, a in v.args)
        else:
            todo.extend(v.args)
    for v in live:
        if v.op in ("load", "store"):
            base, off = address(v.args[0])
            if base.op == "param":
                fn.field_accesses.add((base.args[0], off))
        if v.op == "call" and v.args[0].op == "const":
            fn.callees.add(v.args[0].args[0])
    for b in fn.blocks.values():
        b.values = [v for v in (*b.inputs.values(), *b.values) if v in live]
        b.inputs.clear()
        b.state.clear()
        b.calls.clear()
        b.result_reads.clear()
    regs = {k for k, v in params.items() if v in live}
    if regs - set(GPRS + FPRS):
        raise ValueError(f"non-ABI live-in: {sorted(regs)}")
    g, f = abi_counts(regs)
    fn.param_regs = GPRS[:g] + FPRS[:f]
    fn.unused_params = frozenset(fn.param_regs) - regs


def lift_sh4(va: int, code: bytes, image_read: Callable[[int, int], bytes] | None = None,
             *, return_kind: str | None = None,
             callee_arities: Mapping[int, int | tuple[int, int]] | None = None,
             callee_returns: Mapping[int, str] | None = None) -> Sh4HirFunction:
    """Lift reachable code. Callee arities count GPRs or (GPRs, FPRs) by target VA."""
    fn = Sh4HirFunction(va)
    returns = []
    tail_kinds = set()
    work, exits, seen = [va], set(), set()
    targets, pending, visited = {va}, [va], set()
    # Discover leaders by following control flow. Never scan through a return into a pool.
    while pending:
        at = pending.pop()
        while va <= at <= va+len(code)-2 and at not in visited and at not in fn.pool_words:
            visited.add(at)
            raw = int.from_bytes(code[at-va:at-va+2], "little")
            if lit := pool_load(raw, at):
                fn.pool_words.update(range(lit.address, lit.address+lit.width, 2))
            br = branch_of(raw, at)
            if br and br.target is not None and not br.is_call:
                targets.add(br.target)
                pending.append(br.target)
            if br and not br.falls_through:
                break
            at += 4 if br and br.delayed else 2

    def word(pc):
        i = pc-va
        if i < 0 or i+2 > len(code) or pc in fn.pool_words:
            raise ValueError
        seen.add(pc)
        return int.from_bytes(code[i:i+2], "little")

    def decode(pc, w):
        value = None
        if lit := pool_load(w, pc):
            a, width = lit.address, lit.width
            value = a
            if width:
                fn.pool_words.update(range(a, a+width, 2))
                if seen & fn.pool_words:
                    raise ValueError
                data = code[a-va:a-va+width] if va <= a <= va+len(code)-width else (
                    image_read(a, width) if image_read else None)
                if not data or len(data) != width:
                    raise ValueError
                value = int.from_bytes(data, "little", signed=width == 2)
        previous = b.state.get("r0"), b.state.get("fr0")
        _decode(b, w, value, slots)
        for reg, old, kind in zip(("r0", "fr0"), previous, ("int", "float")):
            result = b.state.get(reg)
            if result is not old and result is not b.inputs.get(reg):
                b.last_result = kind

    depths, slots = {va: 0}, {}
    while work:
        pc = work.pop()
        if pc in fn.blocks:
            continue
        fn.blocks[pc] = b = Block(pc)
        b.state["sp"] = depths[pc]
        w = -1
        try:
            while True:
                w = word(pc)
                br = branch_of(w, pc)
                if not br:
                    decode(pc, w)
                    if pc + 4 > va + len(code):
                        # Attribute truncated fallthrough to the instruction requiring it.
                        raise ValueError("missing fallthrough")
                    pc += 2
                    if pc not in targets:
                        continue
                    b.edges = (pc,)
                    break
                if br.kind in ("rte", "braf", "bsrf"):
                    raise ValueError
                target = _read(b, f"r{br.register}") if br.register is not None else const(br.target)
                if br.kind[:2] in ("bt", "bf"):
                    b.condition = _read(b, "T")
                # RTS latches its target and BSR/JSR write the link before the slot.
                call_pr = None
                if br.kind == "rts":
                    b.rts_pr = b.state.get("pr")
                    returns.append(b)
                elif br.is_call:
                    call_pr = Value("clobber", (const(pc), "pr"))
                    b.state["pr"] = call_pr
                if br.delayed:
                    pc += 2
                    w = word(pc)
                    decode(pc, w)
                if call_pr is not None and b.state.get("pr") is not call_pr:
                    b.restores.append(call_pr)
                pc += 2
                if br.kind == "rts":
                    exits.add(b.pc)
                elif br.kind == "jmp" and target.op == "const" and va <= target.args[0] < va+len(code):
                    if target.args[0] & 1 or target.args[0] in seen - targets:
                        raise ValueError
                    targets.add(target.args[0])
                    b.edges = (target.args[0],)
                elif br.kind == "jmp":
                    b.rts_pr = b.state.get("pr")
                    returns.append(b)
                    kind = (callee_returns or {}).get(target.args[0]) if target.op == "const" else None
                    if kind is not None:
                        tail_kinds.add(kind)
                    _call(b, target, kind)
                    exits.add(b.pc)
                elif br.is_call:
                    kind = (callee_returns or {}).get(target.args[0]) if target.op == "const" else None
                    _call(b, target, kind)
                    if pc not in targets:
                        continue
                    b.edges = (pc,)
                elif b.condition:
                    b.edges = (br.target, pc) if br.kind.startswith("bt") else (pc, br.target)
                else:
                    b.edges = (br.target,)
                break
            for edge in b.edges:
                if depths.setdefault(edge, b.state["sp"]) != b.state["sp"]:
                    raise ValueError
                work.append(edge)
        except (ValueError, IndexError, KeyError):
            fn.unsupported_opcodes.append((pc, w))
    if not fn.unsupported_opcodes:
        # Without a signature the ABI result is a hint. Prefer the last
        # result write in an exit block over earlier scratch values.
        kinds = {fn.blocks[e].last_result for e in exits} - {None}
        kinds = kinds or {b.last_result for b in fn.blocks.values()}
        fn.return_kind = return_kind or ("float" if "float" in kinds else "int" if "int" in kinds else "void")
        if tail_kinds and (tail_kinds != {fn.return_kind} or fn.return_kind not in ("int", "float", "void")):
            raise ValueError("incompatible SH-4 tail return kind")
        for pc in exits:
            if fn.return_kind != "void":
                _read(fn.blocks[pc], "fr0" if fn.return_kind == "float" else "r0")
        _ssa(fn, exits, callee_arities or {}, returns)
    return fn
