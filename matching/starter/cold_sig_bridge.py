"""Image-local ABI hypotheses for unresolved x86 starter calls only."""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass
from threading import Lock
from weakref import WeakKeyDictionary

from core.onboard.pe_tables import PeTables
from formats.base import BinaryImage
from matching.cxx_source import SourceError, SourceText
from symbols.cold.code import ColdCode, Mem, REGISTERS, written_registers
from symbols.cold.sigs import CDECL, FASTCALL, THISCALL, recover_signatures
from symbols.cold.types import _Recovery

_CALL = re.compile(r"((?:func_0x|WinBody_|fn_(?:0x)?|sub_)([0-9a-fA-F]{4,8}))")
_RET = {"uint32_t": "unsigned int", "uint16_t": "unsigned short", "uint8_t": "unsigned char"}
_CACHE = WeakKeyDictionary()
_LOCK = Lock()


@dataclass(frozen=True)
class CalleeProto:
    convention: str
    stack_bytes: int
    returns: str
    variadic: bool = False
    live_ins: tuple[str, ...] = ()
    can_trim: bool = True

    @property
    def arity(self):
        return self.stack_bytes // 4 + {THISCALL: 1, FASTCALL: 2}.get(self.convention, 0)


@dataclass(frozen=True)
class Win32Tables:
    base: PeTables
    cold_callees: dict[int, CalleeProto]

    def __getattr__(self, key):
        return getattr(object.__getattribute__(self, "base"), key)


def _live_ins(code: ColdCode) -> tuple[str, ...]:
    """Follow entry values along every path until overwritten. Ignore prologue saves."""
    work = [(code.va, frozenset(("eax", "esi", "edi")))]
    visited, found = set(), set()
    while work:
        va, live = work.pop()
        if (va, live) in visited or va not in code.blocks:
            continue
        visited.add((va, live))
        block = code.blocks[va]
        for insn in block.insns:
            op, args = insn.name, insn.ops
            zero = op in ("xor", "sub") and len(args) == 2 and args[0] == args[1]
            for i, arg in enumerate(args):
                if isinstance(arg, Mem):
                    found.update(live.intersection((arg.base, arg.index)))
                elif arg in REGISTERS and not zero:
                    if i == 0 and (op in ("mov", "movzx", "movsx", "lea", "pop") or op.startswith("set")):
                        continue
                    reg = REGISTERS[arg][0]
                    if reg in live and not (op == "push" and reg in ("esi", "edi")):
                        found.add(reg)
            live = live.difference(written_registers(insn))
            if op == "call":
                live = live.difference(("eax",))
            if not live:
                break
        if live:
            work.extend((dest, live) for dest in block.after)
    return tuple(sorted(found))


def _recover(image):
    recovery = _Recovery(image)
    sigs = recover_signatures(recovery.functions, recovery.summaries)
    votes = defaultdict(set)
    for summary in recovery.summaries.values():
        for call in summary.calls:
            if call.cleaned is not None:
                votes[call.target].add(call.cleaned)
            # A frame teardown can discard arguments without an explicit caller cleanup.
            sig = sigs.get(call.target)
            if sig and sig.convention == CDECL and 4 * call.pushed > sig.stack_bytes:
                votes[call.target].update((sig.stack_bytes, 4 * call.pushed))
    return {
        va: CalleeProto(sig.convention, sig.stack_bytes, _RET.get(sig.returns, sig.returns),
                        len(votes[va]) > 1, _live_ins(recovery.functions[va]), sig.exact_bytes)
        for va, sig in sigs.items()
    }


def enrich_cold_callees(image: BinaryImage, tables: PeTables):
    """Return a starter-only view. Never publish inferred signatures to symbol binding."""
    if not isinstance(image, BinaryImage) or image.arch != "x86_32" or tables is None:
        return tables
    with _LOCK:
        if image not in _CACHE:
            _CACHE[image] = _recover(image)
        return Win32Tables(tables, _CACHE[image])


def _fits(src, calls, proto):
    """Only discard plain surplus decompiler operands, never nested calls or updates."""
    if proto.variadic or proto.live_ins or proto.stack_bytes % 4 or proto.stack_bytes > 1024:
        return False
    if proto.convention == CDECL and len({len(args) for _, args in calls}) > 1:
        return False
    for _, args in calls:
        if len(args) < proto.arity or len(args) > proto.arity and not proto.can_trim:
            return False
        for lo, hi in args[proto.arity:]:
            if hi != lo + 1 or src.toks[lo].kind not in ("name", "number"):
                return False
    return True


def resolve_unresolved_calls(body: str, self_name: str, tables, known_decls: set[str]):
    """Use the same declaration and arity at every occurrence of a callee."""
    try:
        src = SourceText(body)
    except SourceError:
        return body, []
    groups = defaultdict(list)
    used = {t.text for t in src.toks} | known_decls
    for i, tok in enumerate(src.toks):
        if tok.text == self_name or tok.text in known_decls or src.word(i + 1) != "(":
            continue
        if match := _CALL.fullmatch(tok.text):
            groups[tok.text, int(match[2], 16)].append((i, src.split(i + 2, src.close[i + 1], ",")))
    edits, decls, counter = [], [], 0
    for (raw, va), calls in groups.items():
        name = raw
        if not raw.startswith("WinBody_"):
            counter += 1
            name = stem = f"helperCall{counter}"
            n = 2
            while name in used:
                name = f"{stem}{n}"
                n += 1
            used.add(name)
        sig = getattr(tables, "fn_sigs_by_va", {}).get(va)
        proto = getattr(tables, "cold_callees", {}).get(va)
        if va in getattr(tables, "withdrawn_vas", ()):
            proto = None
        ret = "float" if sig and "float" in sig[3] else proto.returns if proto else "int"
        if ret == "void" and any(src.word(i - 1) not in (";", "{", "}") for i, _ in calls):
            ret = "int"
        fixed = proto and _fits(src, calls, proto) and not (sig and "..." in sig[4])
        cc = proto.convention if fixed else CDECL
        method = cc == THISCALL
        params = ", ".join(["int"] * (proto.arity - method)) if fixed else "..."
        if method:
            # VC 7.1 reserves the keyword. Non-static members already use this convention.
            decls.append(f"struct {name}Owner {{ {ret} {name}({params}); }};")
        else:
            decls.append(f'extern "C" {ret} {cc} {name}({params});')
        if proto and proto.live_ins:
            decls[-1] += f" /* possible LTCG live-ins: {', '.join(proto.live_ins)} */"
        for i, args in calls:
            end = src.close[i + 1]
            if method:
                edits.append(src.edit(i, i + 2, f"(({name}Owner*)("))
                after = args[0][1]
                if len(args) > 1:
                    edits.append(src.edit(after, after + 1, f"))->{name}("))
                else:
                    edits.append(src.before(end, f"))->{name}("))
            else:
                edits.append(src.edit(i, i + 1, name))
            if fixed and len(args) > proto.arity:
                start = args[proto.arity][0] - int(proto.arity > int(method))
                edits.append(src.edit(start, end, ""))
    return src.with_edits(edits) or body, decls
