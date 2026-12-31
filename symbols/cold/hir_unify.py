"""Cold object recovery from byte-addressed HIR. No debug or header input."""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import InitVar, dataclass
from itertools import groupby
from typing import NamedTuple

from symbols.cold.hir_emit import identifier, layout_names


@dataclass(frozen=True, slots=True)
class FieldAccess:
    func_va: int
    base_var: str
    offset: int
    width: int
    kind: str
    is_store: bool
    stride: int = 0


@dataclass(frozen=True, slots=True)
class CallFlow:
    caller_va: int
    callee_va: int
    caller_var: str
    callee_param_idx: int
    offset_delta: int = 0


@dataclass(frozen=True, slots=True)
class VtableCall:
    func_va: int
    base_var: str
    vptr_offset: int
    slot_offset: int
    arity: int = 0


@dataclass(frozen=True, slots=True)
class AllocSize:
    func_va: int
    var: str
    byte_size: int


@dataclass(frozen=True, slots=True)
class FuncSummary:
    va: int
    name: str
    arch: str
    pointer_size: int
    param_names: tuple[str, ...] = ()
    accesses: tuple[FieldAccess, ...] = ()
    calls: tuple[CallFlow, ...] = ()
    vcalls: tuple[VtableCall, ...] = ()
    allocs: tuple[AllocSize, ...] = ()
    return_kind: str = "int"
    param_types: tuple[str, ...] = ()


class RecoveredField(NamedTuple):
    offset: int
    width: int
    kind: str
    stride: int = 0
    has_overlap: bool = False


class VtableSlot(NamedTuple):
    vptr_offset: int
    index: int
    arity: int


@dataclass(frozen=True)
class RecoveredStruct:
    struct_id: int
    name: str
    pointer_size: int
    min_size: int
    alloc_size: int | None
    fields: tuple[RecoveredField, ...]
    vtable_slots: tuple[VtableSlot, ...]
    member_funcs: tuple[int, ...]

    @property
    def has_overlap(self) -> bool:
        return any(f.has_overlap for f in self.fields)


@dataclass(frozen=True)
class RecoveredSig:
    va: int
    name: str
    return_type: str
    params: tuple[tuple[str, str], ...]  # (name, C type)
    used: InitVar[set[str] | None] = None

    def __post_init__(self, used):
        names = set()
        object.__setattr__(self, "name", identifier(self.name, used if used is not None else set()))
        object.__setattr__(self, "params", tuple((identifier(p, names), typ) for p, typ in self.params))


@dataclass(frozen=True)
class UnifiedTypes:
    structs: tuple[RecoveredStruct, ...]
    signatures: Mapping[int, RecoveredSig]
    node_types: Mapping[tuple[int, str], RecoveredStruct]
    embedded: tuple[CallFlow, ...]


_ID = r"[A-Za-z_]\w*"
_NUM = r"(?:0[xX][0-9a-fA-F]+|\d+)"
_TYPE = r"[\w ]+?(?:\s*\*)*"
_CAST = r"(?:\(\s*(?:(?:const\s+)?(?:(?:unsigned|signed)\s+)?(?:char|u?int8_t|byte)\s*\*|u?intptr_t)\s*\)\s*)?"
_ADDRESS = rf"{_CAST}({_ID})(?:\s*\+\s*({_NUM}))?"
_GROUPED = rf"\(\s*{_ADDRESS}\s*\)"
_BASE = rf"{_CAST}(?:{_GROUPED}|({_ID}))"
_LOAD = rf"\*\s*\(\s*({_TYPE})\s*\*\s*\)\s*{_BASE}"
_ARRAY = rf"\b({_ID})\s*\[\s*{_ID}\s*\*\s*({_NUM})(?:\s*\+\s*({_NUM}))?\s*\]"
_ALLOC = rf"\b({_ID})\s*=\s*(?:\({_TYPE}\)\s*)?(?:malloc|operator_new|operator\s+new)\s*\(\s*({_NUM})\s*\)"
_VCALL = (rf"\(\s*\*\s*\(\s*{_TYPE}\s*\(\s*\*\s*\*\s*\)\s*\([^()]*\)\s*\)"
          rf"\s*\(\s*{_LOAD}\s*(?:\+\s*({_NUM}))?\s*\)\s*\)\s*\(")
_STORE = re.compile(r"\s*(?:(?:<<|>>|[+\-*/%&|^])?=(?!=)|\+\+|--)")
_BUS = re.compile(r"(rd|wr)(8|16|32|64)")
_RETURNS = {"int": "int", "uint": "unsigned int", "float": "float", "double": "double",
            "ptr": "void *", "vptr": "void *", "void": "void"}


def _pointer_size(arch):
    key = re.sub("[-_]", "", arch.lower()).removesuffix("le").removesuffix("be")
    if key in ("x8664", "amd64", "x64", "arm64", "aarch64", "mips64"):
        return 8
    if key in ("x86", "x8632", "i386", "i686", "ppc", "ppc32", "powerpc32", "sh4",
               "mips", "mips32", "mipsr3000", "mipsr5900", "mipsallegrex"):
        return 4
    raise ValueError(f"unknown pointer size for {arch}")


def _type(spelling, ptr):
    t = re.sub(r"\b(const|volatile|static|inline|extern|__cdecl|__fastcall|__stdcall)\b|\s",
               "", spelling.lower())
    if "*" in t or t == "ptr":
        return "ptr", ptr
    if t in ("double", "float", "void"):
        return t, {"double": 8, "float": 4, "void": 0}[t]
    if t in ("uintptr_t", "intptr_t", "size_t"):
        return ("int" if t == "intptr_t" else "uint"), ptr
    if t in ("uint", "unsigned", "signed"):
        return ("int" if t == "signed" else "uint"), 4
    if m := re.fullmatch(r"(?:(?:unsigned|signed|u)?(?:__)?int|i|s|u)(8|16|32|64)(?:_t)?", t):
        return ("uint" if t.startswith("u") else "int"), int(m[1]) // 8
    width = {"char": 1, "short": 2, "int": 4, "long": 4, "longlong": 8,
             "byte": 1, "word": 2, "dword": 4, "qword": 8}.get(re.sub("^(unsigned|signed|u)", "", t))
    if width:
        return ("uint" if t.startswith("u") or t.endswith(("word", "byte")) else "int"), width
    return "bytes", 1


def _scalar(spelling, ptr):
    typ = " ".join(re.sub(r"\b(?:const|volatile|register)\b", "", spelling).split())
    if re.fullmatch(r"(?:u?int(?:8|16|32|64|ptr)_t|size_t|ptrdiff_t|bool|float|double|long double|"
                    r"(?:unsigned |signed )?(?:char|int|(?:short|long|long long)(?: int)?)|signed|unsigned)", typ):
        return typ
    kind, width = _type(typ, ptr)
    return f"{kind}{width*8}_t" if kind in ("uint", "int") else "uintptr_t"


def _arguments(text, start):
    """Split just the outer argument list, keeping nested calls in their own position."""
    args, depth = [], 0
    for i in range(start, len(text)):
        c = text[i]
        if not depth and c in ",)":
            args.append(text[start:i].strip())
            if c == ")":
                return args if args != [""] else []
            start = i + 1
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
    return []


def extract_from_pseudocode(va: int, name: str, pseudocode: str, arch: str,
                            callee_vas: Mapping[str, int] | None = None) -> FuncSummary:
    """Parse explicit byte offsets only. Numbered arguments in fragments default to arg1."""
    ptr = _pointer_size(arch)
    body = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', " ", pseudocode, flags=re.S)
    signature = re.search(rf"(?m)^[ \t]*([\w *]*?)\b{re.escape(name)}\s*\(([^()]*)\)\s*\{{", body)
    ret, params, param_types = "int", (), ()
    if signature:
        ret = _type(signature[1] or "int", ptr)[0]
        decls = [p.strip() for p in signature[2].split(",") if p.strip() not in ("", "void", "...")]
        params = tuple(re.findall(_ID, p)[-1] for p in decls)
        param_types = tuple(p[:p.rfind(n)].strip() for p, n in zip(decls, params))
        body = body[signature.end():]
    accesses, calls, vcalls = [], [], []
    allocs = tuple(AllocSize(va, m[1], int(m[2], 0)) for m in re.finditer(_ALLOC, body))
    for m in re.finditer(_VCALL, body):
        _, base, delta, bare, slot = m.groups()
        vcalls.append(VtableCall(va, base or bare, int(delta or "0", 0), int(slot or "0", 0),
                                 len(_arguments(body, m.end()))))
    for m in re.finditer(_LOAD, body):
        typ, base, delta, bare = m.groups()
        kind, width = _type(typ, ptr)
        if width:
            accesses.append(FieldAccess(va, base or bare, int(delta or "0", 0), width, kind,
                                        bool(_STORE.match(body, m.end()))))
    for m in re.finditer(_ARRAY, body):
        # Index scale is a distance, not evidence for the width of a load.
        accesses.append(FieldAccess(va, m[1], int(m[3] or "0", 0), 1, "bytes",
                                    bool(_STORE.match(body, m.end())), int(m[2], 0)))
    for m in re.finditer(rf"\b({_ID})\s*\(", body):
        bus = _BUS.fullmatch(m[1])
        if not bus and (not callee_vas or m[1] not in callee_vas):
            continue
        for i, arg in enumerate(_arguments(body, m.end())):
            if bus and i:
                break
            if a := re.fullmatch(_ADDRESS, arg) or re.fullmatch(_CAST + _GROUPED, arg):
                offset = int(a[2] or "0", 0)
                if bus:
                    accesses.append(FieldAccess(va, a[1], offset, int(bus[2]) // 8, "uint", bus[1] == "wr"))
                else:
                    calls.append(CallFlow(va, callee_vas[m[1]], a[1], i, offset))
    if not signature:
        numbers = [int(n) for n in re.findall(r"\barg(\d{1,3})\b", body)]
        if numbers:
            params = tuple(f"arg{i}" for i in range(int(0 not in numbers), max(numbers) + 1))
        else:
            local = {a.var for a in allocs}
            names = [a.base_var for a in accesses + vcalls] + [c.caller_var for c in calls]
            params = tuple(dict.fromkeys(n for n in names if n not in local))
    return FuncSummary(va, name, arch, ptr, params, tuple(accesses), tuple(calls), tuple(vcalls),
                       allocs, ret, param_types)


_PRIORITY = {"bytes": 0, "int": 1, "uint": 1, "float": 2, "double": 2, "ptr": 3, "vptr": 4}


def _fields(accesses):
    """Coalesce a connected interval of partial aliases into one opaque byte range."""
    result = []

    def span(a):
        return a.offset, a.width

    for (at, width), observations in groupby(sorted(accesses, key=span), span):
        group = list(observations)
        if at < 0 or width <= 0:
            raise ValueError("field outside object")
        kind = max((a.kind for a in group), key=lambda k: (_PRIORITY[k], k))
        strides = {a.stride for a in group if a.stride > 0}
        stride = strides.pop() if len(strides) == 1 else 0
        if result and at < result[-1].offset + result[-1].width:
            last = result.pop()
            end = max(last.offset + last.width, at + width)
            result.append(RecoveredField(last.offset, end - last.offset, "bytes", has_overlap=True))
        else:
            result.append(RecoveredField(at, width, kind, stride))
    return tuple(result)


def _recover(index, name, ptr, members, accesses, vcalls, sizes):
    slots = defaultdict(set)
    for v in vcalls:
        if v.slot_offset < 0 or v.slot_offset % ptr:
            raise ValueError("invalid vtable slot offset")
        slots[v.vptr_offset, v.slot_offset // ptr].add(v.arity)
        accesses.append(FieldAccess(v.func_va, v.base_var, v.vptr_offset, ptr, "vptr", False))
    fields = _fields(accesses)
    minimum = max((f.offset + f.width for f in fields), default=0)
    alloc = min(sizes) if len(sizes) == 1 and min(sizes) >= max(minimum, 1) else None
    table = tuple(VtableSlot(at, i, min(arities) if len(arities) == 1 else 0)
                  for (at, i), arities in sorted(slots.items()))
    return RecoveredStruct(index, name, ptr, minimum, alloc, fields, table,
                           tuple(sorted({va for va, _ in members})))


def unify_subgraph(summaries: Sequence[FuncSummary]) -> UnifiedTypes:
    """Join identity edges only. Keep shifted flows as separate, inspectable constraints."""
    functions = {s.va: s for s in summaries}
    if len(functions) != len(summaries):
        raise ValueError("duplicate function address")
    parent, shifted = {}, []

    def root(node):
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    evidence = set()
    for s in summaries:
        if s.pointer_size not in (4, 8):
            raise ValueError("invalid pointer size")
        for a in (*s.accesses, *s.vcalls, *s.allocs):
            if a.func_va != s.va:
                raise ValueError("observation belongs to another function")
            var = a.var if isinstance(a, AllocSize) else a.base_var
            evidence.add(root((s.va, var)))
        for c in s.calls:
            if c.caller_va != s.va:
                raise ValueError("call belongs to another function")
            target = functions.get(c.callee_va)
            if not target or not 0 <= c.callee_param_idx < len(target.param_names):
                continue
            if target.pointer_size != s.pointer_size:
                raise ValueError("cross-ABI pointer flow")
            left = root((s.va, c.caller_var))
            right = root((target.va, target.param_names[c.callee_param_idx]))
            if c.offset_delta:
                shifted.append((left, right, c))
            else:
                parent[max(left, right)] = min(left, right)

    # Offset arithmetic alone is also common for scalars. Propagate pointer
    # evidence in both directions after all identity unions have settled.
    neighbors = defaultdict(set)
    for left, right, _ in shifted:
        neighbors[root(left)].add(root(right))
        neighbors[root(right)].add(root(left))
    evidence = {root(node) for node in evidence}
    pending = list(evidence)
    while pending:
        for neighbor in neighbors[pending.pop()] - evidence:
            evidence.add(neighbor)
            pending.append(neighbor)
    embedded = [c for left, _, c in shifted if root(left) in evidence]

    groups, loads, virtual, sizes = (defaultdict(list) for _ in range(4))
    for node in sorted(parent):
        groups[root(node)].append(node)
    for s in summaries:
        for a in s.accesses:
            loads[root((s.va, a.base_var))].append(a)
        for v in s.vcalls:
            virtual[root((s.va, v.base_var))].append(v)
        for alloc in s.allocs:
            sizes[root((s.va, alloc.var))].append(alloc.byte_size)

    structs, types = [], {}
    counts = defaultdict(int)
    for key in sorted(evidence):
        va = key[0]
        counts[va] += 1
        name = f"Struct_{va:08X}" + (f"_{counts[va]}" if counts[va] > 1 else "")
        obj = _recover(len(structs), name, functions[va].pointer_size, groups[key],
                       loads[key], virtual[key], set(sizes[key]))
        structs.append(obj)
        types.update(dict.fromkeys(groups[key], obj))

    signatures = {}
    used = layout_names(structs)
    for va, s in sorted(functions.items()):
        params = []
        for i, p in enumerate(s.param_names):
            obj = types.get((va, p))
            declared = s.param_types[i] if i < len(s.param_types) else ""
            typ = f"struct {obj.name} *" if obj else _scalar(declared, s.pointer_size)
            params.append((p, typ))
        signatures[va] = RecoveredSig(va, s.name, _RETURNS.get(s.return_kind, "int"), tuple(params), used)
    return UnifiedTypes(tuple(structs), signatures, types,
                        tuple(sorted(embedded, key=lambda c: (c.caller_va, c.callee_va, c.caller_var,
                                                               c.callee_param_idx, c.offset_delta))))
