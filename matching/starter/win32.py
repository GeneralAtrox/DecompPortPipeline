"""VC71 member drafts from checked starts, Mac signature hints and local call instructions."""
from __future__ import annotations

import re
from collections import defaultdict

from core.headers.members import KEYWORDS
from core.headers.parse import split_commas
from matching.starter.names import name_for, pretty_name
from matching.starter.signature import prototype_of
from matching.starter.win32_tables import (
    fix_ghidra_artifacts,
    resolve_globals,
    resolve_unresolved_calls,
    resolve_virtual_calls,
    sized_struct_decl,
)

_METHOD = re.compile(r"([A-Za-z_]\w*)::([A-Za-z_]\w*)\(([^()]*)\)( const)?")
_TYPE = re.compile(r"(?:const )?(?:(?:unsigned|signed) )?([A-Za-z_]\w*)(?: const)?([*&]*)")
_LOAD = re.compile(r"\*\((u?int(?:8|16|32)_t|int|float) \*\)\(\(int\)this \+ (0x\w+|\d+)\)")
_SLOT = re.compile(r"\(\*\*\(code \*\*\)\(\*(\w+) \+ (0x[\da-f]+|\d+)\)\)\(([^()]*)\)")
_LEA = re.compile(r"ecx, \[\w+ \+ (0x[\da-f]+|\d+)\]")


def _signature(row):
    match = _METHOD.fullmatch(row["signature"])
    if not match:
        return None
    owner, method, args, cv = match.groups()
    types = [a.strip() for a in split_commas(args) if a.strip() != "void"]
    if any(not _TYPE.fullmatch(t) for t in types) or owner in KEYWORDS or method in KEYWORDS:
        return None
    return owner, method, types, cv or ""


def _declare(types, forward, values):
    for t in types:
        match = _TYPE.fullmatch(t)
        if not match or match[1] in KEYWORDS or re.fullmatch(r"u?int\d+_t", match[1]):
            continue
        (forward if match[2] else values).add(match[1])


def _parameters(params, types, owner, body, cast_scalars=False):
    # A fastcall draft can omit unused stack slots. Its first ECX parameter
    # is the receiver, independent of how many arguments the Mac method has.
    mapping, listed, used, bridges = {}, [], set(KEYWORDS) | {owner}, []
    if params:
        p0 = params[0]
        p0_t = p0.before.strip()
        if cast_scalars and p0_t in ("uint32_t", "int", "unsigned int"):
            mapping[p0.name] = "((unsigned int)this)"
        elif cast_scalars and p0_t.endswith("*") and not re.search(r"\b" + re.escape(p0.name) + r"\s*\[", body):
            bridges.append(f"  {p0_t} raw_this = ({p0_t})this;")
            mapping[p0.name] = "raw_this"
        else:
            mapping[p0.name] = "this"
    for i, kind in enumerate(types):
        stem = name_for(kind)
        name = "other" if kind == owner + "*" else stem
        while name in used:
            name += "2"
        used.add(name)
        listed.append(kind + " " + name)
        if i + 1 < len(params):
            p = params[i + 1]
            pt = p.before.strip()
            is_int_draft = pt in ("uint32_t", "int", "unsigned int") and not p.after
            is_ptr_draft = pt.endswith("*") and not p.after
            if cast_scalars and (is_int_draft or is_ptr_draft) and ("*" in kind or "&" in kind):
                local = f"raw_{name}"
                while local in used:
                    local += "2"
                used.add(local)
                src_expr = f"&{name}" if "&" in kind else name
                target_t = pt if is_ptr_draft else "unsigned int"
                bridges.append(f"  {target_t} {local} = ({target_t}){src_expr};")
                mapping[p.name] = local
            else:
                mapping[p.name] = name
    # Declare any extra Zword parameters (e.g. hidden sret pointer) that Mac signature omits.
    if cast_scalars:
        for p in params[1 + len(types) :]:
            if p.name and p.name not in mapping and re.search(rf"\b{re.escape(p.name)}\b", body):
                pt = p.before.strip() or "unsigned int"
                bridges.append(f"  {pt} {p.name} = 0;")
        if not any(p.name == "ecx" for p in params) and re.search(r"\becx\b", body):
            mapping["ecx"] = "((unsigned int)this)"
    body = re.sub(r"\b\w+\b", lambda m: mapping.get(m[0], m[0]), body)
    if bridges:
        body = body.replace("{", "{\n" + "\n".join(bridges), 1)
    return ", ".join(listed), body


class _Overlap(ValueError):
    pass


def _layout(fields):
    end, lines = 0, []
    for n, (at, (size, decl)) in enumerate(sorted(fields.items())):
        if at < end or size <= 0:
            raise _Overlap(at)
        if at > end:
            lines.append(f"unsigned char reserved{n}[{at-end}];")
        lines.append(decl + ";")
        end = at + size
    return " ".join(lines)


def _offsets(body, fields, tables):
    def member(at, kind, size):
        name = "member" + str(len(fields) + 1)
        width, decl = fields.setdefault(at, (size, f"{kind} {name}"))
        if width != size or decl.rsplit(" ", 1)[0] != kind:
            raise _Overlap(at)
        return decl.split()[-1]

    def load(m):
        width = re.search(r"\d+", m[1])
        return member(int(m[2], 0), m[1], int(width[0]) // 8 if width else 4)

    # A second load through an indexed word makes the first a pointer.
    nested = r"\*\((float|int) \*\)\((this\[(0x[\da-f]+|\d+)\]) \+ (0x[\da-f]+|\d+)\)"
    for n, (kind, base, index, offset) in enumerate(re.findall(nested, body)):
        record = f"Component{n+1}"
        table = _layout({int(offset, 0): (4, kind + " value")})
        tables.append(f"struct {record} {{ {table} }};")
        name = member(int(index, 0)*4, record+"*", 4)
        body = body.replace(f"*({kind} *)({base} + {offset})", name+"->value").replace(base, name)
    body = _LOAD.sub(load, body)
    return re.sub(r"\bthis\[(0x[\da-f]+|\d+)\]", lambda m: member(int(m[1], 0)*4, "int", 4), body)


def _virtual(body, result):
    # __thiscall cannot be spelled in VC71. A single __fastcall argument
    # passes the receiver in ECX for virtual slots with no stack arguments.
    slots = {}

    def dispatch(m):
        obj, offset, arguments = m.groups()
        index = int(offset, 0)
        if arguments:
            return m[0]
        name = slots.setdefault(index, f"invoke{len(slots)+1}")
        table = "methods" if obj == "this" else f"((Dispatch*){obj})->methods"
        return f"{table}->{name}({obj})"

    body = _SLOT.sub(dispatch, body)
    if not slots:
        return body, []
    kind = "float" if result == "float" else "unsigned int"
    table = _layout({at: (4, f"{kind} (__fastcall *{name})(const void*)") for at, name in slots.items()})
    declarations = [f"struct Methods {{ {table} }};"]
    if "((Dispatch*)" in body:
        declarations.append("struct Dispatch { Methods *methods; };")
    return body, declarations


def _direct(body, calls, instructions, methods, fields, forward, values, result, owner, flexible=False):
    for i, ins in enumerate(instructions):
        if ins.mnemonic not in ("call", "jmp") or not ins.op_str.startswith("0x"):
            continue
        row = calls.get(int(ins.op_str, 16))
        if not row or not (sig := _signature(row)):
            continue
        target, method, types, cv = sig
        if method == target or method.startswith("~"):
            continue
        symbol = row["name"]
        proto = prototype_of(symbol, pretty_name(symbol), ()) if symbol.startswith("?") else None
        ret = proto.result if proto else "int"
        _declare([*types, ret], forward, values)
        decl = f"{ret} {method}(...){cv};" if flexible else f"{ret} {method}({', '.join(types)}){cv};"
        methods[target].add(decl)
        obj = "this" if target == owner else f"(({target}*)this)"
        if i and instructions[i-1].mnemonic == "lea" and (m := _LEA.fullmatch(instructions[i-1].op_str)):
            at = int(m[1], 0)
            component = (1, f"{target} component")
            if fields.setdefault(at, component) != component or len(fields) > 1:
                raise _Overlap(at)
            obj = "(&component)"
        if ins.mnemonic == "jmp" and i == len(instructions)-1 and not types and proto:
            # Ghidra may inline the tail destination past the indexed end.
            result = ret
            body = re.sub(r"return [^;]+;\s*}$", f"return {obj}->{method}();\n}}", body)
            if "*" in ret:
                body = re.sub(r"return (\w+);", rf"return ({ret})\1;", body)
            continue
        for called in dict.fromkeys([pretty_name(symbol), f"{target}::{method}"]):
            pattern = rf"\b{re.escape(called)}\(([^();]*)\)"
            if not (found := re.search(pattern, body)):
                continue
            if not found[1] and len(types) == 1 and i and instructions[i-1].op_str == "ecx, eax":
                # A pushed argument survives an intervening zero-argument
                # virtual call. Ghidra attaches it to that call instead.
                prior = re.search(r"(\(\*\*\(code \*\*\)\([^;]+\)\))\((\w+)\);\s*(\w+\s*=\s*)$", body[:found.start()])
                if prior:
                    arg = f"({types[0]}){prior[2]}"
                    body = (body[:prior.start()] + prior[3] + f"(({target}*){prior[1]}())->{method}({arg})"
                            + body[found.end():])
                    break
            body = re.sub(pattern, rf"{obj}->{method}(\1)", body)
            break
    return body, result


def member_draft(row, result, params, body, calls, instructions, tables=None):
    try:
        return _member_draft(row, result, params, body, calls, instructions, tables)
    except _Overlap:
        return None


def _member_draft(row, result, params, body, calls, instructions, tables=None):
    if not (sig := _signature(row)):
        return None
    owner, _, types, cv = sig
    method = row["name"]  # the verifier looks for the work ID
    result = {"float10": "float", "bool": "int"}.get(result, result)
    body = re.sub(r"\bfloat10\b", "float", body)
    listed, body = _parameters(params, types, owner, body, cast_scalars=tables is not None)
    forward, values, fields, methods = set(), set(), {}, defaultdict(set)
    _declare(types, forward, values)
    body, result = _direct(body, calls, instructions, methods, fields, forward, values, result, owner, flexible=tables is not None)
    body, vtables = resolve_virtual_calls(body, result, owner, tables) if tables is not None else _virtual(body, result)
    if vtables:
        if 0 in fields:
            raise _Overlap(0)
        fields[0] = (4, "Methods *methods")
    body = _offsets(body, fields, vtables)
    global_decls, call_decls = [], []
    if tables is not None:
        body, global_decls = resolve_globals(body, tables)
        known = {method, *(m.split("(")[0].split()[-1] for ms in methods.values() for m in ms)}
        body, call_decls = resolve_unresolved_calls(body, method, tables, known)
    head = f"{result} {owner}::{method}({listed}){cv}"
    methods[owner].add(f"{result} {method}({', '.join(types)}){cv};")
    complete = sorted((forward & values) - methods.keys())
    value_decls = [f"typedef int {name};" for name in sorted(values - forward - methods.keys())]
    fwd_only = sorted((forward | methods.keys()) - set(complete))
    fwd_decls = []
    for name in fwd_only:
        if name in methods:
            fwd_decls.append(f"struct {name};")
        elif tables is not None:
            deref = bool(re.search(rf"\b{re.escape(name)}\b[^;]*\*\s*(\w+)", listed) and ("->" in body or "[" in body))
            fwd_decls.append(sized_struct_decl(name, tables, deref))
        else:
            fwd_decls.append(f"struct {name};")
    decls = [
        *value_decls,
        *(f"struct {name} {{ int value; }};" for name in complete),
        *fwd_decls,
    ]
    for name in sorted(methods, key=lambda x: x == owner):
        data = _layout(fields) if name == owner else ""
        decls.append(f"struct {name} {{ {data} {' '.join(sorted(methods[name]))} }};")
    out = "\n".join([*vtables, *decls, *global_decls, *call_decls, head, body])
    return fix_ghidra_artifacts(out, fn_head=head, ret_type=result) if tables is not None else out
