"""Render typed semantic C directly from the SH-4 graph or C-like Zword output."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Mapping

from .idioms import FieldInfo, FieldMap, member_for, rename_identifiers, simplify_semantic_c, typed_accesses
from .regions import Regions
from .sh4_hir import Sh4HirFunction, address

_HEADERS = "#include <stdint.h>\n#include <math.h>\n"
_REG = re.compile(r"(?:r\d+[dwb]?|fr?\d+|[er](?:ax|bx|cx|dx|si|di|bp|sp)|"
                  r"[xwatvs]\d+|[xyz]mm\d+|arg\d+)$")
_SIGNATURE = re.compile(r"(?m)^([ \t]*(?:\w+[\t *]+)+)(\w+)\s*\(([^()]*)\)\s*\{")
_IDENT = re.compile(r"\b[A-Za-z_]\w*\b")
_UNSIGNED = ("uint32_t", "unsigned", "unsigned int")


def _names(keys, objects, used):
    result = {}
    for key in keys:
        if not _REG.fullmatch(key):
            continue
        stem = "obj" if key in objects else "value" if key.startswith("fr") else "param"
        name, i = stem, 1
        while name in used:
            i += 1
            name = stem + str(i)
        used.add(name)
        result[key] = name
    return result


def _struct(tag, members, decls):
    decls.append(f"struct {tag} {{")
    cursor = 0
    for off, (kind, member) in sorted(members.items()):
        width = {"char": 1, "short": 2, "float": 4, "double": 8, "int": 4,
                 "unsigned": 4, "unsigned int": 4}.get(kind)
        if m := re.fullmatch(r"u?int(8|16|32|64)_t", kind):
            width = int(m[1]) // 8
        if not width or off < cursor or off % width:
            raise ValueError("cannot infer field layout, provide param_types")
        if off > cursor:
            decls.append(f"    uint8_t pad{cursor}[{off-cursor}];")
        decls.append(f"    {kind} {member};")
        cursor = off+width
    decls.append("};")
    return f"struct {tag} *"


def _zword(text, name, fields, types, callees, globals_, return_type):
    """Use the supplied declarations as the type authority. Keep non-placeholder names."""
    sig = _SIGNATURE.search(text)
    args = {}
    if sig:
        for arg in sig[3].split(","):
            if arg.strip() in ("", "void"):
                continue
            key = re.search(r"\w+$", arg.strip())[0]
            args[key] = arg.strip()[:-len(key)].strip()
    else:
        args.update(types)
    objects = {k for k, _ in fields}
    identifiers = dict.fromkeys([*args, *_IDENT.findall(text)])
    names = _names(args, objects, set(identifiers) | set(globals_.values()) | set(callees.values()))
    if "obj" in objects and "obj" not in identifiers:
        candidates = [k for k in args if "*" in types.get(k, args[k])]
        if len(candidates) == 1 or len(args) == 1:
            names[(candidates or list(args))[0]] = "obj"
    decls, layouts = [], defaultdict(dict)
    for _, kind, base, offset, _ in typed_accesses(text):
        member = member_for(fields.get((base, offset), fields.get((names.get(base), offset))), kind)
        if member:
            layouts[base][offset] = kind, member
    for key, typ in args.items():
        args[key] = types.get(key, types.get(names.get(key), typ))
        if key in layouts and ("*" not in args[key] or args[key].replace(" ", "") in ("void*", "char*")):
            tag = f"{name or (sig[2] if sig else 'decompiled')}_{names.get(key, key)}"
            args[key] = _struct(tag, layouts[key], decls)
    params = ", ".join(f"{typ} {k}" for k, typ in args.items()) or "void"
    if sig:
        decl = f"{return_type or sig[1].strip()} {name or sig[2]}({params}) {{"
        text = text[:sig.start()] + decl + text[sig.end():]
    elif name or "return" in identifiers:
        text = f"{return_type or 'int'} {name or 'decompiled'}({params}) {{\n{text}\n}}"
    for key in _IDENT.findall(text):
        m = re.fullmatch(r"(sub|g|global|data|dword)_([a-fA-F0-9]+)", key)
        if m:
            mapping = callees if m[1] == "sub" else globals_
            if int(m[2], 16) in mapping:
                names[key] = mapping[int(m[2], 16)]
    text = rename_identifiers(text, names)
    fields = {(names.get(k, k), off): field for (k, off), field in fields.items()}
    return _HEADERS + "\n".join([*decls, simplify_semantic_c(text, fields, rename_temps=False).strip(), ""])


class _Emitter:
    def __init__(self, fn, name, fields, types, callees, globals_, callee_sigs=None):
        self.function_name = name
        self.fn, self.fields, self.callees, self.globals = fn, fields, callees, globals_
        self.callee_sigs = callee_sigs or {}
        self.blocks = fn.blocks
        bases = {k for k, _ in fn.field_accesses}
        self.bases = set()
        self.names = _names(fn.param_regs, bases, set(callees.values()) | set(globals_.values()))
        self.params, self.decls, self.lines = [], [], []
        self.temps, self.types, self.prototypes = {}, {}, {}
        self.accumulators = {}
        self.objects = {}
        self.serial = 0
        self.uses = Counter()
        values = [v for b in self.blocks.values() for v in b.values]
        folded_addresses = set()
        if any(v.op in ("bits", "asfloat") for v in values):
            self.lines.append("    union FloatBits { float f; int32_t i; };")
        for v in values:
            self.uses.update((a for _, a in v.args) if v.op == "phi" else v.args)
            if v.op in ("load", "store"):
                addr = v.args[0]
                while addr.op == "+" and addr.args[1].op == "const":
                    folded_addresses.add(addr)
                    addr = addr.args[0]
        self.uses.update(v for b in self.blocks.values() for v in (b.result, b.condition) if v)
        for k in fn.param_regs:
            name = self.names.setdefault(k, f"input{len(self.params)+1}")
            typ = types.get(k, types.get(name))
            if k in bases:
                members = {}
                for v in values:
                    if v.op not in ("load", "store"):
                        continue
                    base, off = address(v.args[0])
                    if base.op == "param" and base.args[0] == k:
                        member = member_for(fields.get((k, off), fields.get((name, off))), v.kind)
                        if member:
                            members[off] = (v.kind, member)
                if members and not typ:
                    typ = _struct(f"{self.function_name}_Object{len(self.objects)+1}", members, self.decls)
                    self.objects[k] = typ
                typ = typ or "uint8_t *"
            if typ and "*" in typ:
                self.bases.add(k)
            self.types[k] = typ or ("float" if k.startswith("fr") else "int32_t")
            self.params.append(f"{self.types[k]} {name}")
        for v in values:
            if v in folded_addresses:
                continue  # printed at the use as a member or byte offset
            if (v.op in ("+", "-", "*") and v.args[0].op != "const"
                    and all(self.ctype(a) in ("int", "int32_t") for a in v.args)
                    and (v.args[1].op != "const" or v.op == "+" and v.args[1].args[0] > 0)):
                # Keep the signed destination for immediate updates. For
                # register pairs let the accumulator supply unsigned wrap.
                kind = "int32_t" if v.args[1].op == "const" else "uint32_t"
                self.accumulators[v] = kind
                self.temps[v] = self.temp(kind)
            elif v.op == "phi" or v.op in ("load", "call") and self.uses[v] or self.uses[v] > 1:
                self.temps[v] = self.temp(v.kind)

    def temp(self, kind):
        self.serial += 1
        name = f"local{self.serial}"
        typ = kind if kind in ("float", "uint64_t", "uint32_t") else "int32_t"
        self.lines.append(f"    {typ} {name};")
        return name

    def ctype(self, v):
        if v.op == "param":
            return self.types[v.args[0]]
        if v.kind in ("float", "uint64_t"):
            return v.kind
        if v in self.temps:
            return self.accumulators.get(v, "int32_t")
        if v.op in ("+", "-", "*", "<<", ">>", "bit"):
            return "uint32_t"
        if v.op in ("~", "&", "|", "^") and any(self.ctype(a) in _UNSIGNED for a in v.args):
            return "uint32_t"
        return "int32_t"

    def unsigned(self, v, text):
        if self.ctype(v) in _UNSIGNED:
            return text
        if v.op == "const":
            return f"{v.args[0] & 0xffffffff}u"
        return f"(uint32_t){text}"

    def memory(self, v):
        base, off = address(v.args[0])
        if base.op == "param":
            key = base.args[0]
            name = self.names[key]
            member = member_for(self.fields.get((key, off), self.fields.get((name, off))), v.kind)
            if member:
                return f"{name}->{member}"
        if base.op == "const" and base.args[0]+off in self.globals:
            return self.globals[base.args[0]+off]
        addr = f"(uintptr_t){self.expr(base)}"
        return f"*({v.kind} *)({addr} + {off})" if off else f"*({v.kind} *){addr}"

    def expr(self, v, define=False, *, integer=False):
        if not define and v in self.temps:
            return self.temps[v]
        op = v.op
        if op == "param":
            key, = v.args
            cast = "(int32_t)(uintptr_t)" if integer and key in self.bases else ""
            return cast + self.names[key]
        if op == "const":
            n = v.args[0]
            if isinstance(n, float):
                return f"{n}f"
            return f"(int32_t)0x{n:08X}u" if n > 0x7fffffff else str(n)
        if op == "load":
            return self.memory(v)
        if op == "call":
            callee = v.args[0]
            result = "float" if v.kind == "float" else "int32_t"
            proto = ", ".join("float" if x.kind == "float" else "int32_t" for x in v.args[1:])
            if callee.op == "const":
                addr = callee.args[0]
                target = self.callees.get(addr, f"sub_{addr:X}")
                sig = self.callee_sigs.get(addr)
                if sig is not None and len(sig) == len(v.args) - 1:
                    args = []
                    for arg, expected in zip(v.args[1:], sig):
                        if "*" in expected:
                            val_text = self.expr(arg, integer=False)
                            src_t = self.ctype(arg)
                            if "*" not in src_t:
                                val_text = f"({expected})(uintptr_t){self.unsigned(arg, val_text)}"
                            elif src_t != expected:
                                val_text = f"({expected}){val_text}"
                            args.append(val_text)
                        else:
                            args.append(self.expr(arg, integer=True))
                else:
                    args = [self.expr(arg, integer=True) for arg in v.args[1:]]
                    decl = f"extern {result} {target}({proto or 'void'});"
                    if self.prototypes.setdefault(target, decl) != decl:
                        raise ValueError(f"inconsistent call signature for {target}")
                    if decl not in self.decls:
                        self.decls.append(decl)
            else:
                args = [self.expr(arg, integer=True) for arg in v.args[1:]]
                a = self.expr(callee, integer=True)
                target = f"(({result} (*)({proto or 'void'}))(uintptr_t)(uint32_t){a})"
            return f"{target}({', '.join(args)})"
        args = [self.expr(a, integer=True) for a in v.args]
        if op in ("shad", "shld"):
            shifted = self.unsigned(v.args[0], args[0])
        if op in (">", ">=", "<", "<=", "sar", "/", "smulhi", "float", "angle", "shad", "shld"):
            args = ["(int32_t)" + x if self.ctype(arg) in _UNSIGNED else x
                    for arg, x in zip(v.args, args)]
        a, b = (args + [None])[:2]
        if op in ("int8_t", "int16_t", "uint8_t", "uint16_t", "float"):
            return f"({op}){a}"
        if op in ("bits", "asfloat"):
            src, dst = "fi" if op == "bits" else "if"
            return f"((union FloatBits){{ .{src} = {a} }}).{dst}"
        if op == "neg":
            return f"(-{a})" if v.kind == "float" else f"(int32_t)(0u - (uint32_t){a})"
        if op == "~":
            return f"(~{a})"
        if op in ("fabs", "fsqrt", "sin", "cos"):
            return f"{'sqrt' if op == 'fsqrt' else op}f({a})"
        if op == "fsrra":
            return f"(1.0f / sqrtf({a}))"
        if op == "angle":
            return f"((float){a} * (6.283185307179586f / 65536.0f))"
        if op == "addc":
            return "(" + " + ".join("(uint64_t)" + self.unsigned(arg, x) for arg, x in zip(v.args, args)) + ")"
        if op == "low":
            return f"(int32_t){a}"
        if op == "carry":
            return f"(({a} >> 32) != 0)"
        if op in ("shad", "shld"):
            # Right shifts by 32 use the sign bit or zero. Unsigned negation
            # also covers INT_MIN without ever shifting by the word width.
            count = f"((0u - {b}) & 31u)"
            right = f"({a} >> {count})" if op == "shad" else f"(int32_t)({shifted} >> {count})"
            full = f"({a} >> 31)" if op == "shad" else "0"
            return (f"({b} >= 0 ? (int32_t)({shifted} << ({b} & 31)) : "
                    f"({b} & 31) ? {right} : {full})")
        if op == "trunc":
            return f"({a} >= 2147483648.0f ? INT32_MAX : {a} > -2147483648.0f ? (int32_t){a} : INT32_MIN)"
        if op == "fmac":
            return f"fmaf({a}, {b}, {args[2]})"
        if op == "zero_and":
            return f"(({a} & {b}) == 0)"
        if op == "str":
            return "(" + " || ".join(f"(({a} ^ {b}) & {255 << n}u) == 0" for n in range(0, 32, 8)) + ")"
        if op == "bit":
            return f"(({self.unsigned(v.args[0], a)} >> {b}) & 1u)"
        if op == "swapb":
            return f"(int32_t)(((uint32_t){a} & 0xffff0000u) | (({a} & 255) << 8) | (({a} >> 8) & 255))"
        if op == "swapw":
            return f"(int32_t)(((uint32_t){a} << 16) | ((uint32_t){a} >> 16))"
        if op in ("umulhi", "smulhi"):
            cast = "(uint64_t)(uint32_t)" if op == "umulhi" else "(int64_t)"
            return f"(int32_t)(({cast}{a} * {cast}{b}) >> 32)"
        if op == "u/":
            return f"(int32_t)({self.unsigned(v.args[0], a)} / {b}u)"
        if op in ("u>", "u>=") or op == "==" and any(self.ctype(x) in _UNSIGNED for x in v.args):
            return f"({self.unsigned(v.args[0], a)} {op.removeprefix('u')} {self.unsigned(v.args[1], b)})"
        if op in ("<<", ">>"):
            return f"({self.unsigned(v.args[0], a)} {op} {b})"
        if op in ("+", "-", "*"):
            x, y = v.args
            if op == "+" and y.op == "const" and y.args[0] < 0:
                return f"({a} - {-y.args[0]}u)"
            if not any(self.ctype(z) in _UNSIGNED for z in (x, y)):
                if y.op == "const":
                    b = self.unsigned(y, b)
                else:
                    a = self.unsigned(x, a)
            return f"({a} {op} {b})"
        return f"({a} {'>>' if op == 'sar' else op.removeprefix('f')} {b})"

    def copies(self, src, dst, pad):
        pairs = [(self.temps[v], self.expr(dict(v.args)[src], integer=True), v.kind)
                 for v in self.blocks[dst].values if v.op == "phi"]
        # Parallel edge copies must also work for loop-carried swaps.
        parallel = len(pairs) > 1 and any(re.search(rf"\b{lhs}\b", rhs)
                                          for lhs, _, _ in pairs for _, rhs, _ in pairs)
        prefix = f"edge{len(self.lines)}_"
        if parallel:
            self.lines.append(pad + "{")
            pad += "    "
        for lhs, rhs, kind in pairs:
            if parallel:
                self.lines.append(f"{pad}{'float' if kind == 'float' else 'int32_t'} {prefix}{lhs} = {rhs};")
            else:
                self.lines.append(f"{pad}{lhs} = {rhs};")
        if parallel:
            self.lines.extend(f"{pad}{lhs} = {prefix}{lhs};" for lhs, _, _ in pairs)
            self.lines.append(pad[:-4] + "}")

    def statements(self, b, pad):
        for v in b.values:
            if v.op == "store":
                rhs = self.expr(v.args[1], integer=True)
                cast = "" if v.kind == "int32_t" else f"({v.kind})"
                stmt = f"{self.memory(v)} = {cast}{rhs}"
            elif v.op == "phi":
                continue
            elif v in self.accumulators:
                a, b_arg = (self.expr(x, integer=True) for x in v.args)
                self.lines.append(f"{pad}{self.temps[v]} = {a};")
                if self.accumulators[v] == "int32_t":
                    stmt = f"{self.temps[v]} = {self.temps[v]} + (uint32_t){b_arg}"
                else:
                    stmt = f"{self.temps[v]} {v.op}= {b_arg}"
            elif v in self.temps:
                stmt = f"{self.temps[v]} = {self.expr(v, True)}"
            elif v.op == "call":
                stmt = self.expr(v)
            else:
                continue
            self.lines.append(pad + stmt + ";")
        if not b.edges:
            if b.result:
                result = self.expr(b.result, integer=self.integer_return)
                if not self.integer_return:
                    source = self.ctype(b.result)
                    if "*" not in source:
                        result = f"({self.return_type})(uintptr_t){self.unsigned(b.result, result)}"
                    elif source != self.return_type:
                        result = f"({self.return_type}){result}"
                self.lines.append(f"{pad}return {result};")
            else:
                self.lines.append(pad + "return;")

    def emit(self, return_type):
        self.return_type = return_type or self.fn.return_kind
        self.integer_return = "*" not in self.return_type
        Regions(self).render()
        decl = f"{return_type or self.fn.return_kind} {self.function_name}({', '.join(self.params) or 'void'}) {{"
        text = "\n".join([*self.decls, decl, *self.lines, "}", ""])
        return _HEADERS + simplify_semantic_c(text)


def emit_semantic_c(hir: Sh4HirFunction | str, name: str | None = None, *,
                    field_map: FieldMap | None = None,
                    param_types: Mapping[str, str] | None = None,
                    callee_names: Mapping[int, str] | None = None,
                    global_names: Mapping[int, str] | None = None,
                    return_type: str | None = None,
                    callee_sigs: Mapping[int, tuple[str, ...]] | None = None) -> str:
    """External types and named symbols must be declared by the caller's header."""
    meta = (field_map or {}, param_types or {}, callee_names or {}, global_names or {})
    if isinstance(hir, str):
        return _zword(hir, name, *meta, return_type)
    if hir.unsupported_opcodes:
        raise ValueError(f"unsupported SH-4 opcodes: {hir.unsupported_opcodes}")
    return _Emitter(hir, name or f"sub_{hir.va:X}", *meta, callee_sigs=callee_sigs).emit(return_type)
