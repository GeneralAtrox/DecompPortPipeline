"""Enrich VC 7.1 / x86-32 indexed starters using optional PE tables and Zword/Ghidra C++ lowering."""
from __future__ import annotations

import re

from core.headers.members import KEYWORDS
from core.headers.parse import split_commas

_DAT = re.compile(r"\b_?DAT_([0-9a-fA-F]{6,8})\b")
_FUNC_CALL = re.compile(
    r"\b(func_0x[0-9a-fA-F]+|WinBody_[0-9a-fA-F]{8}|fn_(?:0x)?[0-9a-fA-F]{4,8}|sub_[0-9a-fA-F]+)\s*\("
)
_X86_INTRIN = re.compile(r"\b(__(?:x86|flags_x86)_[A-Za-z0-9_]+)\s*\(")
_OPAQUE_STMT = re.compile(r"\b__opaque\s*\(")
_SLOT_HEAD = re.compile(r"\(\*\*\(code \*\*\)\(\*(\w+) \+ (0x[\da-fA-F]+|\d+)\)\)\(")
_SLOT_ZERO_HEAD = re.compile(r"\(\*\*\(code \*\*\)\*(\w+)\)\(")
_STRAY_REG = re.compile(
    r"\b((?:in|extraout|unaff)_[A-Za-z0-9_]+|unknown_[A-Za-z0-9_]+|eax|ebx|ecx|edx|esi|edi|ebp|esp|mxcsr|fs_base|gs_base)\b"
)
_TYPE_ALIASES = {
    "flags_t": "typedef unsigned int flags_t;",
    "uint128_t": "typedef unsigned __int64 uint128_t;",
    "int128_t": "typedef __int64 int128_t;",
    "uchar": "typedef unsigned char uchar;",
    "ushort": "typedef unsigned short ushort;",
    "uint": "typedef unsigned int uint;",
    "ulong": "typedef unsigned long ulong;",
    "ulonglong": "typedef unsigned __int64 ulonglong;",
    "longlong": "typedef __int64 longlong;",
    "undefined": "typedef unsigned char undefined;",
    "undefined1": "typedef unsigned char undefined1;",
    "undefined2": "typedef unsigned short undefined2;",
    "undefined4": "typedef unsigned int undefined4;",
    "undefined8": "typedef unsigned __int64 undefined8;",
    "byte": "typedef unsigned char byte;",
}
_INTRINSIC_HELPERS = {
    "CONCAT44": "static __inline unsigned __int64 CONCAT44(unsigned int hi, unsigned int lo) { return (((unsigned __int64)hi) << 32) | lo; }",
    "CONCAT22": "static __inline unsigned int CONCAT22(unsigned short hi, unsigned short lo) { return (((unsigned int)hi) << 16) | lo; }",
    "CONCAT31": "static __inline unsigned int CONCAT31(unsigned int hi, unsigned char lo) { return (hi << 8) | lo; }",
    "SUB41": "static __inline unsigned char SUB41(unsigned int v, int off) { return (unsigned char)(v >> (off * 8)); }",
    "SUB42": "static __inline unsigned short SUB42(unsigned int v, int off) { return (unsigned short)(v >> (off * 8)); }",
    "SUB84": "static __inline unsigned int SUB84(unsigned __int64 v, int off) { return (unsigned int)(v >> (off * 32)); }",
    "ZEXT48": "static __inline unsigned __int64 ZEXT48(unsigned int v) { return (unsigned __int64)v; }",
    "SEXT48": "static __inline __int64 SEXT48(int v) { return (__int64)v; }",
    "CARRY4": "static __inline int CARRY4(unsigned int a, unsigned int b) { return (a + b) < a; }",
    "SCARRY4": "static __inline int SCARRY4(int a, int b) { return ((a ^ (a + b)) & (b ^ (a + b))) < 0; }",
    "SBORROW4": "static __inline int SBORROW4(int a, int b) { return ((a ^ b) & (a ^ (a - b))) < 0; }",
    "ROUND": "static __inline int ROUND(double v) { return (int)(v >= 0.0 ? v + 0.5 : v - 0.5); }",
}


def _safe_ident(text: str, fallback: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", text).strip("_")
    if not cleaned or cleaned[0].isdigit() or cleaned in KEYWORDS:
        return fallback
    return cleaned


def _global_type(hint: str, size: int) -> str:
    h = hint.lower()
    if "float" in h:
        return "float"
    if "double" in h:
        return "double"
    if "ascii" in h or "char" in h:
        return "char*"
    if size == 1:
        return "unsigned char"
    if size == 2:
        return "unsigned short"
    if size == 8:
        return "unsigned __int64"
    return "unsigned int"


def _call_args_slice(body: str, lparen: int) -> tuple[str, int] | None:
    depth, in_str, esc = 0, False, False
    for i in range(lparen, len(body)):
        ch = body[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return body[lparen + 1 : i], i
    return None


def resolve_globals(body: str, tables) -> tuple[str, list[str]]:
    """Replace Ghidra _DAT_<hex> symbols with clean extern declarations."""
    gmap = getattr(tables, "globals_by_va", {}) if tables else {}
    decls: list[str] = []
    seen: dict[str, str] = {}
    used: set[str] = set(re.findall(r"\b\w+\b", body))

    def repl(match: re.Match) -> str:
        raw = match[0]
        if raw in seen:
            return seen[raw]
        va = int(match[1], 16)
        info = gmap.get(va)
        if info:
            proposed, hint, size = info
            gtype = _global_type(hint, size)
            stem = _safe_ident(proposed, f"globalVal{len(seen)+1}")
        else:
            gtype = "unsigned int"
            stem = f"globalVal{len(seen)+1}"
        stem = re.sub(r"_0x[0-9a-fA-F]+$", "", stem) or f"globalVal{len(seen)+1}"
        name, n = stem, 2
        while name in used:
            name, n = f"{stem}{n}", n + 1
        used.add(name)
        seen[raw] = name
        decls.append(f'extern "C" {gtype} {name};')
        return name

    return _DAT.sub(repl, body), decls


def resolve_unresolved_calls(body: str, self_name: str, tables, known_decls: set[str]) -> tuple[str, list[str]]:
    """Declare unresolved func_0x/WinBody_/fn_/sub_ calls with variadic C prototypes when needed."""
    fsigs = getattr(tables, "fn_sigs_by_va", {}) if tables else {}
    decls: list[str] = []
    renamed: dict[str, str] = {}
    used: set[str] = set(re.findall(r"\b\w+\b", body)) | known_decls
    arities: dict[str, set[int]] = {}
    returns: dict[str, str] = {}
    vas: dict[str, int] = {}

    for match in _FUNC_CALL.finditer(body):
        raw = match[1]
        if raw == self_name or raw in known_decls:
            continue
        parsed = _call_args_slice(body, match.end() - 1)
        if not parsed:
            continue
        arg_str, _ = parsed
        stripped = re.sub(r"/\*.*?\*/", "", arg_str, flags=re.S).strip()
        argc = len([a for a in split_commas(stripped) if a.strip()]) if stripped else 0
        arities.setdefault(raw, set()).add(argc)
        if m := re.search(r"([0-9a-fA-F]{5,8})$", raw):
            vas[raw] = int(m[1], 16)
        before = body[: match.start()].rstrip()
        if re.search(r"=\s*$|\breturn\s*$", before):
            returns[raw] = "int"

    for raw, counts in arities.items():
        va = vas.get(raw)
        sig = fsigs.get(va) if va is not None else None
        ret = returns.get(raw, "int")
        if sig and "float" in sig[3]:
            ret = "float"
        if raw.startswith(("func_0x", "fn_", "sub_")):
            stem = f"helperCall{len(renamed)+1}"
            name, n = stem, 2
            while name in used:
                name, n = f"{stem}{n}", n + 1
            used.add(name)
            renamed[raw] = name
        else:
            name = raw
        # Variadic __cdecl accepts any inferred call-site argument count/types in VC 7.1 starters.
        decls.append(f'extern "C" {ret} __cdecl {name}(...);')

    if renamed:
        pat = re.compile(r"\b(" + "|".join(re.escape(k) for k in renamed) + r")\b")
        body = pat.sub(lambda m: renamed[m[1]], body)
    return body, decls


def resolve_virtual_calls(body: str, result: str, owner: str, tables) -> tuple[str, list[str]]:
    """Rewrite both zero-arg and multi-arg Ghidra `(**(code **)(*obj + off))(...)` calls."""
    vslots = getattr(tables, "vtable_slots", {}) if tables else {}
    slots: dict[int, tuple[str, int]] = {}
    used: set[str] = set(re.findall(r"\b\w+\b", body))

    def _slot_entry(index: int, argc: int) -> str:
        if index in slots:
            name, prev_argc = slots[index]
            slots[index] = (name, max(prev_argc, argc))
            return name
        dem = vslots.get((owner, index), "")
        method = dem.partition("(")[0].rpartition("::")[2] if dem else ""
        stem = _safe_ident(method, f"invoke{len(slots)+1}")
        name, n = stem, 2
        while name in used:
            name, n = f"{stem}{n}", n + 1
        used.add(name)
        slots[index] = (name, argc)
        return name

    def _rewrite_pattern(text: str, pat: re.Pattern, zero: bool) -> str:
        out, pos = [], 0
        while True:
            m = pat.search(text, pos)
            if not m:
                out.append(text[pos:])
                return "".join(out)
            parsed = _call_args_slice(text, m.end() - 1)
            if not parsed:
                out.append(text[pos : m.end()])
                pos = m.end()
                continue
            arg_str, rparen = parsed
            obj = m[1]
            index = 0 if zero else int(m[2], 0)
            args = [a.strip() for a in split_commas(arg_str) if a.strip()] if arg_str.strip() else []
            name = _slot_entry(index, len(args))
            table = "methods" if obj == "this" else f"((Dispatch*){obj})->methods"
            call = f"{table}->{name}({obj}, 0, {', '.join(args)})" if args else f"{table}->{name}({obj})"
            out.append(text[pos : m.start()])
            out.append(call)
            pos = rparen + 1

    body = _rewrite_pattern(body, _SLOT_HEAD, False)
    body = _rewrite_pattern(body, _SLOT_ZERO_HEAD, True)
    if not slots:
        return body, []
    kind = "float" if result == "float" else "unsigned int"
    end, fields = 0, []
    for n, (at, (name, argc)) in enumerate(sorted(slots.items())):
        if at > end:
            fields.append(f"unsigned char reserved{n}[{at - end}];")
        if argc:
            extra = ", ".join(["int"] * (argc + 1))
            fields.append(f"{kind} (__fastcall *{name})(const void*, {extra});")
        else:
            fields.append(f"{kind} (__fastcall *{name})(const void*);")
        end = at + 4
    declarations = [f"struct Methods {{ {' '.join(fields)} }};"]
    if "((Dispatch*)" in body:
        declarations.append("struct Dispatch { Methods *methods; };")
    return body, declarations


def _rewrite_zword_ops(body: str) -> tuple[str, list[str]]:
    """Comment out Zword __opaque(...) statements and strip kwarg labels from __x86_* calls."""
    out, pos = [], 0
    while True:
        m = _OPAQUE_STMT.search(body, pos)
        if not m:
            out.append(body[pos:])
            break
        parsed = _call_args_slice(body, m.end() - 1)
        if not parsed:
            out.append(body[pos : m.end()])
            pos = m.end()
            continue
        arg_str, rparen = parsed
        end = rparen + 1
        if end < len(body) and body[end] == ";":
            end += 1
        hint = re.sub(r"\*/", "* /", arg_str).strip()
        out.append(body[pos : m.start()])
        out.append(f"((void)0); /* unmodeled: {hint} */")
        pos = end
    body = "".join(out)

    intrins: set[str] = set(_X86_INTRIN.findall(body))

    def _strip_nested(text: str) -> str:
        out, pos = [], 0
        while True:
            m = _X86_INTRIN.search(text, pos)
            if not m:
                out.append(text[pos:])
                return "".join(out)
            parsed = _call_args_slice(text, m.end() - 1)
            if not parsed:
                out.append(text[pos : m.end()])
                pos = m.end()
                continue
            arg_str, rparen = parsed
            cleaned_args = [
                re.sub(r"^\s*[A-Za-z_]\w*\s*=\s*", "", _strip_nested(a.strip()))
                for a in split_commas(arg_str)
            ]
            out.append(text[pos : m.start()])
            out.append(f"{m[1]}({', '.join(cleaned_args)})")
            pos = rparen + 1

    body = _strip_nested(body)
    decls = [
        f'extern "C" {"unsigned int" if name.startswith("__flags_") else "uint128_t"} __cdecl {name}(...);'
        for name in sorted(intrins)
    ]
    return body, decls


def fix_ghidra_artifacts(code: str, fn_head: str | None = None, ret_type: str = "") -> str:
    """Emit typedefs, intrinsic helpers, and stray register locals so VC 7.1 compiles."""
    code = re.sub(r"\bfloat10\b", "float", code)
    split_at = -1
    if fn_head:
        pos = code.rfind(fn_head)
        if pos >= 0:
            split_at = code.find("{", pos + len(fn_head))
    if split_at < 0:
        # Fall back to the first `{` on its own line (function body, skipping single-line structs).
        m = re.search(r"\n\s*\{", code)
        split_at = m.end() - 1 if m else code.find("{")
    intrin_decls: list[str] = []
    if split_at >= 0:
        head, body = code[:split_at], code[split_at + 1 :]
        body, intrin_decls = _rewrite_zword_ops(body)
        if ret_type and ret_type != "void":
            body = re.sub(r"\breturn\s*;", "return 0;", body)
        param_names: set[str] = set()
        anchor = fn_head or head
        lp, rp = anchor.rfind("("), anchor.rfind(")")
        if lp >= 0 and rp > lp:
            for p in split_commas(anchor[lp + 1 : rp]):
                if m := re.search(r"\b([A-Za-z_]\w*)\s*(?:\[.*\])?$", p.strip()):
                    param_names.add(m[1])
        uncommented = re.sub(r"/\*.*?\*/|//[^\n]*", "", body, flags=re.S)
        stray = []
        for name in dict.fromkeys(_STRAY_REG.findall(uncommented)):
            if name in param_names:
                continue
            decl_pat = rf"(?:^|[;{{}}\n])\s*(?:const\s+)?(?:unsigned\s+|signed\s+)?([A-Za-z_]\w*)\s*\*?\s*{re.escape(name)}\s*(?:=|;|,)"
            declared = any(
                m[1] not in ("return", "else", "do", "case", "goto", "delete", "throw")
                for m in re.finditer(decl_pat, uncommented)
            )
            if not declared:
                stray.append(f"  unsigned int {name} = 0;")
        if stray:
            body = "\n" + "\n".join(stray) + body
        code = head + "{" + body
    combined = code + "\n" + "\n".join(intrin_decls)
    prefix: list[str] = []
    for alias, decl in _TYPE_ALIASES.items():
        if re.search(rf"\b{alias}\b", combined) and not re.search(rf"\btypedef\b[^;\n]*\b{alias}\b\s*;", code):
            prefix.append(decl)
    for helper, impl in _INTRINSIC_HELPERS.items():
        if re.search(rf"\b{helper}\s*\(", code) and impl not in code:
            prefix.append(impl)
    prefix.extend(intrin_decls)
    return "\n".join([*prefix, code]) if prefix else code


def sized_struct_decl(name: str, tables, dereferenced: bool) -> str:
    """Emit a sized struct when pointer arithmetic/dereference occurs, preventing C2036."""
    sizes = getattr(tables, "rtti_sizes", {}) if tables else {}
    size = sizes.get(name)
    if size and size > 0:
        return f"struct {name} {{ unsigned char data[{size}]; }};"
    if dereferenced:
        return f"struct {name} {{ int value; }};"
    return f"struct {name};"


def fallback_win32_draft(row: dict, va: int, result: str, params, body: str, tables) -> str:
    """Typed compilable VC 7.1 draft for free functions, DLL exports, or overlapping/complex members."""
    name = row["name"]
    result = {"float10": "float", "bool": "int"}.get(result, result)
    body = re.sub(r"\bfloat10\b", "float", body)
    body = re.sub(r"\bthis\b", "self", body)
    body, global_decls = resolve_globals(body, tables)
    body, vtable_decls = resolve_virtual_calls(body, result, "", tables)
    body, call_decls = resolve_unresolved_calls(body, name, tables, set())
    listed_parts = []
    for i, p in enumerate(params):
        pname = "self" if p.name == "this" else (p.name or f"arg{i+1}")
        pbefore = p.before or "int"
        listed_parts.append(f"{pbefore} {pname}{p.after}".strip())
    listed = ", ".join(listed_parts)
    cc = ""
    if tables and va in tables.fn_sigs_by_va:
        s_cc = tables.fn_sigs_by_va[va][0]
        if s_cc in ("__cdecl", "__stdcall", "__fastcall"):
            cc = s_cc + " "
    head = f"{result} {cc}{name}({listed})"
    code = "\n".join([*vtable_decls, *global_decls, *call_decls, head, body])
    return fix_ghidra_artifacts(code, fn_head=head, ret_type=result)
