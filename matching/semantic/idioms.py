"""Verified constant division and conservative rewrites of C-shaped pseudocode."""
from __future__ import annotations

import re
from collections.abc import Mapping


def recover_magic_div(multiplier: int, shift: int, bits: int = 32, signed: bool = True,
                      add_x: bool = False) -> int | None:
    """Return a positive divisor, or None. Shift counts exclude the high-half extraction.

    The signed final correction adds the *logical* sign bit (equivalently
    subtract the arithmetic sign mask). Accept signed or raw multiplier words.
    """
    if bits < 2 or not 0 <= shift < bits:
        return None
    unit = 1 << bits
    limit = unit >> int(signed)
    if not (-limit if signed else 0) <= multiplier < unit:
        return None
    m = multiplier - unit if signed and multiplier >= limit else multiplier
    if signed and add_x and m >= 0:
        return None  # the word-sized high-half correction could overflow
    # Nested floors collapse. The unsigned average adds one more shift.
    scale = unit << (shift + int(add_x and not signed))
    weight = m + unit * add_x
    if weight <= 0:
        return None
    d = (scale + weight - 1) // weight  # first positive input producing 1
    if not 2 <= d < limit:
        return None
    # For x = q*d+r >= 0 the excess numerator is q*(d*weight-scale)+r*weight.
    # Both slopes are nonnegative. Its maximum is at the end of the last
    # complete period or at the end of the domain. Negative magnitudes use
    # ceil(product/scale)-1, requiring (0,scale] instead of [0,scale).
    error = d * weight - scale
    if signed and error == 0:
        return None
    points = {0, 1, 2, d-1, d, d+1, 2*d-1, limit-1, unit-1, unit//2, unit//2-1}
    for top in (limit-1, limit):
        for q in (0, 1, 2, top//d//2, top//d-1, top//d):
            points.update(q*d+r for r in (0, 1, d-1))
    if signed:
        points |= {-x for x in points}
    for x in points:
        if not (-limit if signed else 0) <= x < limit:
            continue
        hi = (x * m) >> bits
        if add_x:
            hi += x if signed else (x-hi) >> 1
        actual = (hi >> shift) + int(x < 0)
        if actual != (-(abs(x)//d) if x < 0 else x//d):
            return None
    return d


def fold_hir_division(value):
    """Replace SH high-product trees in place, after copy propagation and before DCE."""
    signed = value.op == "-"
    if not signed and value.op != ">>":
        return
    node = value.args[0] if signed else value
    shift = 0
    while node.op == ("sar" if signed else ">>") and node.args[1].op == "const":
        shift += node.args[1].args[0]
        node = node.args[0]
    add = node.op == "+"
    if add:
        high, extra = node.args
        if not signed:
            if extra.op != ">>" or extra.args[1].op != "const" or extra.args[1].args[0] != 1:
                return
            diff = extra.args[0]
            if diff.op != "-" or diff.args[1] is not high:
                return
            extra = diff.args[0]
        node = high
    if node.op != ("smulhi" if signed else "umulhi"):
        return
    x, constant = node.args
    if x.op == "const":
        x, constant = constant, x
    if constant.op != "const" or (add and extra is not x):
        return
    if signed:
        mask = value.args[1]
        if (mask.op != "sar" or mask.args[0] is not x or mask.args[1].op != "const"
                or mask.args[1].args[0] != 31):
            return
    d = recover_magic_div(constant.args[0], shift, signed=signed, add_x=add)
    if d:
        value.op = "/" if signed else "u/"
        value.args = (x, type(constant)("const", (d,)))


_ID = r"[a-zA-Z_]\w*"
_NUM = r"(?:0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*"
_TOKEN = re.compile(r"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|"""
                    + _ID + "|" + _NUM + r"|>>|<<|->|\+\+|--|&&|\|\||!=|==|\S", re.S)
_FIELD = re.compile(r"\*\s*\(\s*((?:\w+\s+)*\w+)\s*\*\s*\)\s*\(\s*"
                    r"(?:\(\s*(?:unsigned\s+)?char\s*\*\s*\)\s*)?"
                    r"(" + _ID + r")\s*\+\s*(" + _NUM + r")\s*\)")
_BUS = re.compile(r"(rd|wr)(8|16|32)\s*\(\s*(" + _ID + r")\s*(?:\+\s*(" + _NUM +
                  r"))?\s*(?:,\s*(" + _ID + "|" + _NUM + r")\s*)?\)")
_PREC = {"&": 1, ">>": 2, "<<": 2, "+": 3, "-": 3, "*": 4, "/": 4, "%": 4}
_CASTS = {"int64_t", "uint64_t", "int32_t", "uint32_t", "int", "unsigned", "float"}


def _number(s):
    if isinstance(s, str) and re.fullmatch(_NUM, s):
        raw = s.rstrip("UuLl")
        return int(raw, 8 if re.fullmatch("0[0-7]+", raw) else 0)
    return None


def _expr(tokens, i, prec=0, depth=0):
    """Small expression grammar. Do not discard grouping or match through unknown operators."""
    if depth > 40:
        raise ValueError
    t = tokens[i]
    if t == "(" and tokens[i+1] in _CASTS and tokens[i+2] == ")":
        arg, j = _expr(tokens, i+3, 5, depth+1)
        node = (tokens[i+1], arg)
    elif t == "(":
        node, j = _expr(tokens, i+1, 0, depth+1)
        if tokens[j] != ")":
            raise ValueError
        j += 1
    elif t == "-":
        node, j = "-" + tokens[i+1], i+2
    elif re.fullmatch(_ID + "|" + _NUM, t):
        node, j = t, i+1
    else:
        raise ValueError
    while j < len(tokens) and _PREC.get(tokens[j], -1) >= prec:
        op = tokens[j]
        rhs, j = _expr(tokens, j+1, _PREC[op]+1, depth+1)
        node = (op, node, rhs)
    return node, j


def _op(node, *ops):
    return isinstance(node, tuple) and node[0] in ops


def _magic(node):
    """Recognize only whole formulas, including signed and unsigned corrections."""
    narrow = None
    if _op(node, "int", "int32_t", "uint32_t", "unsigned"):
        narrow, node = node
    signed = _op(node, "-", "+")
    if signed:
        sign_op, node, sign = node
    shift = 0
    if _op(node, ">>"):
        shift, node = _number(node[2]), node[1]
    add = _op(node, "+")
    if add:
        _, hi, term = node
        if signed:
            node = hi
        elif _op(term, ">>") and _number(term[2]) == 1 and _op(term[1], "-") and term[1][2] == hi:
            node, term = hi, term[1][1]
        else:
            return
        if not _op(node, ">>") or _number(node[2]) != 32:
            return
        node = node[1]
    elif shift is not None:
        shift -= 32
    if shift is None or not _op(node, "*"):
        return
    _, cast, literal = node
    if not _op(cast, "int64_t" if signed else "uint64_t") or not isinstance(literal, str):
        return
    x = cast[1]
    if not isinstance(x, str) or not re.fullmatch(_ID, x) or (add and term != x):
        return
    if signed:
        if not _op(sign, ">>") or _number(sign[2]) != 31 or "u" in literal.lower():
            return
        if sign_op == "-" and sign[1] != x:
            return
        if sign_op == "+" and sign[1] not in (("uint32_t", x), ("unsigned", x)):
            return
    m = _number(literal.lstrip("-"))
    if m is None:
        return
    m *= -1 if literal.startswith("-") else 1
    if signed and m >= 1 << 31:  # positive int64 literal is not a negative high word
        return
    d = recover_magic_div(m, shift, signed=signed, add_x=add)
    if d:
        return x, d, signed, narrow


def _compatible(source, x, signed):
    # The pattern supplies the width in fragments. A real declaration can
    # contradict it, e.g. a 64-bit input would overflow the widened product.
    declarations = re.findall(
        r"\b((?:(?:const|volatile|signed|unsigned)\s+)*(?:u?int\d+_t|int|short|long|char|"
        r"float|double|unsigned|signed))\s+[*\s]*\b" + re.escape(x) + r"\b", source)
    if len(declarations) > 1:
        return False
    if not declarations:
        return True
    typ = declarations[0].replace("const ", "").strip()
    return typ in (("int", "signed", "signed int", "int32_t") if signed else
                   ("unsigned", "unsigned int", "uint32_t"))


def _fold(node, source):
    result = _magic(node)
    if result:
        x, d, signed, narrow = result
        if not _compatible(source, x, signed):
            return
        # Preserve the promoted result type of an un-narrowed wide expression.
        wide = "int64_t" if signed else "uint64_t"
        cast = "" if narrow in (("int", "int32_t") if signed else ("unsigned", "uint32_t")) else (
            f"({narrow or wide})")
        return f"({cast}({x} / {d}))" if cast else f"({x} / {d})"
    if _op(node, "-") and _op(node[2], "*"):
        _, q, scale = node[2]
        result = _magic(q)
        if result and result[0] == node[1] and result[1] == _number(scale):
            x, d, signed, narrow = result
            if _compatible(source, x, signed):
                return f"(({narrow or ('int64_t' if signed else 'uint64_t')})({x} % {d}))"
    if _op(node, ">>") and _op(node[1], "&"):
        _, x, mask = node[1]
        mask, k = _number(mask), _number(node[2])
        if (isinstance(x, str) and mask and k and 0 < k < 32 and mask < 1 << 31
                and mask % (1 << k) == 0 and not ((mask >> k) & ((mask >> k)+1))):
            return f"(({x} >> {k}) & {mask >> k})"
    if _op(node, "&") and _op(node[1], "&") and _number(node[2]) is not None:
        _, x, first = node[1]
        if isinstance(x, str) and _number(first) is not None:
            return f"({x} & {_number(first) & _number(node[2])})"


def rename_identifiers(source, names):
    """Rename locals only. Leave comments, strings and member spelling intact."""
    def replace(m):
        if m[0] not in names or source[:m.start()].rstrip().endswith((".", "->")):
            return m[0]
        return names[m[0]]
    return _TOKEN.sub(replace, source)


def typed_accesses(source):
    """Yield simple byte-addressed accesses, skipping strings and comments."""
    for token in _TOKEN.finditer(source):
        if token[0] == "*" and (m := _FIELD.match(source, token.start())):
            yield m, m[1], m[2], _number(m[3]), None
        elif token[0] in ("rd8", "rd16", "rd32", "wr8", "wr16", "wr32"):
            m = _BUS.match(source, token.start())
            if m and (m[1] == "wr") == bool(m[5]):
                yield m, f"uint{m[2]}_t", m[3], _number(m[4] or "0"), m[5]


def simplify_semantic_c(source: str, field_map: Mapping[tuple[str, int], str] | None = None) -> str:
    """Simplify integer idioms on 32-bit operands in C-like decompiler output."""
    matches = list(_TOKEN.finditer(source))
    ts = [m[0] for m in matches]
    used = set(ts)
    names = {}
    members = {ts[i+1] for i, t in enumerate(ts[:-1]) if t in (".", "->")}
    members.update((field_map or {}).values())
    for name in used:
        if name not in members and re.fullmatch(r"(?:v|arg)\d+", name):
            new = name.replace("arg", "param").replace("v", "value")
            if new not in used and not re.search(r"\b" + name + r"\s*\(|^\s*#.*\b" + name + r"\b", source, re.M):
                names[name] = new
    rewrites = {}
    for match, kind, base, offset, rhs in typed_accesses(source):
        field = (field_map or {}).get((base, offset))
        if field:
            expr = f"{base}->{field}"
        elif match.re is _BUS:
            expr = f"*({kind} *)((uintptr_t){base} + {offset})"
        else:
            continue
        rewrites[match.start()] = (expr if not rhs else f"({expr} = ({kind}){rhs})", match.end())
    out, pos = [], 0
    for i, m in enumerate(matches):
        if m.start() < pos:
            continue
        before = ts[i-1] if i else ""
        t = ts[i:i+7]
        replacement, end = rewrites.get(m.start(), (None, m.end()))
        if len(t) >= 6 and t[:3] == t[3:6] and t[0] == "(" and t[2] == ")" and t[1] in _CASTS:
            replacement, end = "", matches[i+2].end()
        if len(t) >= 3 and t[:2] == ["!", "!"] and re.fullmatch(_ID, t[2]):
            if len(t) == 3 or t[3] not in ("(", "[", ".", "->", "++", "--"):
                replacement, end = f"({t[2]} != 0)", matches[i+2].end()
        if re.fullmatch(_ID, t[0]) and len(t) >= 3 and t[1:3] in (["+", "0"], ["*", "1"]):
            if (len(t) == 3 or t[3] in (";", ")", ",", "]")) and before not in (".", "->"):
                if not re.search(r"\b(?:float|double|char|short|_Bool)\s+" + t[0] + r"\b", source):
                    replacement, end = t[0], matches[i+2].end()
        if replacement is None and (t[0] == "(" or re.fullmatch(_ID, t[0])):
            try:
                node, j = _expr(ts, i)
                if (not before or before in ("(", "=", "return", ",", "?", ":", "{", ";")
                        or (t[0] == "(" and ts[j-1] == ")" and t[1] not in _CASTS)):
                    replacement = _fold(node, source)
                    end = matches[j-1].end()
            except (IndexError, ValueError):
                pass
        if replacement is not None:
            out.extend((source[pos:m.start()], replacement))
            pos = end
    out.append(source[pos:])
    return rename_identifiers("".join(out), names)
