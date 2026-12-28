"""Candidate source forms for CodeWarrior EE compare and call scheduling."""
import re


_BOUND = re.compile(r" (<=|>=|<|>) (\d+)(?=[); &|\n])")
_PROTOTYPE = re.compile(r"^[\w *]+? (fn\d?_[0-9a-f]+)\(([^();\n]+)\);$", re.M)


def adjacent_bounds(text, constants=None):
    """Try equivalent bounds for integer comparisons. Verify the full emitted body."""
    edges = {"<": ("<=", -1), "<=": ("<", 1), ">=": (">", -1), ">": (">=", 1)}
    groups = {}
    for m in _BOUND.finditer(text):
        value = int(m[2])
        op, step = edges[m[1]]
        if not 1 <= value < 32767 or value + step <= 0:
            continue
        if constants is not None and min(value, value + step) + 1 not in constants:
            continue
        change = (m.start(), m.end(), f" {op} {value+step}")
        groups.setdefault((m[1], value), []).append(change)
        yield _replace(text, [change])
    for changes in groups.values():
        if len(changes) > 1:
            yield _replace(text, changes)
    if len(groups) > 1:
        yield _replace(text, sorted(c for changes in groups.values() for c in changes))


def _replace(text, changes):
    for start, end, replacement in reversed(changes):
        text = text[:start] + replacement + text[end:]
    return text


def store_parameters(decoded, count):
    """Recognize consecutive fields written directly from a1 through a7."""
    if not 1 <= count <= 7 or len(decoded) != count + 1 or decoded[-2] != ("jr", 31):
        return
    stores = decoded[:-2] + decoded[-1:]
    op = stores[0][0]
    if op not in ("sw", "sh", "sb"):
        return
    width = {"sw": 4, "sh": 2, "sb": 1}[op]
    offset = stores[0][3]
    if offset < 0 or offset % width:
        return
    if all(s == (op, i+5, 4, offset+i*width) for i, s in enumerate(stores)):
        return {"sw": "unsigned int", "sh": "short", "sb": "signed char"}[op]


def setter_candidates(text, lookup):
    """Store width constrains parameter candidates. Signedness remains inferred."""
    changes = []
    for declaration in _PROTOTYPE.finditer(text):
        args = declaration[2].split(", ")
        if args[0] != "void *" or not args[1:] or set(args[1:]) != {"int"}:
            continue
        typ = store_parameters(lookup(declaration[1]), len(args)-1)
        if not typ:
            continue
        change = (*declaration.span(2), ", ".join([args[0]] + [typ]*(len(args)-1)))
        changes.append(change)
        yield _replace(text, [change])
    if len(changes) > 1:
        yield _replace(text, changes)


def byte_cursor(text):
    """Recover a byte pointer post-increment from an explicit saved old value."""
    pattern = (r"^  (t\d+) = \(struct (S_\w+) \*\)(t\d+)->m0;\n"
               r"  \3->m0 = \(int\)\1->m1;\n  (t\d+) = \1->m0;$")
    for m in re.finditer(pattern, text, re.M):
        old, record, obj, dst = m.groups()
        if len({old, obj, dst}) < 3 or len(re.findall(rf"\b{old}\b", text)) != 4:
            continue
        if f"struct {record} {{ unsigned char m0; char m1[" not in text:
            continue
        decl = re.search(rf"^  struct (S_\w+) \*{obj};$", text, re.M)
        if not decl:
            continue
        layout = f"struct {decl[1]} {{ int m0; }};"
        if layout not in text or text.count(f"{obj}->m0") != 2:
            continue
        result = text[:m.start()] + f"  {dst} = *({obj}->m0++);" + text[m.end():]
        result = result.replace(f"  struct {record} *{old};\n", "")
        yield result.replace(layout, f"struct {decl[1]} {{ unsigned char *m0; }};")


def byte_offset(text):
    """Keep pointer arithmetic in bytes through a self-relative field access."""
    for m in re.finditer(r"\(int\)(a\d+) \+ \1->m[0-9a-f]+\) - \d+\)", text):
        yield text[:m.start()] + "(char *)" + text[m.start()+5:]


def flag_union(text):
    """Accumulate three sign-extended words in an EE general register."""
    field = r"[at]\d+->m[0-9a-f]+"
    pattern = rf"^  return \(\(({field}) \| ({field})\) \| ({field})\) != 0;$"
    for m in re.finditer(pattern, text, re.M):
        if "flag_bits" in text:
            continue
        yield (text[:m.start()] + f"  long long flag_bits = {m[1]};\n"
               f"  flag_bits |= {m[2]};\n  flag_bits |= {m[3]};\n"
               "  return flag_bits != 0;" + text[m.end():])
