"""CodeWarrior EE source forms for address and floating-point operand ordering.

These are candidate rewrites. Always check the entire linked function.
"""
import re


_ARRAY = re.compile(r"extern struct (\w+) (D[0-9o]?_[0-9a-f]+)\[\];")
_BYTE = re.compile(r"\b(D[0-9o]?_[0-9a-f]+)((?:->m[0-9a-f]+)+)\[([at]\d+)\]")
_FLOAT = r"(?:[0-9]+\.[0-9]+(?:[eE][+-]?\d+)?f)"
_UPDATE = re.compile(
    rf"^  (t\d+) = ((?:\*\(float \*\)&)?\w+(?:(?:->|\.)m[0-9a-f]+)*);\n"
    rf"  if \(\1 [<>] (?:\(-{_FLOAT}\)|{_FLOAT})\) \{{\n"
    rf"  \2 = \(\1 \+ ({_FLOAT})\);", re.M)
_PRODUCT = re.compile(r"^  (t\d+) = \(\((t\d+) - (t\d+)\) \* (t\d+)\);", re.M)


def field_addresses(text):
    """Keep the symbol base separate from the displacement of the final load."""
    for typ, name in _ARRAY.findall(text):
        use = rf"\b{name}\[([at]\d+)\]\.(?=m[0-9a-f]+\b)"
        replacement = (rf"((struct {typ} *)((char *){name} + "
                       rf"(int)sizeof(struct {typ}) * \1))->")
        result = re.sub(use, replacement, text)
        if result != text:
            yield result


def _byte_type(text, name, path):
    root = re.search(rf"extern struct (\w+) \*{name};", text)
    if not root:
        return
    owner = root[1]
    fields = path.split("->")[1:]
    for i, field in enumerate(fields):
        decl = re.search(rf"struct {owner} \{{ ([^}}]*) \}};", text)
        if not decl:
            return
        if i == len(fields)-1:
            leaf = re.search(rf"\b((?:signed|unsigned) char) {field}\[\d+\];", decl[1])
            return leaf[1] if leaf else None
        ptr = re.search(rf"\bstruct (\w+) \*{field};", decl[1])
        if not ptr:
            return
        owner = ptr[1]


def _offset_field(text, m, typ):
    """Distinguish an integer selector from an array pointer at displacement zero."""
    path = re.fullmatch(r"->(m[0-9a-f]+)->m0", m[2])
    if not path:
        return
    field = path[1]
    base = m[1] + "->" + field
    root = re.search(rf"extern struct (\w+) \*{m[1]};", text)
    decl = re.search(rf"struct {root[1]} \{{ [^}}]*?struct (\w+) \*{field};", text)
    if not decl:
        return
    ptr = f"struct {decl[1]} *"
    cast = f"({ptr})"
    masked = re.search(rf"{base} = {re.escape(cast)}\(\w+\(\) & 1\);", text)
    alias = re.search(rf"  (t\d+) = \(struct (\w+) \*\){m[1]};\n  \1->{field} \^= 1;", text)
    if not masked and not (alias and re.search(
            rf"struct {alias[2]} \{{ [^}}]*?\bint {field};", text)):
        return
    if text.count(base) != 1 + bool(masked) or text.count(ptr) != 1 + bool(masked):
        return
    value = f"(*({typ} *)({m[3]} + {base}))"
    result = text[:m.start()] + value + text[m.end():]
    return result.replace(ptr + field + ";", "unsigned int " + field + ";").replace(cast, "")


def byte_addresses(text):
    """Try an integer EE address expression only for known byte arrays."""
    for m in _BYTE.finditer(text):
        typ = _byte_type(text, m[1], m[2])
        if typ:
            offset = _offset_field(text, m, typ)
            if offset:
                yield offset
                continue
            value = f"(*({typ} *)({m[3]} + (unsigned int){m[1]}{m[2]}))"
            yield text[:m.start()] + value + text[m.end():]


def float_updates(text):
    """Preserve the accumulator operand for a guarded update or scaled difference."""
    floats = set(re.findall(r"^  float (t\d+);$", text, re.M))

    def plus(m):
        if m[1] not in floats:
            return m[0]
        prefix = m[0].rsplit("\n", 1)[0]
        return f"{prefix}\n  {m[2]} += {m[3]};"

    def product(m):
        dst, a, b, c = m.groups()
        if dst == c or not floats.issuperset(m.groups()):
            return m[0]
        return f"  {dst} = {a} - {b};\n  {dst} *= {c};"

    for rule, rewrite in ((_UPDATE, plus), (_PRODUCT, product)):
        changed = rule.sub(rewrite, text)
        if changed != text:
            yield changed
