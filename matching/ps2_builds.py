"""Source variants for CodeWarrior branch scheduling and GP-relative loads."""
import re


def direct_loads(text):
    """Avoid materializing a pointer as an int before the final load."""
    pattern = re.compile(
        r"\*\((int|unsigned int|short|unsigned short|float) \*\)\(int\)&"
        r"(D[0-9o]?_[0-9a-f]+)\b(?!\s*(?:\.|->|\[))")
    for name in dict.fromkeys(m[2] for m in pattern.finditer(text)):
        if not re.search(rf"^extern [^;\n]+[ *]{name};$", text, re.M):
            continue
        yield pattern.sub(lambda m: f"*({m[1]} *)&{name}" if m[2] == name else m[0], text)


def conditional_values(text):
    """Join single-use call results scaled by constants in opposite branches."""
    branch = re.compile(
        r"^  if \(([^;{}\n]+)\) \{\n"
        r"  (t\d+) = (fn[0-9o]?_[0-9a-f]+\([^;\n]*\));\n"
        r"  (t\d+) = \2 ([*+\-]) (-?\d+);\n"
        r"  } else \{\n"
        r"  (t\d+) = (fn[0-9o]?_[0-9a-f]+\([^;\n]*\));\n"
        r"  \4 = \7 ([*+\-]) (-?\d+);\n  }$", re.M)
    for m in branch.finditer(text):
        if len({m[2], m[4], m[7]}) != 3:
            continue
        if any(f"  int {v};\n" not in text or len(re.findall(rf"\b{v}\b", text)) != 3
               for v in (m[2], m[7])):
            continue
        if any(not re.search(rf"^int {call.split('(')[0]}\(", text, re.M)
               for call in (m[3], m[8])):
            continue
        expr = f"  {m[4]} = ({m[1]}) ? {m[3]} {m[5]} {m[6]} : {m[8]} {m[9]} {m[10]};"
        result = text[:m.start()] + expr + text[m.end():]
        for v in (m[2], m[7]):
            result = result.replace(f"  int {v};\n", "")
        yield result


def union_loads(text):
    """Model a global read at two widths without widening a short pointer."""
    for decl in re.finditer(r"^extern short (D[0-9o]?_[0-9a-f]+);$", text, re.M):
        name = decl[1]
        wide = f"*(int *)(int)&{name}"
        if len(re.findall(rf"\b{name}\b", text)) != 3 or f"U_{name}" in text:
            continue
        if not re.search(rf"^  t\d+ = {name};$", text, re.M):
            continue
        if not re.search(re.escape(wide) + r"(?=[),;])", text):
            continue
        definition = f"union U_{name} {{ short h; int i; }};\nextern U_{name} {name};"
        result = text.replace(decl[0], definition)
        yield result.replace(f" = {name};", f" = {name}.h;").replace(wide, name + ".i")


def build_variants(text):
    for t in union_loads(text):
        yield "union", t
    for t in direct_loads(text):
        yield "direct", t
    for t in conditional_values(text):
        yield "conditional", t
