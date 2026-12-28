"""Candidate C++ emission for PS2 blocks that cannot be nested as structured loops."""
import re


def label_body(emitter):
    """Emit each block once, preserving every branch and switch edge explicitly."""
    nodes = emitter.N
    labels = {id(block): f"L{i}" for i, block in enumerate(nodes)}
    if len(labels) != len(nodes):
        raise ValueError("duplicate block")

    def jump(target):
        if id(target) not in labels:
            raise ValueError("missing block")
        return f"goto {labels[id(target)]};"

    lines = []
    for i, block in enumerate(nodes):
        lines.append(labels[id(block)] + ": ;")
        lines.extend(emitter.stmt(s) for s in block.st)
        next_block = nodes[i + 1] if i + 1 < len(nodes) else None
        if block.kind == "ret":
            if not block.st or block.st[-1][0] != "ret":
                lines.append("return;")
        elif block.kind in ("br", "go"):
            target = block.T
            if block.kind == "br":
                lines.append(f"if ({emitter.R.cond(block.c)}) {jump(target)}")
                target = block.F
            if target is None or target is not next_block:
                lines.append(jump(target))
        elif block.kind == "sw":
            default = emitter.defs.get(id(block))
            values = block.vals or range(block.base, block.base + len(block.cases))
            if len(values) != len(block.cases) or len(set(values)) != len(values):
                raise ValueError("invalid switch values")
            lines.append(f"switch ({emitter.R.ex(block.c)[0]}) {{")
            for value, target in zip(values, block.cases):
                lines.append(f"case {value}: {jump(target)}")
            lines.extend([f"default: {jump(default)}", "}"])
        else:
            raise ValueError("unknown block kind")
    return lines


# Only rewrite the translator's synthetic declarations. A guessed trailing
# extent cannot establish that adjacent globals are part of the same object.
_PAD = re.compile(r"^extern struct \{ ([^{}\n]*?)char tail\[64\]; \} (D[0-9o]?_[0-9a-f]+);$", re.M)


def external_arrays(text):
    """Use incomplete arrays for globals whose size is not established."""
    names = set()

    def declaration(match):
        fields, name = match.groups()
        names.add(name)
        return f"struct T_{name} {{ {fields.strip() or 'char first;'} }};\nextern struct T_{name} {name}[];"

    result = _PAD.sub(declaration, text)
    if not names:
        return text
    pattern = r"\b(?:" + "|".join(sorted(names)) + r")\b(?!\[\];)"
    return re.sub(pattern, lambda m: m[0] + "[0]", result)


def volatile_words(text, addresses):
    """Use literal addresses only for independently identified MMIO words."""
    for address in addresses:
        if address % 4 or not 0 <= address <= 0xfffffffc:
            raise ValueError("invalid word address")
        name = f"Do_{address:x}"
        decl = "extern struct { int m0; char tail[64]; } " + name + ";"
        if text.count(decl) != 1:
            continue
        candidate = re.sub(rf"\b{name}\.m0\b", f"(*(volatile int *)0x{address:x}u)", text.replace(decl, ""))
        if not re.search(rf"\b{name}\b", candidate):
            text = candidate
    return text


def scalar_variants(text):
    """Propose types only for locals with complete binary assignments and byte stores.

    Input uses the generated C++ dialect. Compilation and target comparison
    decide which, if any, of these alternative declarations are admissible.
    """
    unsigned = {name for name, value in re.findall(r"(?:->|\.)(m[0-9a-f]+) = (\d+);", text)
                if 128 <= int(value) <= 255}
    if unsigned:
        alt = re.sub(r"\bsigned char (m[0-9a-f]+);",
                     lambda m: "un" + m[0] if m[1] in unsigned else m[0], text)
        if alt != text:
            yield alt
    for name in re.findall(r"^  int (t\d+);$", text, re.M):
        writes = set(re.findall(rf"^  {name} = ([^;]+);$", text, re.M))
        if writes != {"0", "1"} or re.search(rf"&{name}\b", text):
            continue
        if re.search(rf"\b{name}\s*(?:[+*/%&|^-]=|\+\+|--)", text):
            continue
        for kind in ("bool", "unsigned char"):
            alt = text.replace(f"  int {name};", f"  {kind} {name};")
            alt = re.sub(rf"^  {name} = ([01]);$", lambda m: f"  {name} = " +
                         ("true;" if m[1] == "1" else "false;"), alt, flags=re.M)
            yield alt
            if f"return {name};" in text and "int me_X(" in text:
                yield alt.replace("int me_X(", f"{kind} me_X(")


def reload_variants(text):
    """Try volatile reads when a global pointer is reloaded across uses."""
    for name in re.findall(r"^extern struct T_(D[0-9o]?_[0-9a-f]+) \1\[\];$", text, re.M):
        if text.count(f"{name}[0].m0") < 2 or f"{name}[0].m0->" not in text:
            continue
        declaration = f"extern struct T_{name} {name}[];"
        yield text.replace(declaration, declaration.replace("extern ", "extern volatile "))
