"""Structured EE switches whose cases leave a containing branch or switch arm."""
import re


def region_switch(emitter, i, hi, follow, out, fallback):
    """Group local case labels and name nonlocal destinations without moving blocks."""
    nodes, index = emitter.N, emitter.idx
    block = nodes[i]
    default = emitter.defs.get(id(block))
    if default is None:
        return fallback(emitter, i, hi, follow, out)
    values = block.vals or range(block.base, block.base + len(block.cases))
    if len(values) != len(block.cases) or len(set(values)) != len(values):
        raise ValueError("invalid switch values")
    groups = {}
    for v, target in zip(values, block.cases):
        pos = index[id(target)]
        if target is not default or v in (values[0], values[-1]):
            groups.setdefault(pos, []).append(f"case {v}:")
    groups.setdefault(index[id(default)], []).append("default:")
    local = sorted(j for j in groups if i < j < hi)
    outside = sorted(j for j in groups if j <= i or j > hi)
    if not outside or not local or local[0] != i+1:
        return fallback(emitter, i, hi, follow, out)
    if hi in groups:
        outside.append(hi)
    out.append(f"switch ({emitter.R.ex(block.c)[0]}) {{")
    jumps = []
    for j in outside:
        nodes[j].lab = True
        jumps.extend(groups[j])
        jumps.append(f"goto L{j};")
    # Putting external labels last would redirect a local fallthrough.
    terminal = nodes[hi-1].kind == "ret"
    if not terminal:
        out.extend(jumps)
    emitter.ctx.append((follow, emitter.ctx[-1][1] if emitter.ctx else None))
    try:
        for j, end in zip(local, local[1:] + [hi]):
            out.extend(groups[j])
            out.extend(emitter.gen(j, end, emitter.at(end, hi, follow), None))
    finally:
        emitter.ctx.pop()
    if terminal:
        out.extend(jumps)
    out.append("}")
    return hi


_SELECTOR = re.compile(r"^  (t\d+) = (fn\d*_[0-9a-f]+\([^;\n]*\)|[at]\d+->m[0-9a-f]+);\n"
                       r"  switch \(\1\)", re.M)


def direct_selectors(text):
    """Fold single-use expressions immediately consumed by a switch."""
    remove = []
    for match in reversed(list(_SELECTOR.finditer(text))):
        var = match[1]
        decl = f"  int {var};\n"
        if decl not in text[:match.start()] or len(re.findall(rf"\b{var}\b", text)) != 3:
            continue
        remove.append(decl)
        text = text[:match.start()] + f"  switch ({match[2]})" + text[match.end():]
    for decl in remove:
        text = text.replace(decl, "", 1)
    return text


def switch_variants(text):
    """Try direct byte truth tests and direct call selectors independently."""
    if "switch (" not in text:
        return
    for label, src in (("nested", text), ("direct", direct_selectors(text))):
        if label == "direct" and src == text:
            continue
        yield label, src
        field = r"([at]\d+->m[0-9a-f]+)"
        new = re.sub(r"\(" + field + r" == 0\)", r"(!\1)", src)
        new = re.sub(r"\(" + field + r" != 0\)", r"(\1)", new)
        if new != src:
            yield label + "_truth", new


def boolean_flags(text, decoded):
    """CodeWarrior can use daddiu for true and branch directly on a bool."""
    if not any(i[0] == "daddiu" and i[2:] == (0, 1) for i in decoded):
        return
    for var in re.findall(r"^  int (t\d+);$", text, re.M):
        assignments = re.findall(rf"^  {var} = (.*);$", text, re.M)
        if set(assignments) != {"0", "1"} or not re.search(rf"\b{var} [!=]= 0\b", text):
            continue
        src = text.replace(f"  int {var};", f"  bool {var};")
        yield re.sub(rf"\b{var} (!=|==) 0\b", lambda m: ("!" if m[1] == "==" else "") + var, src)


def field_addresses(text, decoded):
    """Separate the lifetime of a repeated field address from its parent."""
    offsets = {i[3] for i in decoded if i[0] == "addiu" and i[2] not in (0, 28, 29)}
    for var, field in set(re.findall(r"^  if \((t\d+)->m([0-9a-f]+) != 0\) {", text, re.M)):
        if int(field, 16) not in offsets:
            continue
        decl = f"  struct S_{var} *{var};"
        cond = f"  if ({var}->m{field} != 0) {{"
        if text.count(cond) != 2 or decl not in text or "fieldPtr" in text:
            continue
        a, b, c = text.split(cond)
        if (not re.search(rf"^struct S_{var} {{ .*?\bint m{field};", a, re.M)
                or re.search(rf"\b{var} =", b)):
            continue
        start = a.replace(decl, "  int *fieldPtr;\n" + decl)
        test = "  if (*fieldPtr != 0) {"
        yield start + f"  fieldPtr = &{var}->m{field};\n" + test + b + test + c


def byte_index(text, decoded):
    """Resolve a synthetic pointer with one byte of space before padding."""
    loads = {i[3] for i in decoded if i[0] == "lbu"}
    pattern = r"^struct S_(t\d+) \{ .*?\bstruct (S_\w+) \*m([0-9a-f]+); char pad([0-9a-f]+)\[3\];"
    for m in re.finditer(pattern, text, re.M):
        var, typ, key, pad = m.groups()
        if int(key, 16) not in loads or int(pad, 16) != int(key, 16)+1:
            continue
        child = re.search(rf"^struct {typ} {{ char pad0\[(\d+)\]; unsigned char m([0-9a-f]+)\[", text, re.M)
        if not child or int(child[1]) != int(child[2], 16):
            continue
        member = f"{var}->m{key}"
        access = rf"{member}->m{child[2]}\[([at]\d+)\]"
        if not re.search(access, text):
            continue
        src = text.replace(f"struct {typ} *m{key};", f"unsigned char m{key};", 1)
        yield re.sub(access, rf"*(unsigned char *)(\1 + {member} + {child[1]})", src)


def bounded_cases(text, decoded):
    """Restore a final break at a proven unsigned upper bound as a candidate."""
    bounds = {i[3] for i in decoded if i[0] == "sltiu" and 4 <= i[3] <= 1024}
    stack = []
    for m in re.finditer(r"^  switch \([^\n]*\) \{|[{}]|^  case (\d+):", text, re.M):
        if m[0].startswith("  switch"):
            stack.append([])
        elif m[0] == "{":
            stack.append(None)
        elif m[0] == "}":
            cases = stack.pop() if stack else None
            if cases and min(cases) == 0 and max(cases)+2 in bounds:
                pos = text.rfind("\n", 0, m.start())+1
                if text[pos:m.start()] == "  ":
                    yield text[:pos] + f"  case {max(cases)+1}: break;\n" + text[pos:]
        elif stack and stack[-1] is not None:
            stack[-1].append(int(m[1]))


def dispatch_variants(text, decoded):
    for src in boolean_flags(text, decoded):
        yield "bool", src
    if "switch (" not in text:
        return
    yield from switch_variants(text)
    for src in field_addresses(text, decoded):
        yield "address", src
    for src in [text, *byte_index(text, decoded)]:
        if src != text:
            yield "byte", src
        for changed in bounded_cases(src, decoded):
            yield "bound" if src == text else "byte_bound", changed
