"""CodeWarrior EE local layout and unoptimized argument recovery candidates."""
import re

_LOCAL = re.compile(r"^struct S_L([0-9a-f]+) \{ (.*?) \};$", re.M)
_TAIL = re.compile(r" char pad([1-9a-f][0-9a-f]*)\[(\d+)\];$")


def bounded_locals(text):
    """Separate end padding from data in aligned locals and sized call buffers."""
    edits = []
    for decl in _LOCAL.finditer(text):
        key, fields = decl.groups()
        tail = _TAIL.search(fields)
        if not tail:
            continue
        used = int(tail[1], 16)
        size = used + int(tail[2])
        lengths = {int(x) for x in re.findall(rf"&l{key}, (\d+)\)", text)}
        if not lengths and "long long " in fields and used % 8 == 0 and size % 8:
            lengths.add(used)
        if not lengths or not used <= max(lengths) < size:
            continue
        remain = max(lengths) - used
        pad = f" char pad{tail[1]}[{remain}];" if remain else ""
        edits.append((decl.start(2) + tail.start(), decl.end(2), pad))
    result = text
    for a, b, pad in reversed(edits):
        result = result[:a] + pad + result[b:]
    if edits:
        yield result


def adjacent_fields(text):
    """Join a four-byte prefix and a following word with its trailing storage."""
    fields = dict(_LOCAL.findall(text))
    for key, prefix in fields.items():
        if prefix != "char pad0[2]; unsigned short m2;":
            continue
        other = format(int(key, 16) + 4, "x")
        tail = re.fullmatch(r"int m0; char pad4\[(\d+)\];", fields.get(other, ""))
        if not tail or not re.search(rf"&l{key}\b", text):
            continue
        var = f"  struct S_L{other} l{other};\n"
        if var not in text or not re.search(rf"&l{other}\.m0\b", text):
            continue
        result = text.replace(var, "")
        result = re.sub(rf"&l{other}\b(?:\.m0\b)?", f"&l{key}.m4", result)
        if re.search(rf"\bl{other}\b", result):
            continue
        old = f"struct S_L{key} {{ {prefix}"
        yield result.replace(old, old + f" int m4; char pad8[{tail[1]}];")


def indexed_predecessor(text):
    """Recover array[count-1] from a one-word base just below the array."""
    fields = dict(_LOCAL.findall(text))
    for key, body in fields.items():
        if body != "int m0[1];":
            continue
        other = format(int(key, 16) + 4, "x")
        block = re.fullmatch(r"char pad0\[(\d+)\];", fields.get(other, ""))
        if not block or int(block[1]) % 4 or int(block[1]) < 8:
            continue
        if not re.search(rf"&l{other}\b", text):
            continue
        var = f"  struct S_L{key} l{key};\n"
        if var not in text:
            continue
        result, n = re.subn(rf"\bl{key}\.m0\[([at]\d+)\]", rf"l{other}.m0[\1-1]",
                            text.replace(var, ""))
        if not n or re.search(rf"\bl{key}\b", result):
            continue
        old = f"struct S_L{other} {{ "
        yield result.replace(old + block[0], old + f"int m0[{int(block[1])//4}];")


def argument_copy(text, decoded):
    """Represent an argument home followed by a persistent register copy."""
    for i, ins in enumerate(decoded[:14]):
        if ins[0] != "sw" or ins[2] != 29 or not 4 <= ins[1] <= 11:
            continue
        if not any(x[0] == "lw" and x[2:] == ins[2:] and 16 <= x[1] <= 23
                   for x in decoded[i+1:i+6]):
            continue
        name = f"a{ins[1]-4}"
        sig = re.search(r" me_X\(([^()]*)\) \{\n", text)
        if not sig or not re.search(rf"^  {name} = ", text, re.M):
            continue
        arg = re.search(rf"(?:^|, )((?:struct \w+ \*|int |unsigned int )){name}\b", sig[1])
        if arg:
            pos = sig.start(1) + arg.end(1)
            yield (text[:pos] + "incoming" + text[pos+len(name):sig.end()]
                   + f"  {arg[1]}{name} = incoming;\n" + text[sig.end():])


def byte_tests(text):
    """Test zero directly instead of promoting a byte before comparison."""
    atom = r"[at]\d+(?:->m[0-9a-f]+)*"
    result = re.sub(rf"if \(({atom}) == 0\) \{{ \}} else \{{", r"if (\1) {", text)
    def condition(m):
        expr = re.sub(rf"\(({atom}) != 0\)", r"(\1)", m[0])
        return re.sub(rf"\(({atom}) == 0\)", r"(!\1)", expr)

    return re.sub(r"^  (?:if|while) \([\w.>()!&| =-]+\) \{", condition, result, flags=re.M)


def global_cursor(text, decoded):
    """Use a relocated base for a cursor initialized from two constant halves."""
    pair = re.compile(r"^  (t\d+) = (\d+);\n  (t\d+) = \(struct (\w+) \*\)\(\1 ([+-]) (\d+)\);", re.M)
    for m in pair.finditer(text):
        if len(re.findall(rf"\b{m[1]}\b", text)) != 3:
            continue
        hi, lo = int(m[2]), int(m[5] + m[6])
        if hi & 65535 or not -32768 <= lo < 32768 or not 0x100000 <= hi+lo < 0x4e0000:
            continue
        if not any(a[0] == "lui" and a[2] == hi >> 16 and b == ("addiu", a[1], a[1], lo)
                   for a, b in zip(decoded, decoded[1:])):
            continue
        name = f"D_{hi+lo:x}"
        if name in text:
            continue
        body = text[:m.start()] + f"  {m[3]} = {name};" + text[m.end():]
        body = body.replace(f"  int {m[1]};\n", "")
        typed = typed_stride(body, m[3], m[4])
        if typed:
            decl = f"extern struct {m[4]} {name}[];\n"
            yield decl + byte_tests(typed)


def typed_stride(body, cursor, typ):
    """Turn a byte stride through a temporary into a typed pointer increment."""
    step = re.search(rf"^  (t\d+) = \(int\){cursor};\n"
                     rf"  {cursor} = \(struct {typ} \*\)\(\1 \+ (\d+)\);", body, re.M)
    layout = re.search(rf"^struct {typ} \{{ ([^}}]+) \}};", body, re.M)
    if not step or not layout or body.count(f"  int {step[1]};") != 1:
        return
    if len(re.findall(rf"\b{step[1]}\b", body)) != 3:
        return
    last = re.search(r"(unsigned char|int) m([0-9a-f]+);$", layout[1])
    if not last:
        return
    stride = int(step[2])
    used = int(last[2], 16) + (4 if last[1] == "int" else 1)
    if not used <= stride <= 65536 or stride % 4:
        return
    gap = f" char gap[{stride-used}];" if stride > used else ""
    block = f"  {step[1]} = {cursor};\n  {cursor} = {step[1]} + 1;"
    result = body.replace(step[0], block).replace(f"  int {step[1]};", f"  struct {typ} *{step[1]};")
    return result.replace(layout[0], layout[0][:-3] + gap + " };"
                          + f"\ntypedef char StrideCheck[sizeof(struct {typ}) == {stride} ? 1 : -1];")
