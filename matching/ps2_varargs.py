"""Reconstruct CodeWarrior EE variadic register saves and argument cursors."""
import re


def variadic_count(decoded):
    """Recognize a complete suffix of saved 64-bit argument registers."""
    if not decoded or decoded[0][:3] != ("addiu", 29, 29):
        return
    frame = -decoded[0][3]
    if frame < 64 or frame % 16:
        return
    regs = []
    for op in decoded[1:20]:
        if op[0] in ("jal", "jalr", "jr", "j"):
            break
        if op[0] == "sd" and 4 <= op[1] <= 11 and op[2] == 29:
            if op[3] != frame - 8*(12-op[1]):
                return
            regs.append(op[1])
    if len(regs) >= 3 and regs[0] >= 5 and regs == list(range(regs[0], 12)):
        return regs[0]-4


def _empty(decoded, count):
    frame = -decoded[0][3]
    restore = ("addiu", 29, 29, frame)
    ret = ("jr", 31)
    tail = decoded[9-count:]
    return (all(i[0] == "sd" for i in decoded[1:9-count])
            and list(tail) in ([ret, restore], [restore, ret, ("nop",)]))


def variadic_source(text, decoded):
    """Replace an inferred frame-end local with the compiler argument cursor."""
    count = variadic_count(decoded)
    if not count:
        return
    if _empty(decoded, count):
        args = ", ".join(f"int a{i}" for i in range(count))
        return f"void me_X({args}, ...) {{}}\n"
    frame = -decoded[0][3]
    marker = f"l{frame:x}"
    match = re.search(r"me_X\(([^()]+)\) \{", text)
    if not match:
        return
    args = match[1].split(", ")
    if len(args) != 8 or any(not a.endswith(f"a{i}") for i, a in enumerate(args)):
        return
    cursor = re.search(
        rf"  if \({count} >= 8\) \{{\n  (t\d+) = 0;\n  \}} else \{{\n"
        rf"  (t\d+) = 8;\n  \2 = \2 - {count};\n  \1 = \2 \* 8;\n  \}}\n", text)
    if not cursor or text.count(f"(int)&{marker} - {cursor[1]}") != 1:
        return
    stores = re.findall(r"^  (l[0-9a-f]+)\.m([0-9a-f]+) = a([0-7]);$", text, re.M)
    buffers = {name for name, _, i in stores if int(i) >= count}
    if len(buffers) != 1:
        return
    buf, = buffers
    start = int(buf[1:], 16)
    homes = [op[3] for op in decoded[:16] if op[0] == "sw" and op[2] == 29
             and 4 <= op[1] < 4+count and op[3] > start]
    if not homes:
        return
    # Optimized code may omit earlier named homes but still reserve space.
    size = (frame - 64 - 16 - start) // 16 * 16
    if size <= 0 or start + size > min(homes):
        return
    if not size:
        return
    for name, offset, i in stores:
        if name != buf:
            continue
        pos = start + int(offset, 16)
        if int(i) >= count and pos != frame - 8*(8-int(i)):
            return
        if int(i) < count and pos not in homes:
            return
        field = f"{name}.m{offset}"
        text = text.replace(f"  {field} = a{i};\n", "")
        if int(i) < count:
            text = re.sub(rf"\b{re.escape(field)}\b", f"a{i}", text)
    if re.search(rf"\b{buf}\.m(?!0\b)", text):
        return
    text = text.replace(match[0], "me_X(" + ", ".join(args[:count]) + ", ...) {")
    text = text.replace(cursor[0], "")
    for temp in cursor.groups():
        text = text.replace(f"  int {temp};\n", "")
    info = "__builtin_args_info(2)"
    expr = f"(int)__builtin_next_arg(a{count-1}) - ({info} >= 8 ? 0 : (8 - {info}) * 8)"
    text = text.replace(f"(int)&{marker} - {cursor[1]}", expr)
    for name in (buf, marker):
        text = re.sub(rf"^struct S_L{name[1:]}(?: \{{[^}}]*\}})?;\n",
                      "", text, flags=re.M)
        decl = f"  struct S_L{name[1:]} {name};\n"
        text = text.replace(decl, f"  char {buf}[{size}];\n" if name == buf else "")
    text = text.replace(f"{buf}.m0", f"{buf}[0]")
    return text

def wrapper_variants(text):
    """Test whether a formatter ignores call results or forwards the last one."""
    yield text
    tail = re.search(r"  return (t\d+);\n\}\s*$", text)
    if tail and "int me_X(" in text:
        temp = tail[1]
        stripped = text[:tail.start()] + "}\n"
        stripped = stripped.replace(f"  int {temp};\n", "")
        stripped = re.sub(rf"  {temp} = (?=fn\w+\()", "  ", stripped)
        stripped = re.sub(r"  return (?=fn\w+\()", "  ", stripped)
        if not re.search(rf"\b{temp}\b|\breturn\b", stripped):
            yield stripped.replace("int me_X(", "void me_X(")
    call = re.search(r"  (t\d+) = (fn\w+\(\));\n  (fn\w+\([^;\n]+, )\1\);", text)
    if call and len(re.findall(rf"\b{call[1]}\b", text)) == 3:
        nested = "  " + call[3] + call[2] + ");"
        yield text.replace(call[0], nested).replace(f"  int {call[1]};\n", "")
