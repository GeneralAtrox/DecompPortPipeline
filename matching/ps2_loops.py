"""Recover indexed source loops from CodeWarrior strength reduction and unrolling.

Only generate candidates. Verify every compiled body, including all relocations.
"""
import re


_LOOP = re.compile(
    r"^  (?P<i>[at]\d+) = 0;\n  do \{\n"
    r"(?P<body>(?:(?!  (?:do \{|\} while)).*\n)+?)"
    r"  (?P=i) = (?P=i) \+ 1;\n"
    r"(?P<stores>(?:  [at]\d+->m[\da-f]+ = [^;\n]+;\n)*)"
    r"  (?P<p>[at]\d+) = \((?P<type>struct \w+ \*)\)(?P=p)->m(?P<step>[0-9a-f]+);\n"
    r"  \} while \((?P=i) < (?P<n>\d+)\);", re.M)


def indexed_loops(source):
    """Keep the initial pointer unchanged when it is dead at loop exit."""
    for match in _LOOP.finditer(source):
        i, p, body = match.group("i", "p", "body")
        if re.search(rf"\b{i}\b", match["stores"]):
            continue
        body += match["stores"]
        n, step = int(match["n"]), int(match["step"], 16)
        tail = source[match.end():]
        if (not 0 < n <= 32767 or not 0 < step <= 32767 or p == i
                or re.search(rf"\b{p}\b", tail)
                or re.search(rf"\b(?:{p}|{i})\s*=(?!=)|\b(?:goto|continue|break)\b", body)
                or "indexed_item" in source or not re.search(rf"\b{p}\b", body)):
            continue
        expr = f"({match['type']})((char *){p} + {i} * {step})"
        head = f"  for ({i} = 0; {i} < {n}; ++{i}) {{\n"
        for local in (True, False):
            start = head
            if local:
                start += f"  {match['type']}indexed_item = {expr};\n"
            code = re.sub(rf"\b{p}\b", "indexed_item" if local else f"({expr})", body)
            yield source[:match.start()] + start + code + "  }" + tail


def unrolled_loop(seq):
    """Fold a word copy with zero fill or a signed halfword reduction."""
    if len(seq) < 12 or seq[-2:] != [("jr", 31), ("nop",)]:
        return None
    ops = [x[0] for x in seq]
    if any(x not in {"sltu", "sltiu", "slti", "beq", "bne", "nop", "daddu",
                     "addu", "addiu", "lw", "sw", "sll", "lh", "jr"} for x in ops):
        return None
    if ops.count("lh") == 8 and ops.count("addu") == 8 and ops.count("slti") == 1:
        loads = [x for x in seq if x[0] == "lh"]
        _, _, counter, limit = seq[ops.index("slti")]
        start = loads[0][3]
        if (start < 0 or start % 2 or limit <= 0 or limit % 8 or counter == 0
                or ("addiu", counter, counter, 8) not in seq
                or ("addiu", 4, 4, 16) not in seq
                or any(x[2:] != (4, start+2*i) for i, x in enumerate(loads))
                or [x[1:] for x in seq if x[0] == "addu"] != [(2, 2, x[1]) for x in loads]):
            return None
        return f"""int me_X(short *src) {{
  int sum = 0;
  for (int i = 0; i < {limit}; ++i) sum += src[{start//2}+i];
  return sum;
}}
"""
    if ops.count("lw") != 9 or ops.count("sw") != 10 or ops.count("slti") != 2:
        return None
    loads = [x for x in seq if x[0] == "lw"]
    stores = [x for x in seq if x[0] == "sw"]
    start = stores[0][3]
    limits = [x[3] for x in seq if x[0] == "slti"]
    if (start < 0 or start % 4 or limits[0] <= 0 or limits[0] != limits[1]
            or ("addiu", 3, 3, 8) not in seq or ("addiu", 3, 3, 1) not in seq
            or any(x[2:] != (10, 4*i) for i, x in enumerate(loads[:8]))
            or any(x[1:] != (loads[i][1], 9, start+4*i) for i, x in enumerate(stores[:8]))
            or loads[8][3] or stores[8][1] != loads[8][1] or stores[8][3] != start
            or stores[9][1] or stores[9][3] != start):
        return None
    return f"""void me_X(int *dst, int *src, unsigned n) {{
  int i;
  for (i = 0; i < n; ++i) dst[{start//4}+i] = src[i];
  for (; i < {limits[0]}; ++i) dst[{start//4}+i] = 0;
}}
"""


_ALL = re.compile(
    r"  (?P<i>t\d+) = (?P<start>\d+);\n  do \{\n"
    r"  if \((?P<test>[^\n]+)\) \{\n  return 0;\n  \}\n"
    r"  (?P=i) = (?P=i) \+ 1;\n  (?P<result>t\d+) = 1;\n"
    r"  \} while \((?P=i) < (?P<limit>\d+)\);\n  return (?P=result);")


def all_pass(source):
    """Fold the success constant assigned in a loop branch delay slot."""
    for m in _ALL.finditer(source):
        if (m["i"] == m["result"] or int(m["start"]) >= int(m["limit"])
                or re.search(rf"\b{m['result']}\b", m["test"])):
            continue
        i = m["i"]
        loop = source[:m.start()] + f"""  for ({i} = {m['start']}; {i} < {m['limit']}; ++{i}) {{
    if ({m['test']}) return 0;
  }}
  return 1;""" + source[m.end():]
        yield loop
        call = re.fullmatch(rf"!(fn[0-9o]?_[0-9a-f]+)\({i}, \(a0 \+ \d+\)\)", m["test"])
        if call and loop.count("a0") == 2 and "me_X(int a0)" in loop:
            proto = call[1] + "(int, int);"
            if proto in loop:
                yield loop.replace(proto, call[1] + "(int, char *);").replace(
                    "me_X(int a0)", "me_X(char *a0)")


def first_free(seq):
    """Find an unused record, optionally setting the low bit in its flag byte."""
    ops = " ".join(x[0] for x in seq)
    if ops == "daddu nop lw andi bne addiu beq nop addiu slti bne addiu daddu nop jr nop":
        width, field, claim = 4, "int", ""
    elif ops == "daddu nop lbu andi bne addiu ori beq sb nop addiu slti bne addiu daddu nop jr nop":
        width, field, claim = 1, "unsigned char", "      item->flags |= 1;\n"
        if seq[6][1:] != (3, seq[2][1], 1) or seq[8][1:] != (3, 2, 0):
            return None
    else:
        return None
    offset, step, count = seq[2][3], seq[-5][3], seq[-7][3]
    if (not 0 < count <= 32767 or not width < step <= 32767 or step % width
            or not 0 < offset <= 32767 or offset % width or seq[2][2] != 4
            or seq[5][1:] != (2, 4, offset) or seq[3][1:] != (3, seq[2][1], 1)
            or seq[-5][1:3] != (4, 4) or seq[-8][1:] != (seq[0][1], seq[0][1], 1)):
        return None
    return f"""struct Slot {{ {field} flags; char tail[{step-width}]; }};
struct Pool {{ char pad[{offset}]; Slot slots[{count}]; }};
Slot *me_X(Pool *pool) {{
  for (int i = 0; i < {count}; ++i) {{
    Slot *item = &pool->slots[i];
    if (!(item->flags & 1)) {{
{claim}      return item;
    }}
  }}
  return 0;
}}
"""
