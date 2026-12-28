"""Recover guarded virtual calls with an argument live through a branch.

The generated virtual layout uses two leading words before slot zero.
Always compare the full object, including the branch and the JALR delay slot.
"""
import re


_GUARD = re.compile(
    r"  if \((?P<field>a0->m(?P<offset>[0-9a-f]+)) "
    r"(?P<op>[<>]) (?P<limit>\d+)\) \{(?P<invert> \} else \{)?\n"
    r"  \(\((?P<cls>V\d+_\d+) \*\)a1\)->v(?P<slot>\d+)\("
    r"(?P<data>a0->m[0-9a-f]+|\(\(char \*\)a0 \+ \d+\))(?P<end>\);)\n"
)


def _witness(window):
    load, test, branch, delay, vtable, a, method, call, b = window
    if (load[0] not in ("lb", "lh", "lw", "lbu", "lhu") or load[1:3] != (6, 17)
            or test[:3] != ("slti", 1, 6) or branch[:3] != ("beq", 1, 0)
            or delay != ("nop",) or vtable != ("lw", 25, 16, 0)
            or method[:3] != ("lw", 25, 25) or call != ("jalr", 31, 25)):
        return None
    if a == ("daddu", 4, 16, 0):
        a, b = b, a
    if a[:3] != ("addiu", 5, 17) or b != ("daddu", 4, 16, 0):
        return None
    return load[3], test[3], method[3], a[3]


def guarded_length(text, decoded):
    """Restore a checked length in a2 only when field, bound, slot and data agree."""
    witnesses = [_witness(decoded[i:i+9]) for i in range(len(decoded)-8)]
    for m in _GUARD.finditer(text):
        if (m["op"] == ">") != bool(m["invert"]):
            continue
        data = m["data"]
        offset = int(data[5:], 16) if data.startswith("a0->m") else int(data.split()[-1][:-1])
        key = (int(m["offset"], 16), int(m["limit"])+int(bool(m["invert"])),
               (int(m["slot"])+2)*4, offset)
        if witnesses.count(key) != 1:
            continue
        method = f"v{m['slot']}"
        owner = m["cls"]
        decl = re.compile(rf"(struct {owner} \{{[^}}]*?virtual void {method}\(void \*)\);")
        if len(decl.findall(text)) != 1:
            continue
        calls = re.findall(rf"\(\({owner} \*\)\w+\)->{method}\(", text)
        if len(calls) != 1:
            continue
        result = text[:m.start("end")] + ", " + m["field"] + text[m.start("end"):]
        yield decl.sub(r"\g<1>, int);", result)

def trim_argument_homes(text, decoded):
    """End a local struct before contiguous 16-byte argument slots at frame top."""
    if not decoded or decoded[0][:3] != ("addiu", 29, 29):
        return text
    frame = -decoded[0][3]
    if frame <= 0 or frame % 16:
        return text
    slots = set()
    for ins in decoded[1:16]:
        if ins[0].startswith(("j", "b")):
            break
        if (ins[0] in ("sw", "sb", "sh", "sd", "sq")
                and 4 <= ins[1] <= 11 and ins[2] == 29):
            slots.add(ins[3])
    top = frame
    while top - 16 in slots:
        top -= 16
    if top == frame:
        return text

    def shorten(m):
        start = int(m[2], 16) + int(m[3], 16)
        if start + int(m[4]) != frame or start > top or not int(m[3], 16):
            return m[0]
        pad = f"char pad{m[3]}[{top-start}]; " if top > start else ""
        return m[1] + pad + "};"

    return re.sub(r"(struct S_L([0-9a-f]+) \{ [^}\n]*?; )char pad([0-9a-f]+)\[(\d+)\]; \};",
                  shorten, text)
