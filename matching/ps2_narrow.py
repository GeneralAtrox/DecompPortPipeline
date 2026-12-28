"""EE narrow values inferred from loads, comparisons and immediate formation."""
import re

_LOADS = {"lb": "signed char", "lbu": "unsigned char", "lh": "short", "lhu": "unsigned short"}
_DECL = re.compile(r"^[\w *]+? (fn(\d?)_([0-9a-f]+))\(([^()\n;]+)\);$", re.M)


def call_loads(decoded):
    """Collect argument-register loads before a direct call or in its delay slot."""
    for i, ins in enumerate(decoded[:-1]):
        if ins[0] != "jal":
            continue
        seen = set()
        for j in (i+1, *range(i-1, max(i-11, -1), -1)):
            if j and j < i and decoded[j-1][0] in ("jal", "jalr", "jr", "j"):
                break
            op = decoded[j]
            if op[0] == "nop" or op[0] in ("sw", "sd", "sq", "sb", "sh", "swc1"):
                continue
            if op[0] not in _LOADS and op[0] not in (
                    "addiu", "daddu", "addu", "lw", "ld", "lui", "ori", "andi", "sll", "or"):
                break
            reg = op[1]
            if 4 <= reg < 12 and reg not in seen and op[0] in _LOADS:
                yield ins[1], reg-4, _LOADS[op[0]]
            seen.add(reg)


def argument_loads(text, decoded, overlay):
    """Try consistent narrow loads at each generated direct-call declaration."""
    loads = {}
    for target, index, typ in call_loads(decoded):
        loads.setdefault(target, {}).setdefault(index, set()).add(typ)
    changes = []
    for m in _DECL.finditer(text):
        if int(m[2] or 0) not in (0, overlay):
            continue
        args = m[4].split(", ")
        if any(t in ("float", "double", "...") for t in args):
            continue
        for index, types in loads.get(int(m[3], 16), {}).items():
            if index < len(args) and args[index] == "int" and len(types) == 1:
                args[index] = next(iter(types))
        new = ", ".join(args)
        if new != m[4]:
            changes.append((*m.span(4), new))
            yield text[:m.start(4)] + new + text[m.end(4):]
    if len(changes) > 1:
        for start, end, value in reversed(changes):
            text = text[:start] + value + text[end:]
        yield text


def boolean_locals(text):
    """A Boolean temporary can preserve DADDIU without extra byte masks."""
    for name in re.findall(r"^  int (t\d+);$", text, re.M):
        uses = re.findall(rf"\b{name}\b", text)
        assigned = re.findall(rf"^  {name} = ([01]);$", text, re.M)
        tests = re.findall(rf"\b{name} (?:==|!=) 0(?=\))", text)
        if set(assigned) != {"0", "1"} or not tests or len(uses) != 1+len(assigned)+len(tests):
            continue
        result = text.replace(f"  int {name};", f"  bool {name};")
        for value, literal in ((0, "false"), (1, "true")):
            result = result.replace(f"  {name} = {value};", f"  {name} = {literal};")
        result = re.sub(rf"\b{name} == 0(?=\))", "!" + name, result)
        yield re.sub(rf"\b{name} != 0(?=\))", name, result)


def narrow_locals(text, decoded):
    """Try the cast width of a local that also receives a wide immediate."""
    values = {i[3] for i in decoded if i[0] == "daddiu" and i[2] == 0}
    if not values:
        return
    for name, typ in dict.fromkeys(re.findall(
            r"^  (t\d+) = \((unsigned short|short|unsigned char|signed char)\)", text, re.M)):
        decl = f"  int {name};"
        if decl in text and any(f"  {name} = {n};" in text for n in values):
            yield text.replace(decl, f"  {typ} {name};")


def boolean_result(text):
    """Propagate a local flag through a final copy into a Boolean return."""
    end = re.search(r"^  (t\d+) = (t\d+);\n  return \1;\n}\s*\Z", text, re.M)
    if not end or "int me_X(" not in text or text.count("  return ") != 1:
        return
    dest, flag = end.groups()
    if len(re.findall(rf"\b{dest}\b", text)) != 3 or f"  int {dest};" not in text:
        return
    result = text[:end.start()].replace("int me_X(", "bool me_X(")
    result = result.replace(f"  int {dest};", f"  bool {dest};")
    while True:
        changed = next(boolean_locals(result), None)
        if changed is None:
            break
        result = changed
    if f"  bool {flag};" in result:
        yield result + text[end.start():]
