"""Source candidates for observed EE stack traffic and shared epilogues."""
import re

_LOCAL = re.compile(r"^  struct S_L([0-9a-f]+) l\1;$", re.M)
_PAIR = {"sb": "lb", "sh": "lh", "sw": "lw", "sd": "ld", "swc1": "lwc1"}


def stack_reloads(text, decoded):
    """Keep a store visible when a later load consumes the same stack slot."""
    stores = {}
    slots = set()
    for ins in decoded:
        if len(ins) != 4 or ins[2] != 29:
            continue
        op, _, _, off = ins
        if op in _PAIR:
            stores[off] = _PAIR[op]
        elif off in stores and op in (stores[off], stores[off] + "u"):
            slots.add(off)
    edits = []
    for m in _LOCAL.finditer(text):
        if int(m[1], 16) not in slots or re.search(rf"&l{m[1]}\b", text):
            continue
        pos = m.start() + 2
        edits.append(pos)
    if len(edits) <= 8:
        for pos in edits:
            yield text[:pos] + "volatile " + text[pos:]
    if len(edits) > 1:
        for pos in reversed(edits):
            text = text[:pos] + "volatile " + text[pos:]
        yield text


def epilogues(text):
    """Try shared returns, early exits and calls whose result is incidental."""
    sig = re.search(r"^int me_X\([^\n]*\) \{\n", text, re.M)
    if not sig:
        return
    body = text[sig.end():]
    tail = re.search(r"^  return ([at]\d+|-?\d+);\n}\s*\Z", body, re.M)
    if not tail:
        return
    prefix = body[:tail.start()]
    # In a void routine the final value can be residue in v0. Preserve calls.
    if "return " not in prefix or re.search(r"^  return (?:me_X|fn\d*_[0-9a-f]+)\(", prefix, re.M):
        calls = re.sub(r"^  return ((?:me_X|fn\d*_[0-9a-f]+)\([^;\n]*\));\n(?=(?:  }\n)*\Z)",
                       r"  \1;\n", prefix, flags=re.M)
        if "return " not in calls:
            yield "discard", text[:sig.start()] + "void" + text[sig.start()+3:sig.end()] + calls + "}\n"
    # A final default arm can fall through to the shared result register.
    if re.fullmatch(r"t\d+", tail[1]) and f"  int {tail[1]};\n" in prefix:
        arm = re.search(r"^  default:\n(?:  [^{};\n]+;\n)*?  return ([^;{}\n]+);\n  }\n\Z",
                        prefix, re.M)
        if arm and "  switch (" in prefix[:arm.start()]:
            pos = sig.end() + arm.start(1) - len("return ")
            yield "default_result", text[:pos] + tail[1] + " = " + text[pos+7:]
    last = re.search(r"^  if \(([^\n]+)\) (?:\{ } else )?\{\n  return ([^;\n]+);\n  }\n\Z", prefix, re.M)
    if last:
        head = text[:sig.end()] + prefix[:last.start()]
        cond = f"!({last[1]})" if "{ } else {" in last[0] else last[1]
        yield "select", head + f"  return ({cond}) ? {last[2]} : {tail[1]};\n}}\n"
        yield "early", head + f"  if (!({cond})) return {tail[1]};\n  return {last[2]};\n}}\n"
        yield "join", head + (f"  int result = {tail[1]};\n  if ({cond}) result = {last[2]};\n"
                              "  return result;\n}\n")


def frame_candidates(text, decoded):
    for src in _saved_return(text, decoded):
        yield "saved_return", src
    for src in _narrow_check(text):
        yield "narrow_check", src
    for src in _loop_copy(text, decoded):
        yield "loop_copy", src
    yield from epilogues(text)
    for changed in stack_reloads(text, decoded):
        yield "reload", changed
        for label, src in epilogues(changed):
            yield "reload_" + label, src


def _saved_return(text, decoded):
    sig = re.search(r"^void me_X\([^\n]*\) \{\n", text, re.M)
    if not sig or "return" in text[sig.end():] or not text.rstrip().endswith("}"):
        return
    final = re.search(r"^  (t\d+) = [^;\n]+;\n(?:  }\n)*}\s*\Z", text, re.M)
    if not final or f"  int {final[1]};" not in text[sig.end():]:
        return
    if not any(i[0:2] == ("daddu", 2) and 16 <= i[2] <= 23 and i[3] == 0 for i in decoded[-15:]):
        return
    decl = f"  int {final[1]};\n"
    body = text[sig.end():].rstrip()[:-1] + f"  return {final[1]};\n}}\n"
    head = text[:sig.start()] + "int" + text[sig.start()+4:sig.end()]
    yield head + body
    yield head + decl + body.replace(decl, "", 1)


def _narrow_check(text):
    match = re.search(r"^  (t\d+) = \((unsigned (?:short|char))\)(fn\d*_[0-9a-f]+)\([^;\n]*\);\n"
                      r"  return \(\2\)\1 == \(\2\)(a\d+->m[0-9a-f]+);\n}\s*\Z", text, re.M)
    if not match:
        return
    var, typ, fn, field = match.groups()
    decl = f"  int {var};\n"
    if decl not in text or f"int {fn}(" not in text or text.count(fn+"(") != 2:
        return
    src = text[:match.start()].replace(decl, f"  {typ} {var};\n").replace(f"int {fn}(", f"{typ} {fn}(")
    src += match[0].splitlines()[0].replace(f"({typ})", "") + "\n"
    src += f"  if ({var} != {field}) {{\n  return 0;\n  }}\n  return 1;\n}}\n"
    yield src
    yield src.replace(f"({typ})", "")


def _loop_copy(text, decoded):
    # A saved-register copy just before the latch can survive at level zero.
    if not any(i[0] == "daddu" and 16 <= i[1] <= 23 and 16 <= i[2] <= 23 and i[3] == 0
               and decoded[j+1] == ("nop",) and decoded[j+2][0] == "bne"
               and i[2] in decoded[j+2][1:3] for j, i in enumerate(decoded[:-2])):
        return
    for m in re.finditer(r"^  (t\d+) = \(struct (S_t\d+) \*\)\1->m[0-9a-f]+;\n  }", text, re.M):
        var, typ = m.groups()
        decl = f"  struct {typ} *{var};\n"
        if decl not in text[:m.start()] or "nextItem" in text:
            continue
        y = text[:m.end()-3] + f"  nextItem = {var};\n" + text[m.end()-3:]
        yield y.replace(decl, decl + f"  struct {typ} *nextItem;\n", 1)
