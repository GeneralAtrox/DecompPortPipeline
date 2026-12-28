"""Recover EE integer widths across generated call boundaries.

These transformations propose source for full object comparison. Register
traffic alone cannot establish a unique C++ signature.
"""
import re

from matching.ps2_calls import _PROTO
from matching.ps2_outgoing import narrow_comparisons


def _consumers(code):
    """Find direct use of v0 after the call delay slot."""
    for pos, op in enumerate(code):
        if op[0] != "jal" or pos + 2 >= len(code):
            continue
        use = code[pos+2]
        if use[0] == "sd" and use[1] == 2:
            yield op[1], "store"
        elif use[0] in ("beq", "bne") and 2 in use[1:3]:
            yield op[1], "compare"


def _result(text, decl, target):
    start, end = decl.span("result")
    return text[:start] + target + text[end:]


def result_widths(text, code):
    uses = set(_consumers(code))
    for decl in _PROTO.finditer(text):
        name = decl["name"]
        address = int(name.split("_")[1], 16)
        if (address, "store") in uses and decl["result"] in ("int", "unsigned int"):
            yield "stored", _result(text, decl, "long long")
        if (address, "compare") in uses and decl["result"] == "long long":
            t = _result(text, decl, "int")
            yield "compared", t
            for var in re.findall(rf"^  (t\d+) = {name}\(", text, re.M):
                local = f"  long long {var};"
                if local in t:
                    yield "compared_local", t.replace(local, f"  int {var};")


def wide_inputs(text, code):
    """Carry an incoming 64-bit shift operand through mixed-width calls."""
    params = re.search(r"\bme_X\(([^()\n]*)\) \{", text)
    if not params:
        return
    for reg in sorted({i[2] for i in code if i[0] in ("dsrl", "dsra", "dsll")
                       and 4 <= i[2] <= 11}):
        arg = f"a{reg-4}"
        if f"int {arg}" not in params[1].split(", "):
            continue
        if not re.search(rf"\((?:unsigned )?long long\){arg}\b", text):
            continue
        pos = params.start(1) + params[1].index(f"int {arg}")
        t = text[:pos] + "long long" + text[pos+3:]
        yield "input", t
        for m in _PROTO.finditer(t):
            if "long long" not in m["args"]:
                continue
            args = m["args"].split(", ")
            for j, ty in enumerate(args):
                if ty != "long long":
                    continue
                changed = args[:j] + ["int"] + args[j+1:]
                yield "input_call", t[:m.start("args")] + ", ".join(changed) + t[m.end("args"):]


def inverted_flag(text):
    if text.count("  return ") != 1 or "int me_X(" not in text:
        return
    end = re.search(r"^  return (t\d+) \^ 1;\n}\s*\Z", text, re.M)
    if end and f"  bool {end[1]};" in text:
        yield text[:end.start()].replace("int me_X(", "bool me_X(") + f"  return !{end[1]};\n}}\n"


def width_candidates(text, code):
    yield from result_widths(text, code)
    yield from wide_inputs(text, code)
    for t in inverted_flag(text):
        yield "inverted", t
    for t in narrow_comparisons(text):
        yield "cast", t
