"""EE source hypotheses for outgoing argument slots and recovered temporaries."""
import re

from matching.ps2_mixed import _PROTO, _sites


def _constants(code, call):
    # Only accept an uninterrupted sequence of constant stores in this block.
    values = {}
    for j in range(call + 1, max(-1, call - 24), -1):
        op = code[j]
        if j != call and (op[0].startswith("b") or op[0].startswith("j")):
            break
        if len(op) != 4 or op[2] != 29 or op[0] not in ("sd", "sw", "sq", "sh", "sb"):
            continue
        if op[3] >= 32 or op[1] == 31:
            continue
        if op[0] != "sd" or op[3] not in (0, 8, 16, 24) or op[3] in values:
            return
        if op[1] == 0:
            values[op[3]] = 0
        elif j and code[j-1][:3] == ("addiu", op[1], 0):
            values[op[3]] = code[j-1][3]
        else:
            return
    if values and sorted(values) == list(range(0, 8 * len(values), 8)):
        return [values[i] for i in sorted(values)]


def outgoing_constants(text, code):
    """Extend eight integer-class arguments only for a unique direct call."""
    for decl in _PROTO.finditer(text):
        args = decl["args"].split(", ")
        if len(args) != 8 or any(t not in ("int", "unsigned int", "void *") for t in args):
            continue
        address = int(decl["name"].split("_")[1], 16)
        calls = [i for i, op in enumerate(code) if op == ("jal", address)]
        if len(calls) != 1 or calls[0]+1 >= len(code):
            continue
        values = _constants(code, calls[0])
        sites = _sites(text, decl, 8)
        if not values or not sites or len(sites) != 2:
            continue
        end = sites[1][1]
        t = text[:end] + "".join(f", {v}" for v in values) + text[end:]
        pos = decl.end("args")
        yield t[:pos] + ", int" * len(values) + t[pos:]


def signed_halves(text):
    """Move a split sign extension before a call when its only uses finish it."""
    for m in re.finditer(r"^  (t\d+) = \(long long\)(t\d+) << 48;$", text, re.M):
        v = m[1]
        decl = f"  long long {v};"
        use = f"((long long){v} >> 48)"
        if (decl in text and use in text and
                len(re.findall(rf"\b{v}\b", text)) == 2 + text.count(use)):
            yield (text.replace(decl, f"  int {v};").replace(m[0], f"  {v} = (short){m[2]};")
                   .replace(use, v))


def _arm(lines, start):
    depth = 0
    for j in range(start, len(lines)):
        line = lines[j]
        if depth == 0 and line in ("  } else {", "  }"):
            return j
        if line.strip().startswith(("break;", "case ", "default:", "goto ")):
            return
        depth += line.count("{") - line.count("}")
        if depth < 0:
            return


def switch_ladders(text):
    """Convert nested unequal tests on a single scalar to a shared switch."""
    lines = text.splitlines(keepends=False)
    for start, line in enumerate(lines):
        m = re.fullmatch(r"  if \(([at]\d+) != (-?\d+)\) \{", line)
        if not m:
            continue
        v = m[1]
        cases = []
        for row in lines[start:]:
            cond = re.fullmatch(rf"  if \({v} != (-?\d+)\) \{{", row)
            if not cond:
                break
            cases.append(cond[1])
        if len(cases) < 3 or len(set(cases)) != len(cases):
            continue
        pos = start + len(cases)
        result = [f"  switch ({v}) {{", "  default:"]
        for case in reversed(cases):
            end = _arm(lines, pos)
            if end is None or lines[end] != "  } else {" or (case != cases[-1] and end != pos):
                break
            result.extend(lines[pos:end])
            result.extend(["  break;", f"  case {case}:"])
            pos = end+1
            close = _arm(lines, pos)
            if close is None or lines[close] != "  }":
                break
            result.extend(lines[pos:close])
            pos = close+1
        else:
            yield "\n".join(lines[:start] + result + ["  }"] + lines[pos:]) + "\n"


def adjacent_values(text):
    """Fold immediate single uses in unoptimized source candidates."""
    pattern = re.compile(r"^  (t\d+) = ([^;\n]+);\n(  [^;\n]+[;{])$", re.M)
    for m in list(pattern.finditer(text)):
        name, expr, line = m.groups()
        use = rf"\b{name}\b"
        if (len(re.findall(use, text)) != 3 or len(re.findall(use, line)) != 1
                or m[0] not in text or "&&" in line or "||" in line):
            continue
        decl = re.search(rf"^  (?:int |struct \w+ \*){name};\n", text, re.M)
        if not decl:
            continue
        if not re.fullmatch(r"(?:D\w+|\(struct \w+ \*\)a\d+->m\w+|fn\w+\([^()]*\))", expr):
            continue
        replacement = re.sub(use, lambda _: expr, line)
        text = text.replace(decl[0], "").replace(m[0], replacement)
    return text


def narrow_comparisons(text):
    for m in _PROTO.finditer(text):
        name = m["name"]
        if m["result"] != "int" or text.count(name + "(") != 2:
            continue
        for ty in ("unsigned short", "short", "unsigned char", "signed char"):
            cast = f"({ty}){name}("
            if cast in text:
                yield text.replace(m[0], ty + m[0][3:]).replace(cast, name + "(")


def outgoing_candidates(text, code, unoptimized):
    for base in [text, *outgoing_constants(text, code)]:
        if base != text:
            yield "slots", base
        for t in signed_halves(base):
            yield "half", t
        for t in switch_ladders(base):
            yield "ladder", t
        if unoptimized:
            t = adjacent_values(base)
            if t != base:
                yield "fold", t
            for u in narrow_comparisons(t):
                yield "narrow", u
