"""CodeWarrior EE control-flow candidates. Require full recompilation checks."""
import re
from itertools import combinations


def exit_chains(decoded, start):
    """Find distinct branch destinations that themselves jump unconditionally."""
    result = set()
    for ins in decoded:
        if ins[0] not in ("beq", "bne", "bgez", "bltz", "blez", "bgtz"):
            continue
        delta = ins[-1] - start
        if delta % 4 or not 0 <= delta // 4 < len(decoded):
            continue
        if decoded[delta // 4][:3] == ("beq", 0, 0):
            result.add(delta // 4)
    return result


def explicit_exits(text, count):
    """Try early returns before else arms and in place of terminal breaks."""
    if not count or "\nvoid me_X(" not in "\n" + text:
        return
    lines = text.splitlines(True)
    sites = [i for i, line in enumerate(lines) if line in ("  } else {\n", "  break;\n")]
    for n in range(1, min(count, 3, len(sites)) + 1):
        if n > 1 and len(sites) > 12:
            break
        for subset in combinations(sites, n):
            candidate = lines.copy()
            for i in subset:
                candidate[i] = "  return;\n" + (lines[i] if "else" in lines[i] else "")
            yield "".join(candidate)


def cursor_walk(text):
    """Rejoin a loop and its empty-list path at the common tail pointer."""
    pattern = (r"^  (t\d+) = \(struct (S_\w+) \*\)(t\d+)->(m[0-9a-f]+);\n"
               r"  if \(\1 != 0\) \{\n  do \{\n"
               r"  (t\d+) = \(struct (S_\w+) \*\)\1;\n"
               r"  \1 = \(struct \2 \*\)\1->\4;\n"
               r"  \} while \(\1 != 0\);\n  \} else \{\n"
               r"  \5 = \(struct \6 \*\)\3;\n  \}\n(?=  \5->\4 = )")
    for m in re.finditer(pattern, text, re.M):
        nxt, nt, head, field, cursor, ct = m.groups()
        if len({nxt, head, cursor}) != 3:
            continue
        yield (text[:m.start()] + f"  {cursor} = (struct {ct} *){head};\n"
               f"  while (({nxt} = (struct {nt} *){cursor}->{field}) != 0) {{\n"
               f"  {cursor} = (struct {ct} *){nxt};\n  }}\n" + text[m.end():])


def narrow_forward(text):
    """A signed byte reload passed directly to a byte formal needs no promotion."""
    sig = re.search(r"\bme_X\(signed char (a\d+)\) \{", text)
    if not sig:
        return
    for call in re.finditer(rf"^  return (fn\d?_[0-9a-f]+)\({sig[1]}\);$", text, re.M):
        old = call[1] + "(int);"
        if text.count(old) == 1:
            yield text.replace(old, call[1] + "(signed char);")


def paired_calls(text):
    """Consider a void dispatch when both arms call the same final method."""
    pat = (r"^  return (fn\d?_[0-9a-f]+\([^;\n]*\));\n  }\n"
           r"((?:  [^{};\n]+;\n)+)  return \1;\n  }\n  return t\d+;\n}\s*\Z")
    m = re.search(pat, text, re.M)
    if not m or "int me_X(" not in text or text.count("  return ") != 3:
        return
    yield (text[:m.start()].replace("int me_X(", "void me_X(")
           + f"  {m[1]};\n  }} else {{\n{m[2]}  {m[1]};\n  }}\n  return;\n  }}\n}}\n")
