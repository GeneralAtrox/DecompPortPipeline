"""Recover CodeWarrior EE unsigned conversion idioms as source candidates."""
import re


_LIMIT = r"2\.1474836e\+09f"
_HEAD = rf"^  if \({_LIMIT} > (?P<src>t\d+)\) {{\n"
_HIGH = rf"\(int\)\((?P=src) - {_LIMIT}\) \| \(int\)0x80000000;"
_RETURN = re.compile(
    _HEAD + r"  return \(int\)(?P=src);\n  }\n  return " + _HIGH + "$", re.M)
_FINAL = re.compile(
    _HEAD + r"  (?P<dst>[at]\d+->m[\da-f]+) = \(int\)(?P=src);\n"
    r"  return (?P<ret>t\d+);\n  }\n  (?P=dst) = " + _HIGH +
    r"\n  return (?P=ret);\n}\s*\Z", re.M)
_HALF = (r"\(float\)\(\(\(unsigned int\)(?P=src) >> \(unsigned int\)1\)"
         r" \| \((?P=src) & 1\)\)")
_TO_FLOAT = re.compile(
    r"^  if \((?P<src>t\d+) >= 0\) {\n  (?P<dst>t\d+) = \(float\)(?P=src);\n"
    r"  } else {\n  (?P=dst) = \((?P<half>" + _HALF + r") \+ (?P=half)\);\n  }$", re.M)
_STORE = re.compile(
    _HEAD + r"  (?P<dst>[at]\d+(?:->m[\da-f]+)?) = \(int\)(?P=src);\n"
    r"(?P<tail>(?:  t\d+ = [^;{}\n]+;\n)?)  } else {\n"
    r"  (?P=dst) = " + _HIGH + r"\n(?P=tail)  }$", re.M)


def unsigned_conversions(text):
    """Propose a cast only when both paths have the same remaining effects.

    The compiler controls out-of-range behavior. Require full target comparison
    before accepting any candidate, including the branch delay slots.
    """
    changes = []
    for m in _TO_FLOAT.finditer(text):
        if f"  int {m['src']};\n" in text and f"  float {m['dst']};\n" in text:
            changes.append((m.start(), m.end(),
                            f"  {m['dst']} = (float)(unsigned int){m['src']};"))
    for pattern in (_RETURN, _STORE):
        for m in pattern.finditer(text):
            if f"  float {m['src']};\n" not in text:
                continue
            if pattern is _RETURN:
                prefix, tail = "return ", ""
            else:
                prefix, tail = m["dst"] + " = ", m["tail"].rstrip("\n")
            line = f"  {prefix}(unsigned int){m['src']};"
            changes.append((m.start(), m.end(), line + ("\n" + tail if tail else "")))
    for start, end, replacement in changes:
        yield text[:start] + replacement + text[end:]
    if len(changes) > 1:
        for start, end, replacement in sorted(changes, reverse=True):
            text = text[:start] + replacement + text[end:]
        yield text


def final_unsigned_store(text):
    """Try a void signature if both exits return an unassigned temporary."""
    m = _FINAL.search(text)
    if not m or f"  float {m['src']};\n" not in text:
        return
    ret = m["ret"]
    decl = f"  int {ret};\n"
    if decl not in text or len(re.findall(rf"\b{ret}\b", text)) != 3:
        return
    if not re.search(r"^int me_X\(", text, re.M) or re.search(r"\breturn\b", text[:m.start()]):
        return
    prefix = text[:m.start()].replace(decl, "").replace("int me_X(", "void me_X(")
    result = prefix + f"  {m['dst']} = (unsigned int){m['src']};\n}}\n"
    yield result
    yield from unsigned_conversions(result)
