"""Recover CodeWarrior EE unsigned conversion idioms as source candidates."""
import re


_LIMIT = r"2\.1474836e\+09f"
_HEAD = rf"^  if \({_LIMIT} > (?P<src>t\d+)\) {{\n"
_HIGH = rf"\(int\)\((?P=src) - {_LIMIT}\) \| \(int\)0x80000000;"
_RETURN = re.compile(
    _HEAD + r"  return \(int\)(?P=src);\n  }\n  return " + _HIGH + "$", re.M)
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
