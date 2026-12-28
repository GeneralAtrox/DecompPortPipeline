"""CodeWarrior EE optimization profiles and callback lifetime candidates."""
import re
import shlex
from itertools import combinations

from matching.ps2_arguments import compared_results, indexed_call_base

_TRANSFORMS = ("loop_invariants", "strength_reduction", "common_subs")


def optimization_profiles(flags):
    """Yield argv tuples. Each pragma consumes a single argument containing a space."""
    for level in ("-O3,p", "-O4,p", "-O3,s", "-O2,p"):
        for count in range(1, len(_TRANSFORMS) + 1):
            for names in combinations(_TRANSFORMS, count):
                if level == "-O2,p" and names != ("common_subs",):
                    continue
                options = tuple(x for n in names for x in ("-pragma", f"opt_{n} off"))
                yield (level, *flags[1:], *options)


def format_flags(flags):
    """Represent one compiler argument list in a worklist field."""
    return shlex.join(flags)


def parse_flags(value):
    return tuple(shlex.split(value))


def callback_cursor(text):
    """Use a pointer to successive callback records alongside the loop count."""
    pattern = re.compile(
        r"^  int (t\d+);\n  int (t\d+);\n  \1 = 0;\n"
        r"  while \(\1 < (D\d*_[a-f0-9]+\.m0)\) \{\n"
        r"  \2 = (D\d*_[a-f0-9]+)\[\1\]\.m0;\n"
        r"  if \(\(int\)fn\d*_[a-f0-9]+ [!=]= \2\) \{\n"
        r"  \(\(void \(\*\)\(int\)\)\2\)\(\4\[\1\]\.m4\);\n"
        r"  }\n  \1 = \1 \+ 1;\n  }\n}\s*\Z", re.M)
    m = pattern.search(text)
    if not m or "cursor" in text or m[1] == m[2]:
        return
    decl = re.search(rf"^extern struct (S_\w+) {m[4]}\[\];$", text, re.M)
    if not decl or f"struct {decl[1]} {{ int m0; int m4; }};" not in text:
        return
    body = m[0].replace(f"{m[4]}[{m[1]}].", "cursor->")
    body = body.replace(f"  {m[1]} = {m[1]} + 1;", f"  ++cursor;\n  {m[1]} = {m[1]} + 1;")
    yield text[:m.start()] + f"  struct {decl[1]} *cursor = {m[4]};\n" + body


def callback_candidates(text):
    """Try evaluating a call before materializing a callback's address."""
    yield from callback_cursor(text)
    if not re.search(r"[!=]= \(int\)fn\d*_[a-f0-9]+\)", text):
        return
    for y in compared_results(text):
        yield y
        yield from indexed_call_base(y)
        block = re.search(r"^(?:  (?:struct S_\w+ \*|int )t\d+;\n){2,}", y, re.M)
        if block:
            yield y[:block.start()] + "".join(reversed(block[0].splitlines(True))) + y[block.end():]
