"""Recover bounded EE array accesses, accumulators and narrow predicates."""
import re


def indexed_argument(text):
    """Use a caller's scale and explicit bound to propose an array member."""
    sig = re.search(r"\bme_X\(([^()\n]*)\) \{", text)
    if not sig or "struct Indexed" in text:
        return
    for ty, width in (("short", 2), ("unsigned short", 2), ("int", 4),
                      ("signed char", 1), ("unsigned char", 1)):
        index = r"([ta]\d+)" if width == 1 else rf"\(([ta]\d+) \* {width}\)"
        pattern = rf"(?:\({ty}\))?\*\({ty} \*\)\(\((a\d+) \+ {index}\) \+ (\d+)\)"
        for m in re.finditer(pattern, text):
            base, var, off = m.groups()
            if (f"int {base}" not in sig[1].split(", ") or int(off) % width
                    or int(off) > 65535 or var == base):
                continue
            bounds = set(re.findall(rf"\b{var} < (\d+)\b", text))
            if len(bounds) != 1:
                continue
            size, = bounds
            if not 0 < int(size) <= 65535:
                continue
            body = text[sig.end():].replace(m[0], f"{base}->values[{var}]")
            if re.search(rf"\b{base}\b(?!->values\[)", body):
                continue
            pad = f"char pad[{off}]; " if int(off) else ""
            layout = f"struct Indexed {{ {pad}{ty} values[{size}]; }};\n"
            args = re.sub(rf"\bint {base}\b", f"struct Indexed *{base}", sig[1])
            yield layout + text[:sig.start(1)] + args + text[sig.end(1):sig.end()] + body
            return


def accumulators(text):
    """A compound update can change register priority in unoptimized code."""
    pattern = re.compile(r"^  (t\d+) = \1 ([+\-]) ((?:\([\w ]+\))?[at]\d+(?:->m[0-9a-f]+)?);$", re.M)
    return pattern.sub(r"  \1 \2= \3;", text)


def narrow_tests(text):
    sig = re.search(r"\bme_X\(([^()\n]*)\) \{", text)
    if not sig:
        return
    for var in re.findall(r"\bunsigned (?:char|short) (a\d+)\b", sig[1]):
        # Keep explicit nonzero comparison, avoid extending a zero test.
        updated = text.replace(f"({var} == 0)", f"(!{var})")
        updated = updated.replace(f"({var} != 0)", f"(0 != {var})")
        if updated != text:
            yield updated


def float_range(text):
    """Fold a short-circuit interval test without reversing float comparisons."""
    pattern = re.compile(
        r"\bint me_X\((float f\d+, float f\d+, float f\d+)\) \{\n"
        r"  bool (t\d+);\n  \2 = (f\d+ [<>]=? f\d+);\n"
        r"  if \(\2\) \{\n  return (f\d+ [<>]=? f\d+);\n  \}\n  return \2;\n\}")
    if pattern.search(text):
        yield pattern.sub(r"bool me_X(\1) { return (\3) && (\4); }", text)


def predicate_variants(text):
    for t in float_range(text):
        yield "float", t
    for t in narrow_tests(text):
        yield "narrow", t
    for t in indexed_argument(text):
        yield "indexed", t
        updated = accumulators(t)
        if updated != t:
            yield "indexed-sum", updated
    updated = accumulators(text)
    if updated != text:
        yield "sum", updated
