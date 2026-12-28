"""Candidate changes to inferred R5900 call declarations, for object testing."""
import re

_PROTO = re.compile(
    r"^(?P<result>[\w *]+?)\s+(?P<name>fn[0-9o]?_[0-9a-f]+)\((?P<args>[^();\n]*)\);$",
    re.MULTILINE,
)
_WIDE = re.compile(r"\b(?:unsigned )?long long\b(?!\s*\*)")


def narrow_calls(text):
    """Try one inferred integer width at a time and a uniform ABI alternative.

    A scalar 64-bit argument and a 32-bit argument can occupy the same EE
    register. They differ in the extensions generated at their call sites.
    Never narrow memory, a pointer, a definition, or the result type.
    """
    slots = [
        (m.start("args") + item.start(), m.start("args") + item.end())
        for m in _PROTO.finditer(text) for item in _WIDE.finditer(m["args"])
    ]
    if not slots:
        return
    whole = text
    for start, end in reversed(slots):
        whole = whole[:start] + "int" + whole[end:]
    yield whole
    if len(slots) > 1:
        for start, end in slots:
            yield text[:start] + "int" + text[end:]


def direct_retargets(original, candidate):
    """Map J/JAL targets only when every other instruction is identical."""
    if len(original) != len(candidate):
        return None
    mapping = {}
    for a, b in zip(original, candidate):
        if a >> 26 in (2, 3) and a >> 26 == b >> 26:
            before, after = (a & 0x3ffffff) << 2, (b & 0x3ffffff) << 2
            if mapping.setdefault(before, after) != after:
                return None
        elif a != b:
            return None
    return {a: b for a, b in mapping.items() if a != b}


def trim_external_padding(text):
    """Remove synthetic tails on single-field externs while keeping the field itself."""
    return re.sub(
        r"^(extern struct \{ (?:struct \w+ \*|(?:unsigned )?(?:int|char|short|long long|float) )"
        r"m0;) char tail\[64\];( \} D[0-9o]?_[0-9a-f]+;)$",
        r"\1\2", text, flags=re.MULTILINE,
    )


def widened_results(text, decoded):
    """Try 64-bit results where a direct call is followed by a low-word shift.

    The shift alone does not prove a signature. Retain explicit conversions
    at uses and validate the entire recompiled body.
    """
    targets = set()
    for i, op in enumerate(decoded):
        if op[0] != "jal":
            continue
        for use in decoded[i + 2:i + 7]:
            if use[0] in ("jal", "jalr", "j", "jr"):
                break
            if use[0] == "dsll32" and use[2:] == (2, 0):
                targets.add(op[1])
                break
    slots = [m.span("result") for m in _PROTO.finditer(text)
             if m["result"] in ("int", "unsigned int")
             and int(m["name"].split("_")[1], 16) in targets]
    if not slots:
        return
    for group in [slots] + ([[item] for item in slots] if len(slots) > 1 else []):
        variant = text
        for start, end in reversed(group):
            prefix = "unsigned " if text[start:end].startswith("unsigned") else ""
            variant = variant[:start] + prefix + "long long" + variant[end:]
        yield variant


def ordered_accesses(text):
    """Try ordered reads and writes without changing function result types.

    Only target the emitter's object arguments and named data fields.
    Matching instruction order alone cannot establish original qualifiers.
    """
    seen = {text}
    args = list(dict.fromkeys(re.findall(r"\bstruct S_a\d+ \*a\d+\b", text)))
    for group in [args] + [[a] for a in args[:4]]:
        variant = text
        for arg in group:
            variant = re.sub(r"\b" + re.escape(arg) + r"\b", "volatile " + arg, variant)
        if variant not in seen:
            seen.add(variant)
            yield variant
    for kind in ("float", "int", "unsigned char", "short", "unsigned short", "long long", "u128"):
        pattern = r"([;{]\s*)(" + kind + r" m[0-9a-f]+\b)"
        variant = re.sub(pattern, r"\1volatile \2", text)
        if variant not in seen:
            seen.add(variant)
            yield variant


def argument_result(text, decoded):
    """Recover an in-place scalar assignment before the delay-slot result move."""
    if len(decoded) < 2 or decoded[-2] != ("jr", 31):
        return None
    move = decoded[-1]
    if len(move) != 4 or move[:2] != ("daddu", 2) or move[3] or not 4 <= move[2] <= 11:
        return None
    arg = f"a{move[2]-4}"
    signature = re.search(r"^(int|unsigned int) me_X\(([^()]*)\) \{", text, re.M)
    result = re.search(r"^  return ([^;\n]+);\n\}\s*\Z", text, re.M)
    if not signature or not result or signature.end() >= result.start():
        return None
    params = signature[2].split(", ")
    index = move[2]-4
    if index >= len(params) or params[index] != f"{signature[1]} {arg}":
        return None
    if result[1] == arg or not re.search(rf"\b{arg}\b", result[1]):
        return None
    return text[:result.start()] + f"  {arg} = {result[1]};\n  return {arg};\n}}\n"


def unsigned_half_stores(text, decoded):
    """Try unsigned fields for high-half constants loaded with ORI before SH."""
    values = {a[3] for a, b in zip(decoded, decoded[1:])
              if a[0] == "ori" and a[2] == 0 and a[3] >= 32768
              and b[0] == "sh" and b[1] == a[1]}
    fields = set()
    for var, field, value in re.findall(r"\b(\w+)->(m[0-9a-f]+) = (\d+);", text):
        if int(value) not in values:
            continue
        match = re.search(rf"\bstruct (\w+) \*{var}\b", text)
        if match:
            fields.add((match[1], field))
    changed = text
    for owner, field in sorted(fields):
        pattern = rf"(\bstruct {owner} \{{[^}}\n]*?)(?<!unsigned )(?<!signed )\bshort {field};"
        changed = re.sub(pattern, rf"\g<1>unsigned short {field};", changed)
    if changed == text:
        return
    yield changed
    # A padding-only declaration is not evidence for a global's full size.
    # Only relax it when the source uses the symbol solely by address.
    for decl in re.finditer(r"extern struct \{\s+char tail\[64\]; \} (D[0-9o]?_[0-9a-f]+);", changed):
        name = decl[1]
        others = changed[:decl.start()] + changed[decl.end():]
        uses = re.findall(rf"\b{name}\b", others)
        if uses and len(uses) == len(re.findall(rf"&{name}\b(?![.\[])", others)):
            yield changed[:decl.start()] + f"extern char {name}[];" + changed[decl.end():]
