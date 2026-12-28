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
