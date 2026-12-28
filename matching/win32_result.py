"""Candidate result types for the Win32 register lifter's C++ dialect.

A partial EAX definition cannot by itself establish the source return type.
Keep these as alternatives until a standalone recompile verifies the body.
"""
import re

_SIGNATURE = re.compile(r"\bU (?=(?:(?:__stdcall|__fastcall) |Self::)?run\()")
_LOW = re.compile(r"^    \*\(([BH])\*\)&eax = ", re.MULTILINE)


def result_variants(source):
    """Yield narrow and discarded results, keeping any call side effects."""
    if not _SIGNATURE.search(source):
        return
    if "    return eax;" in source:
        for width in sorted(set(_LOW.findall(source))):
            typed = _SIGNATURE.sub(width + " ", source)
            projected = typed.replace("    return eax;", f"    return *({width}*)&eax;")
            yield width, projected
            # A direct low-register return need not materialize an integer.
            folded = re.sub(
                rf"    \*\({width}\*\)&eax = ([^;\n]+);\n    return \*\({width}\*\)&eax;",
                r"    return \1;", projected,
            )
            if folded != projected:
                yield width + "_inline", folded
    if re.search(r"^    return (?!eax;|;)", source, re.MULTILINE):
        return
    if "    return eax;" in source:
        yield "void", _SIGNATURE.sub("void ", source).replace("    return eax;", "    return;")
