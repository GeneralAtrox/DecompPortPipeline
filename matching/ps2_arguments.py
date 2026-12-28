"""Recover argument use and evaluation order for EE source candidates."""
import re

from matching.ps2_calls import _PROTO


def discards_first_arg(code):
    """Only admit straight-line prefixes that overwrite a0 before any use."""
    if list(code[:2]) == [("jr", 31), ("nop",)]:
        return True
    for op in code:
        if op == ("nop",):
            continue
        if op[0] in ("sw", "sd", "sq") and op[2] == 29 and op[1] != 4:
            continue
        if op[0] == "lui":
            if op[1] == 4:
                return True
        elif op[0] in ("addiu", "daddiu", "lw", "lbu", "lh", "ori"):
            if op[2] == 4:
                return False
            if op[1] == 4:
                return True
        elif op[0] in ("daddu", "addu", "or"):
            if 4 in op[2:]:
                return False
            if op[1] == 4:
                return True
        else:
            return False
    return False


def unused_constants(text, definitions):
    """Remove a constant argument only when all observed targets discard it."""
    changes = []
    for decl in _PROTO.finditer(text):
        if decl["args"] not in ("int", "unsigned int"):
            continue
        name = decl["name"]
        sites = list(re.finditer(rf"\b{name}\((-?\d+)\)", text))
        if not sites or len(sites) + 1 != len(re.findall(rf"\b{name}\b", text)):
            continue
        bodies = list(definitions(name))
        if not bodies or not all(discards_first_arg(code) for code in bodies):
            continue
        spans = [decl.span("args"), *(s.span(1) for s in sites)]
        changes.extend(spans)
        yield _remove(text, spans)
    if changes:
        yield _remove(text, changes)


def _remove(text, spans):
    for a, b in sorted(spans, reverse=True):
        text = text[:a] + text[b:]
    return text


def saved_constant(text, code):
    """Recognize a saved register assigned a literal then immediately restored."""
    if len(code) != 7:
        return
    frame, save, assign, restore, pop, ret, delay = code
    if (frame[:3] != ("addiu", 29, 29) or save != ("sq", 16, 29, 0)
            or assign[:3] != ("addiu", 16, 0) or restore != ("lq", 16, 29, 0)
            or pop != ("addiu", 29, 29, -frame[3]) or ret != ("jr", 31)
            or delay != ("nop",)):
        return
    match = re.fullmatch(r"\s*int me_X(\([^()]*\)) \{\s*int (t\d+);\s*return \2;\s*\}\s*", text)
    if match:
        yield f"void me_X{match[1]} {{\n  int local = {assign[3]};\n}}\n"
