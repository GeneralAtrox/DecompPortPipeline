"""Statements that hold more than one declaration: `static int A = 1, B[4];`, and `DECLARE_LIST(Room)` before a method."""
from __future__ import annotations

import re

from projects.bw1_mac_statement import BUILTIN, PP_ELSE, PP_END, PP_IF, SPECIFIER, blank, is_type, match_close, parse_decl

_BLANK = rf"[\s{PP_IF}{PP_ELSE}{PP_END}]*"
_CLOSE = {"(": ")", "[": "]", "{": "}"}
_OPEN = re.compile(r"[(\[{]")
_COMMA = re.compile(r"[(\[{<,]|\boperator\s*(?:,|<<?=?)")
_TEMPLATE = re.compile(r"(?<!\w)([A-Za-z_]\w*)\s*$")
_IN_ANGLES = re.compile(r"->|[<>]=|<<|&&|\|\||[<>(\[{=;?]")
# Where the declarator of `static const Point *Centre[2] = ...` ends its type, or its own name.
_END_OF_TYPE = re.compile(r"\b(?:__declspec|__attribute__|decltype|alignas)\s*\(|\boperator\b|(?<!:):(?!:)|[*&(\[=<]")
_NAME = re.compile(
    rf"(?:::\s*)?(?:(?!(?:{'|'.join(sorted(BUILTIN))})\b)(?<!\w)[A-Za-z_]\w*(?:<[^()=]*>)?\s*::\s*)*(?<!\w)[A-Za-z_]\w*\s*$")
_CLASS_OF_POINTER = re.compile(r"(?:(?<!\w)[A-Za-z_]\w*(?:<[^()=]*>)?\s*::\s*)+$")
_CALL = re.compile(
    rf"{_BLANK}(?:{SPECIFIER}{_BLANK})*"
    r"(?!(?:__declspec|__attribute__|decltype|alignas|operator|if|for|while|switch|return|else|do|catch|sizeof|NEW)\b)([A-Za-z_]\w*)\s*(?=\()")
_GOES_ON = re.compile(rf"{_BLANK}(?=[A-Za-z_~*&(]|::)")


def _angle_close(text, at):
    """The `>` of the template arguments that a `<` opens, or None where it compares: `A = b < 2, C = d > 1`."""
    name = _TEMPLATE.search(text[max(0, at - 120):at])
    if not name:
        return None
    if name[1] == "template":  # `template <class T = int>`
        return match_close(text, at, "<", ">")
    depth, at = 1, at + 1
    while m := _IN_ANGLES.search(text, at):
        c, at = m[0], m.end()
        if c in "([":
            at = match_close(text, m.start(), c, _CLOSE[c]) + 1
        elif c == "<" or c == ">":
            depth += 1 if c == "<" else -1
            if not depth:
                return m.start()
        elif c != "->":
            return None
    return None


def commas(text, at=0):
    """The offsets of the commas from `at` on that stand in no brackets: they part the declarators of a statement."""
    found = []
    while m := _COMMA.search(text, at):
        c, at = m[0], m.end()
        if c == ",":
            found.append(m.start())
        elif c == "<":
            at = (_angle_close(text, m.start()) or m.start()) + 1
        elif c in _CLOSE:
            at = match_close(text, m.start(), c, _CLOSE[c]) + 1
    return found


def brackets(text):
    """[(offset of an opening bracket, of its closing one)] of the outermost ones, angle brackets left aside."""
    found, at = [], 0
    while m := _OPEN.search(text, at):
        found.append((m.start(), match_close(text, m.start(), m[0], _CLOSE[m[0]])))
        at = found[-1][1] + 1
    return found


def _type_end(text, at):
    """Where the type that all declarators share ends in the text of the first one, or 0. Its `*` is not shared."""
    while m := _END_OF_TYPE.search(text, at):
        c, i = m[0], m.start()
        if c == "<" and (close := _angle_close(text, i)):
            at = close + 1
        elif c.endswith("(") and c != "(":
            at = match_close(text, m.end() - 1, "(", ")") + 1
        elif c in ("*", "&"):
            of_class = _CLASS_OF_POINTER.search(text, 0, i)  # `int Room::*Member`
            return of_class.start() if of_class else i
        elif c == "(" and is_type(text[:i]) is not False:
            return i
        else:
            text = text[:i]
            break
    name = _NAME.search(text)
    return name.start() if name else 0


def declarators(head, parts, at=0):
    """[(where it starts, where it ends, the statement with blanks for all the others)] of each declarator. `parts` are
    the commas between them, and `at` is where the body of a type that the statement defines ends."""
    shared = _type_end(head[:parts[0]], at)
    if not head[:shared].strip():
        return [(0, len(head), head)]
    bounds = list(zip([shared, *(comma + 1 for comma in parts)], [*parts, len(head)]))
    return [(lo, hi, head[:shared] + blank(head[shared:lo]) + head[lo:hi] + blank(head[hi:])) for lo, hi in bounds]


# `Width()` behind `EXPORT(float)`. Without specifiers an all-caps name looks like another macro.
_FUNCTION_ALONE = re.compile(r"(?=\w*[a-z])[A-Za-z_][\w:]*\s*\((?:[^()]|\([^()]*\))*\)\s*(?:const\s*)?(?:=\s*0\s*)?$")
_ARRAY_POINTER = re.compile(r"\s*\((\s*[*&][^()]*)\)(?=\s*\[)")


def _parenthesized(argument, rest):
    """A bare second group needs evidence of a type. MACRO(x)(y) alone is a chained call."""
    typed = is_type(argument)
    if typed is not None:  # float is a type, but __cdecl* Proc in LH_RETURN(__cdecl* Proc)(...) is already a declarator
        return typed
    close = match_close(rest, 0, "(", ")")
    inner, after = rest[1:close], rest[close + 1:].lstrip()
    return inner.lstrip().startswith(("*", "&")) or after.startswith(("[", "=", ",")) or ("*" in inner and after.startswith("("))


def _array_pointers(rest, parts):
    """For name lookup only, blank the parentheses of (*Rows)[4] in a macro rewrite.
    Only touch the start of each declarator, leaving parameters, initializers and offsets intact."""
    for at in (0, *(comma + 1 for comma in parts)):
        if m := _ARRAY_POINTER.match(rest, at):
            rest = rest[:m.start(1) - 1] + " " + m[1] + " " + rest[m.end():]
    return rest


def after_macros(head, scope):
    """(the statement without the macros without `;` before it, how many characters these are). `EXPORT(float) Width;`
    spells its type with one: keep a built-in type for the constant checks, otherwise use `int`."""
    at = 0
    while m := _CALL.match(head, at):
        close = match_close(head, m.end(), "(", ")") + 1
        start = _GOES_ON.match(head, close)
        if not start:
            break
        rest = head[start.end():]
        argument = head[m.end() + 1:close - 1].strip()
        if rest.startswith("(") and not _parenthesized(argument, rest):
            break
        # A later declarator can look like a name with the first one as its type. Test the first alone.
        parts = commas(rest) if "," in rest else ()
        first = rest[:parts[0]] if parts else rest
        prefix, width = head[at:m.start(1)], start.end() - m.start(1)
        if first.startswith(("*", "&", "(")) or (
                parse_decl(first, scope) is None and (prefix or not _CALL.match(first) or _FUNCTION_ALONE.match(first))):
            word = argument if argument in BUILTIN else "int"
            if "[" in rest and "(" in rest:
                rest = _array_pointers(rest, parts)
                first = rest[:parts[0]] if parts else rest
            if "\n" not in head[close:start.end()] and width > len(word) and parse_decl(word + " " + first, scope):
                return prefix + word.ljust(width) + rest, at
            break
        at = start.end()
    if at and parse_decl(head[at:], scope) is None:
        return head, 0
    return head[at:], at
