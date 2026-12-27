"""Statements that hold more than one declaration: `static int A = 1, B[4];`, and `DECLARE_LIST(Room)` before a method."""
from __future__ import annotations

import re

from projects.bw1.mac_statement import BUILTIN, PP_ELSE, PP_END, PP_IF, SPECIFIER, blank, is_type, match_close, parse_decl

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
    rf"{_BLANK}(?:{SPECIFIER}{_BLANK})*(?!{SPECIFIER})"
    r"(?!(?:__declspec|__attribute__|decltype|alignas|operator|if|for|while|switch|return|else|do|catch|sizeof|NEW)\b)([A-Za-z_]\w*)\s*(?=\()")
_GOES_ON = re.compile(rf"{_BLANK}(?=[A-Za-z_~*&(]|::|\[\[)")
_ATTRIBUTE = re.compile(rf"{_BLANK}(?:{SPECIFIER}{_BLANK})*(?P<attr>(?:__declspec|__attribute__|alignas)\s*\(|\[(?=\[))")
_CV = re.compile(rf"(?:(?:const|volatile)\b{_BLANK})+")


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
_GROUP = re.compile(r"\s*\(")
_ARRAY = re.compile(r"\s*\[")


def _array_pointers(rest, parts):
    """Expose (*Rows)[4] to name lookup. Peel balanced wrappers at the start of each declarator only."""
    for at in (0, *(comma + 1 for comma in parts)):
        while group := _GROUP.match(rest, at):
            opening = group.end() - 1
            close = match_close(rest, opening, "(", ")")
            if not _ARRAY.match(rest, close + 1):
                break
            inner = rest[opening + 1:close]
            if "*" not in inner and "&" not in inner:
                break
            rest = rest[:opening] + " " + inner + " " + rest[close + 1:]
            at = opening + 1
    return rest


def _parenthesized(argument, rest, specified):
    """A bare (*y) needs a known type or a declaration specifier to distinguish it from MACRO(x)(*y)."""
    typed = is_type(argument)
    if typed is False:  # LH_RETURN(__cdecl* Proc)(...) already has a declarator in the first group
        return False
    close = match_close(rest, 0, "(", ")")
    inner, after = rest[1:close], rest[close + 1:].lstrip()
    if after.startswith(","):
        following = _array_pointers(after[1:], ())
        parts = commas(following)
        return parse_decl(argument + " " + (following[:parts[0]] if parts else following), ()) is not None
    if after.startswith(("[", "=")):
        return True
    if "*" in inner or "&" in inner:
        return after.startswith("(") or not after and (typed is True or specified)
    return typed is True


def _blank_range(head, start, end):
    return head[:start] + blank(head[start:end]) + head[end:]


def _macro(head, at):
    """Find a possible type macro past specifiers and balanced attributes. Leave the specifiers in place."""
    while attr := _ATTRIBUTE.match(head, at):
        opening = attr.end() - 1
        at = match_close(head, opening, head[opening], _CLOSE[head[opening]]) + 1
        # The address check needs to know which declarations belong to another program.
        if not (attr["attr"].startswith("__declspec") and head[opening + 1:at - 1].strip() == "dllimport"):
            head = _blank_range(head, attr.start("attr"), at)
    if m := _CALL.match(head, at):
        close = match_close(head, m.end(), "(", ")") + 1
        if start := _GOES_ON.match(head, close):
            return head, m, close, start.end()
    return None


def after_macros(head, scope):
    """Skip standalone macros or expose a type argument, keeping declarator offsets and line breaks intact."""
    at = 0
    while candidate := _macro(head, at):
        text, m, close, start = candidate
        prefix = text[at:m.start(1)]
        argument = text[m.end() + 1:close - 1].strip()
        rest = text[start:]
        # A decorator can itself take arguments. Keep any storage class before it for the next macro.
        if _macro(text, start) and not _FUNCTION_ALONE.match(rest):
            if prefix.strip():
                head = _blank_range(text, m.start(1), close)
            else:
                at = start
            continue
        # Look past trailing qualifiers only for deciding whether the rest already declares something.
        cv = _CV.match(rest)
        declarator = start + (cv.end() if cv else 0)
        bare = text[declarator:]
        if bare.startswith("(") and not _parenthesized(argument, bare, bool(prefix.strip() or cv)):
            break
        parts = commas(bare) if "," in bare else ()
        if "[" in bare and "(" in bare:
            bare = _array_pointers(bare, parts)
        first = bare[:parts[0]] if parts else bare
        pointer_or_group = first.lstrip().startswith(("*", "&", "("))
        if pointer_or_group or (
                parse_decl(first, scope) is None and (prefix.strip() or not _CALL.match(first) or _FUNCTION_ALONE.match(first))):
            if "\n" in text[close:start] and not (prefix.strip() or is_type(argument) or pointer_or_group):
                break  # an unrelated call on the next line
            if argument and parse_decl(argument + " " + first, scope):
                tail = text[close:declarator] + bare
                return prefix + argument.ljust(close - m.start(1)) + tail, at
            break
        if prefix.strip():  # A decorator before an ordinary declaration, e.g. static ALIGN(16) int Cache[4].
            return _blank_range(text, m.start(1), close)[at:], at
        at = start
    if at and parse_decl(head[at:], scope) is None:
        return head, 0
    return head[at:], at
