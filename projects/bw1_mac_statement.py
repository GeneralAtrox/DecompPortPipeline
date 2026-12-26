"""What one statement of a C++ file declares, read from its head without a compiler."""
from __future__ import annotations

import re

from projects.bw1_mac_types import FIXED, OPERATORS, TYPEDEFS, Mangled, base_name, cpp_type, split_args, strip_top_const

PP_IF, PP_ELSE, PP_END = "\x01", "\x02", "\x03"  # what `bw1_mac_source.mask` leaves of #if, #else and #endif


def match_close(text, at, open_, close):
    depth, saved = 0, []
    for m in re.compile(f"[{re.escape(open_ + close)}{PP_IF}{PP_ELSE}{PP_END}]").finditer(text, at):
        c = m.group()
        if c == open_:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return m.start()
        elif c == PP_IF:
            saved.append(depth)
        elif c == PP_ELSE and saved:
            depth = saved[-1]
        elif c == PP_END and saved:
            saved.pop()
    return len(text) - 1


FUNCTION = re.compile(
    r"(?P<name>(?:[A-Za-z_]\w*(?:<[^()]*?>)?\s*::\s*)*"
    r"(?:operator\s*(?:\(\s*\)|\[\s*\]|(?:new|delete)\b(?:\s*\[\s*\])?|[^\s\w(]{1,3}|[\w:<>*& ]+?)|~?\s*[A-Za-z_]\w*))\s*\(")
_DECLSPEC = r"__declspec\s*\((?:[^()]|\([^()]*\))*\)"
_ATTRIBUTE = re.compile(r"__attribute__\s*\(\((?:[^()]|\([^()]*\))*\)\)")
# The name is whole and only bases follow it: `struct Foo::Info Info = {` is no class `Foo` with a base `Info Info =`.
CLASS_HEAD = re.compile(
    rf"\b(?:class|struct|union)\s+(?:(?:{_DECLSPEC}|{_ATTRIBUTE.pattern})\s*)*(?:[A-Z][A-Z_0-9]+\s+)?"
    r"([A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*(?:<[^{]*?>)?)\s*(?:(?<!:):(?!:)[^:(=][^(=]*)?$"
)
ENUM_CLASS = re.compile(r"\benum\s+(?:class|struct)\b")
# The head of a type whose body stands in the statement that declares a variable of it.
_INLINE_TYPE = re.compile(rf"\b(?:enum|class|struct|union)\b(?:{_DECLSPEC}|{_ATTRIBUTE.pattern}|[^;{{}}()=])*\{{")
_TYPE_ALONE = re.compile(r"(?:class|struct|union)\s+[\w:]+\s*$|enum\s+[\w:]+\s*(?::[\w:\s]+)?$")
_NO_PART_OF_IT = re.compile(
    rf"{_DECLSPEC}|{_ATTRIBUTE.pattern}|\b(?:__stdcall|__cdecl|__fastcall|__thiscall|__forceinline|WINAPIV?|CALLBACK"
    r"|APIENTRY|PASCAL|CDECL|STDMETHODCALLTYPE)\b"
)
# `Room :: Count` as `Room::Count`, but not `int ::Count`, which is no member of `int`.
BUILTIN = frozenset("void bool char short int long float double signed unsigned const volatile static extern __int64 wchar_t".split())
QUALIFIER = re.compile(r"(\w*)(\s*)::\s*")
# What makes `(*Name)(int)` or `(Room::*const Name)(int)` no list of parameters.
_POINTS = re.compile(r"(?:(?:[\w:<>,*&\s]*::)?\s*[*&]\s*(?:(?:const|volatile)\b\s*)*)+")
# The same with the name of a calling convention that is not known here, as in `(AILCALLBACK* Name)(int)`.
_CALLED = re.compile(rf"(?:\s*[A-Za-z_]\w*\s*(?=\*))?{_POINTS.pattern}")
_ARRAYS = r"\s*(?:\[[^\]]*\]\s*)*"
# What a declarator in parentheses starts with after its `*`: a name that is whole, or parentheses again.
_DECLARED = re.compile(
    r"\s*(?:\(|(?P<name>(?:::\s*)?(?:[A-Za-z_]\w*(?:<[^()]*?>)?\s*::\s*)*[A-Za-z_]\w*)\s*(?:[\[(]|$))"
)
# A type of one word that nothing else tells from a macro or a constructor.
_ONE_WORD = re.compile(
    r"(?P<sure>(?:(?:(?:static|extern|const|volatile|register|mutable|class|struct|union|enum)\b|\"[^\"]*\")\s*)*)"
    r"(?:::\s*)?\w+(?:\s*::\s*\w+)*"
)
_BEFORE_PAREN = re.compile(r"\boperator\b|[<>(\[=]")


def join_scopes(text):
    return QUALIFIER.sub(lambda m: m[1] + (m[2] if m[1] in BUILTIN else "") + "::", text) if "::" in text else text


def inline_bodies(text, lo=0, hi=None):
    """[(offset of `{`, offset of `}`)] of each type that a statement defines beside what it declares."""
    found, hi = [], len(text) if hi is None else hi
    while m := _INLINE_TYPE.search(text, lo, hi):
        close = match_close(text, m.end() - 1, "{", "}")
        if close >= hi or text[close] != "}":
            break
        found.append((m.end() - 1, close))
        lo = close + 1
    return found


def without_bodies(text):
    """The statement with `int` for each such type: neither its names nor its `=` are those of the variable."""
    out, at = [], 0
    for _, close in inline_bodies(text):
        out += [text[at:_INLINE_TYPE.search(text, at).start()], "int "]
        at = close + 1
    return "".join(out) + text[at:]


def _name_at_end(text):
    """(offset, parts) of the name that a declarator ends with: `Room<Pair<int> >::Count` is two parts."""
    m = re.search(r"[A-Za-z_]\w*$", text)
    if not m:
        return None
    at, parts = m.start(), [m[0]]
    while text.endswith("::", 0, at):
        end, args = at - 2, ""
        if text.endswith(">", 0, end):
            depth, open_ = 0, end
            while open_ and (depth or open_ == end):
                open_ -= 1
                depth += (text[open_] == ">") - (text[open_] == "<")
            args, end = re.sub(r"\s+", "", text[open_:end]), len(text[:open_].rstrip())
        m = re.search(r"[A-Za-z_]\w*$", text[:end])
        if not m or m[0] in BUILTIN:
            break
        at = m.start()
        parts.insert(0, m[0] + args)
    return at, parts


def _first_paren(text):
    """The offset of the `(` that follows the type, whatever this ends with: not one in `<...>`, `[...]` or a value.
    Of an operator it is the offset of that word; None if the statement has no such `(`."""
    depth = at = 0
    while m := _BEFORE_PAREN.search(text, at):
        c, at = m[0], m.end()
        if c in "<>":
            depth = max(0, depth + (1 if c == "<" else -1))
        elif c == "[" or c == "(" and depth:
            at = match_close(text, m.start(), c, "]" if c == "[" else ")") + 1
        elif c == "(":
            return m.start()
        elif not depth:
            return None if c == "=" else m.start()
    return None


def _is_word(name):
    return name in BUILTIN or name in TYPEDEFS


def _is_type(before):
    """Whether a declarator follows what stands before a `(`, and not the parameters of a function or a macro. None if
    only what comes after can tell."""
    plain, was = before.strip(), None
    while "<" in plain and plain != was:
        was, plain = plain, re.sub(r"<[^<>]*>", " ", plain).strip()
    last = re.search(r"\w+$", plain)
    if plain.endswith(("*", "&", ",")) or last and _is_word(last[0]):
        return True
    word = _ONE_WORD.fullmatch(plain)
    return False if word is None else True if word["sure"] or "<" in before else None


def _unwrapped(text):
    """The statement with blanks for the parentheses of a declarator that say nothing, and what `_first_paren` has of it.
    Those of `int (Count) = 5` say nothing, and of `int (*(Hook))(int)` the inner ones, but those of `int (*Rows)[4]` do."""
    given, first = text, _first_paren(text)
    at = first
    while at and text[at] == "(" and text[:at].strip() and (is_type := _is_type(text[:at])) is not False:
        close = match_close(text, at, "(", ")")
        inner, after = text[at + 1:close], text[close + 1:]
        points, is_value = _POINTS.match(inner), re.match(r"\s*(?:\[|=(?!\s*(?:default|delete)\b))", after)
        if not re.match(r"\s*(?:[=()\[:,]|$)", after) or not (is_type or points or is_value):
            break
        start = points.end() if points else 0
        found = _DECLARED.match(inner, start)
        if not found or found["name"] and _is_word(found["name"]):
            break
        is_needed = points and re.match(r"\s*[(\[]", after)
        if not is_needed:
            text = f"{text[:at]} {inner} {after}"
        if not found["name"]:
            at += found.end()
        elif is_needed:
            break
        else:
            at = _first_paren(text)
    return text, first if text == given else _first_paren(text)


def _pointer(text, open_):
    """Of a declarator in parentheses that is called: the parts of the variable's name, or the offset of the
    name of a function that returns such a pointer. None if the `(` at the offset opens no declarator."""
    close = match_close(text, open_, "(", ")")
    points = _CALLED.match(text, open_ + 1, close)
    if not points or not re.match(r"\s*\(", text[close + 1:]):
        return None
    if text.startswith("(", points.end()):
        return _pointer(text, points.end())
    if (m := FUNCTION.match(text, points.end(), close)) and "operator" not in m["name"]:
        return m.start()
    name = _name_at_end(re.sub(_ARRAYS + "$", "", text[points.end():close]))
    return name[1] if name else ["?"]


def parse_decl(head, scope):
    """(kind, scope, name, params, const, virtual, template, fixed) of a statement head, or None."""
    text = re.sub(f"[{PP_IF}{PP_ELSE}{PP_END}]", " ", head)
    text = re.sub(r"^\s*(?:(?:public|private|protected)\s*:\s*)+", "", text)
    text = _NO_PART_OF_IT.sub(" ", text)
    bodies = inline_bodies(text)
    if bodies and not text[bodies[-1][1] + 1:].strip():
        return None  # a type alone
    template = False
    text = without_bodies(text)
    m = re.match(r"\s*template\s*<", text)
    if m:
        template = True
        text = text[match_close(text, m.end() - 1, "<", ">") + 1:]
    text = join_scopes(ENUM_CLASS.sub("enum", text)).strip()
    if not text or re.match(r"(?:typedef|using|friend|return|static_assert|if|for|while|switch|else|do|case|delete)\b", text):
        return None
    if _TYPE_ALONE.match(text):
        return None
    virtual = bool(re.match(r"virtual\b", text))
    text, paren = _unwrapped(text)
    pointer = _pointer(text, paren) if paren and text[paren] == "(" and text[:paren].strip() else None
    if isinstance(pointer, list):
        return ("data", (*scope, *pointer[:-1]), pointer[-1], None, False, False, template, ())
    m = None
    if pointer:
        m = FUNCTION.search(text, pointer)
    elif paren is not None:
        m = next((m for m in FUNCTION.finditer(text) if m.end() > paren and m["name"].strip() not in BUILTIN), None)
    equals = re.search(r"(?<![=!<>+\-*/&|^%])=(?!=)", text)
    if m and "operator" not in m.group("name") and equals and equals.start() < m.start():
        m = None
    if m:
        close = match_close(text, m.end() - 1, "(", ")")
        inside = text[m.end():close]
        name = re.sub(r"\s+", "", m.group("name")) if "operator" not in m.group("name") else m.group("name").strip()
        parts, at = [], 0
        depth = 0
        for i, c in enumerate(name):
            depth += (c == "<") - (c == ">") if "operator" not in name[:i + 1] else 0
            if name.startswith("::", i) and depth == 0:
                parts.append(name[at:i])
                at = i + 2
        last = name[at:].strip()
        full = (*scope, *(p for p in parts if p))
        if last.startswith("operator"):
            op = re.sub(r"\s+", "", last[len("operator"):])
            last = OPERATORS.get(op, "__op")
        elif last.startswith("~"):
            last = "__dt"
        elif full and last == base_name(full[-1]):
            last = "__ct"
        elif not text[:m.start()].strip():
            return None  # a macro invocation
        try:
            params = [strip_top_const(cpp_type(p)) for p in split_args(inside)]
        except Mangled:
            params = None
        fixed = tuple(bool(FIXED.search(p)) for p in split_args(inside))
        const = bool(re.match(r"\s*const\b", text[close + 1:]))
        return ("function", full, last, params, const, virtual, template, fixed)
    text = re.sub(_ARRAYS + r"(?::\s*\d+\s*)?$", "", text[:equals.start()] if equals else text)
    name = _name_at_end(text)
    if not name or not text[:name[0]].strip():
        return None
    return ("data", (*scope, *name[1][:-1]), name[1][-1], None, False, False, template, ())
