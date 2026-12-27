"""What one statement of a C++ file declares, read from its head without a compiler."""
from __future__ import annotations

import re
from functools import lru_cache

from projects.bw1_mac_types import FIXED, LITERAL, OPERATORS, TYPEDEFS, Mangled, base_name, cpp_type, split_args, strip_top_const

PP_IF, PP_ELSE, PP_END = "\x01", "\x02", "\x03"  # what `mask` leaves of #if, #else and #endif


_LETTER = re.compile(r"[^\n]")
_MASKED = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'"
                     r"|(?m:^)[ \t]*#(?:\\\n|/\*.*?\*/|//[^\n]*|[^\n])*", re.S)
_DIRECTIVE = re.compile(r"\s*#\s*(\w*)")


def blank(text):
    return _LETTER.sub(" ", text) if "\n" in text else " " * len(text)


def _masked(m):
    s = m[0]
    if s[0] == "/":
        return " " * len(s) if s[1] == "/" else blank(s)
    if s[0] in "\"'":
        return s[0] + blank(s[1:-1]) + s[-1] if len(s) > 1 else s
    lead = len(s) - len(s.lstrip())
    word = _DIRECTIVE.match(s)[1]
    mark = PP_IF if word.startswith("if") else PP_ELSE if word in ("else", "elif") else PP_END if word == "endif" else " "
    return blank(s[:lead]) + mark + blank(s[lead + 1:])


def mask(text):
    """Blank comments, literals and preprocessor lines, keeping offsets; #if/#else/#endif leave a marker."""
    return _MASKED.sub(_masked, text)


_MARKS = {PP_IF, PP_ELSE, PP_END}
_BRACKETS = {pair: re.compile(f"[{re.escape(pair)}{PP_IF}{PP_ELSE}{PP_END}]") for pair in ("()", "[]", "{}", "<>")}
_SIMPLE = {open_: re.compile(rf"\{open_}[^\{open_}\{close}{PP_IF}{PP_ELSE}{PP_END}]*\{close}") for open_, close in ("()", "[]", "{}", "<>")}


def close_of(text, at, open_, close, depth=0):
    """(offset of the bracket that closes the one at `at`, how many `#endif` before it belong to an `#if` before `at`,
    [depth at each `#if` that is still open there]). Of a bracket that only one arm of an `#if` opens, the other arms are
    another way to write the same: they are passed over."""
    if not depth and (simple := _SIMPLE[open_].match(text, at)):
        return simple.end() - 1, 0, []
    saved, ends, others = [], 0, 0
    for m in _BRACKETS[open_ + close].finditer(text, at):
        c = m.group()
        if others:
            others += (c == PP_IF) - (c == PP_END)
            ends += not others
        elif c == open_:
            depth += 1
        elif c == close:
            depth -= 1
            if depth == 0:
                return m.start(), ends, saved
        elif c == PP_IF:
            saved.append(depth)
        elif c == PP_ELSE:
            if saved:
                depth = saved[-1]
            else:
                others = 1
        elif saved:
            saved.pop()
        else:
            ends += 1
    return len(text) - 1, ends, saved


def match_close(text, at, open_, close):
    return close_of(text, at, open_, close)[0]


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
_CONVENTION = re.compile("WINAPI|CALLBACK|APIENTRY|PASCAL|CDECL|STDMETHODCALLTYPE")  # one of these or `__` is what _NO_PART_OF_IT has to find
_NAME_AT_END = re.compile(r"[A-Za-z_]\w*$")
_SPACE = re.compile(r"\s+")
_IN_ANGLES = re.compile(r"<[^<>]*>")
_WORD_AT_END = re.compile(r"\w+$")
_VALUE_AFTER = re.compile(r"\s*(?:\[|=(?!\s*(?:default|delete)\b))")
_AFTER_DECLARATOR = re.compile(r"\s*(?:[=()\[:,]|$)")
_CALLED_OR_ARRAY = re.compile(r"\s*[(\[]")
_PAREN = re.compile(r"\s*\(")
_ARRAYS_AT_END = re.compile(_ARRAYS + "$")
_ARRAYS_OR_BITS = re.compile(_ARRAYS + r"(?::\s*\d+\s*)?$")
_NO_MARKS = str.maketrans(dict.fromkeys(_MARKS, " "))
_ACCESS = re.compile(r"\s*(?:(?:public|private|protected)\s*:\s*)+")
_TEMPLATE = re.compile(r"\s*template\s*<")
_NO_DECLARATION = re.compile(r"(?:typedef|using|friend|return|static_assert|if|for|while|switch|else|do|case|delete)\b")
SPECIFIER = r"(?:static|extern|const|volatile|virtual|inline|__inline|__forceinline|mutable|explicit|register|friend|constexpr|thread_local)\b"
_VIRTUAL = re.compile(rf"(?:{SPECIFIER}\s+)*virtual\b")
_EQUALS = re.compile(r"(?<![=!<>+\-*/&|^%])=(?!=)")
_CONST = re.compile(r"\s*const\b")


_SPACED = re.compile(r"\s::|::\s")


def join_scopes(text):
    return QUALIFIER.sub(lambda m: m[1] + (m[2] if m[1] in BUILTIN else "") + "::", text) if "::" in text and _SPACED.search(text) else text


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
    m = _NAME_AT_END.search(text)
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
            args, end = _SPACE.sub("", text[open_:end]), len(text[:open_].rstrip())
        m = _NAME_AT_END.search(text[:end])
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


def is_type(before):
    """Whether a declarator follows what stands before a `(`, and not the parameters of a function or a macro. None if
    only what comes after can tell."""
    plain, was = before.strip(), None
    while "<" in plain and plain != was:
        was, plain = plain, _IN_ANGLES.sub(" ", plain).strip()
    last = _WORD_AT_END.search(plain)
    if plain.endswith(("*", "&", ",")) or last and _is_word(last[0]):
        return True
    word = _ONE_WORD.fullmatch(plain)
    return False if word is None else True if word["sure"] or "<" in before else None


def _unwrapped(text):
    """The statement with blanks for the parentheses of a declarator that say nothing, and what `_first_paren` has of it.
    Those of `int (Count) = 5` say nothing, and of `int (*(Hook))(int)` the inner ones, but those of `int (*Rows)[4]` do."""
    given, first = text, _first_paren(text)
    at = first
    while at and text[at] == "(" and text[:at].strip() and (typed := is_type(text[:at])) is not False:
        close = match_close(text, at, "(", ")")
        inner, after = text[at + 1:close], text[close + 1:]
        points, is_value = _POINTS.match(inner), _VALUE_AFTER.match(after)
        if not _AFTER_DECLARATOR.match(after) or not (typed or points or is_value):
            break
        start = points.end() if points else 0
        found = _DECLARED.match(inner, start)
        if not found or found["name"] and _is_word(found["name"]):
            break
        is_needed = points and _CALLED_OR_ARRAY.match(after)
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
    if not points or not _PAREN.match(text, close + 1):
        return None
    if text.startswith("(", points.end()):
        return _pointer(text, points.end())
    if (m := FUNCTION.match(text, points.end(), close)) and "operator" not in m["name"]:
        return m.start()
    name = _name_at_end(_ARRAYS_AT_END.sub("", text[points.end():close]))
    return name[1] if name else ["?"]


@lru_cache(maxsize=None)
def _parameters(inside):
    """(types, whether each is spelled int32_t or uint32_t) of a parameter list. The same few are read again and again."""
    listed = split_args(inside)
    try:
        types = tuple(strip_top_const(cpp_type(p)) for p in listed)
    except Mangled:
        types = None
    return types, tuple(bool(FIXED.search(p)) for p in listed)


def parse_decl(head, scope):
    """(kind, scope, name, params, const, virtual, template, fixed) of a statement head, or None."""
    text = head if _MARKS.isdisjoint(head) else head.translate(_NO_MARKS)
    if m := _ACCESS.match(text):
        text = text[m.end():]
    if "__" in text or _CONVENTION.search(text):
        text = _NO_PART_OF_IT.sub(" ", text)
    if "{" in text:
        bodies = inline_bodies(text)
        if bodies and not text[bodies[-1][1] + 1:].strip():
            return None  # a type alone
        text = without_bodies(text)
    template = False
    m = _TEMPLATE.match(text)
    if m:
        template = True
        text = text[match_close(text, m.end() - 1, "<", ">") + 1:]
    text = join_scopes(ENUM_CLASS.sub("enum", text) if "enum" in text else text).strip()
    if not text or _NO_DECLARATION.match(text) or _TYPE_ALONE.match(text):
        return None
    virtual = bool(_VIRTUAL.match(text))
    text, paren = _unwrapped(text)
    pointer = _pointer(text, paren) if paren and text[paren] == "(" and text[:paren].strip() else None
    if isinstance(pointer, list):
        return ("data", (*scope, *pointer[:-1]), pointer[-1], None, False, False, template, ())
    m = None
    if pointer:
        m = FUNCTION.search(text, pointer)
    elif paren is not None:
        m = next((m for m in FUNCTION.finditer(text) if m.end() > paren and m["name"].strip() not in BUILTIN), None)
    equals = _EQUALS.search(text) if "=" in text else None
    if m and "operator" not in m.group("name") and equals and equals.start() < m.start():
        m = None
    if m:
        close = match_close(text, m.end() - 1, "(", ")")
        name = _SPACE.sub("", m.group("name")) if "operator" not in m.group("name") else m.group("name").strip()
        parts, at = [], 0
        if "::" in name:
            depth = 0
            for i, c in enumerate(name.partition("operator")[0]):
                depth += (c == "<") - (c == ">")
                if name.startswith("::", i) and depth == 0:
                    parts.append(name[at:i])
                    at = i + 2
        last = name[at:].strip()
        full = (*scope, *(p for p in parts if p))
        if last.startswith("operator"):
            op = _SPACE.sub("", last[len("operator"):])
            last = OPERATORS.get(op, "__op")
        elif last.startswith("~"):
            last = "__dt"
        elif full and last == base_name(full[-1]):
            last = "__ct"
        elif not text[:m.start()].strip():
            return None  # a macro invocation
        params, fixed = _parameters(text[m.end():close])
        if params is None and any(LITERAL.match(p) for p in split_args(text[m.end():close])):
            return ("data", full, last, None, False, False, template, ())
        const = bool(_CONST.match(text, close + 1))
        return ("function", full, last, None if params is None else list(params), const, virtual, template, fixed)
    text = _ARRAYS_OR_BITS.sub("", text[:equals.start()] if equals else text)
    name = _name_at_end(text)
    if not name or not text[:name[0]].strip():
        return None
    return ("data", (*scope, *name[1][:-1]), name[1][-1], None, False, False, template, ())
