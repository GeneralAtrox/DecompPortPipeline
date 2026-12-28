"""What the texts of a change declare that bears on a cast of `this`: other names for `char` and the
like, constants, structs that lay bytes over an object, and macros. One hidden name is enough to take
`(char*)this + 0x114` out of the sight of a rule that only knows how it is usually written."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace

from modes.mode_a.lint_code import RAW, is_integer
from modes.mode_a.lint_scope import Bindings, qualified
from modes.mode_a.lint_text import Function, Word, closing, functions, scope_heads, words_of

_TYPEDEF = re.compile(r"\btypedef\b([^;{}()\[\]]+);")
_USING = re.compile(r"\busing\s+(\w+)\s*=\s*([^;{}()\[\]]+);")
_DEFINE = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)(\([^)\n]*\))?(.*)$", re.MULTILINE)
_ENUM = re.compile(r"\benum\b[^;{}()]*\{([^{}]*)\}")
_STRUCT = re.compile(r"\b(?:struct|class|union)\b\s*(\w*)[^;{}()]*\{")
_BASE = re.compile(r"[:,]\s*(?:(?:public|private|protected|virtual)\s+)+(\w+)")
_ARRAY = re.compile(r"\b(\w+)\s+\w+\s*\[[^\]]*\]")
_CONSTANT = re.compile(
    r"\b(?:const|constexpr)\s+(?:(?:static|unsigned|signed)\s+)*\w+\s+(\w+)\s*[=(]([^;,{}]*)[;,]"
    r"|\b\w+\s+const\s+(\w+)\s*[=(]([^;,{}]*)[;,]"
)
_LOCAL = re.compile(r"[;{}(,]\s*(?:(?:static|register|unsigned|signed)\s+)*\w+\s+(\w+)\s*=([^;,{}=]*)[;,]")
_NUMBER = re.compile(r"\.?\d[\w.]*")
_NAME = re.compile(r"[A-Za-z_]\w*")
_LIKE_CONSTANT = re.compile(r"k[A-Z]\w*|[A-Z][A-Z0-9_]+")
_NAMED_CAST = frozenset({"reinterpret_cast", "static_cast", "const_cast", "dynamic_cast"})
_IGNORED = frozenset({"const", "volatile", "struct", "class", "register", "typename"})
_PASSES, _MOST_WORDS = 6, 20_000


@dataclass(frozen=True)
class Macro:
    parameters: tuple[str, ...] | None  # None for one that takes no parenthesis
    body: tuple[str, ...]


@dataclass(frozen=True)
class Facts:
    """`types` maps a name to the words of what it stands for and its number of `*`."""

    types: Mapping[str, tuple[tuple[str, ...], int]] = field(default_factory=dict)
    constants: frozenset[str] = frozenset()
    overlays: frozenset[str] = frozenset()
    macros: Mapping[str, Macro] = field(default_factory=dict)

    def plain(self, names: Iterable[str], stars: int) -> tuple[list[str], int]:
        """Resolve aliases until a concrete type or a cycle is reached."""
        found = list(names)
        seen = set()
        while len(found) == 1:
            name = found[0].removeprefix("::").removeprefix("std::")
            found = [name]
            if name in seen or name not in self.types:
                break
            seen.add(name)
            words, more = self.types[name]
            found, stars = list(words), stars + more
        return found, stars


class AliasScopes:
    """Alias bindings at each declaration or cast, restoring the parent at closing braces."""

    def __init__(self, view: str, initial: Facts, defined: Sequence[Function]):
        self.starts, self.frames = [0], [initial]
        if "using" not in view and "typedef" not in view:
            return
        heads = scope_heads(view)
        methods = {fn.body_start: fn.name.rpartition("::")[0] for fn in defined}
        names = Bindings(dict(initial.types))
        for token in re.finditer(rf"[{{}}]|{_TYPEDEF.pattern}|{_USING.pattern}", view):
            before = names.visible
            if token[0] == "{":
                names.enter(heads.get(token.start()), methods.get(token.start(), ""))
            elif token[0] == "}":
                names.leave()
            else:
                for name, (base, stars) in _typedefs(token[0]):
                    resolved, depth = Facts(names.visible).plain(base, stars)
                    if name not in RAW and resolved != [name]:
                        names.define(name, (tuple(resolved), depth))
            if names.visible is not before:
                self.starts.append(token.start() if token[0] == "{" else token.end())
                self.frames.append(replace(initial, types=names.visible))

    def at(self, offset: int) -> Facts:
        return self.frames[bisect_right(self.starts, offset) - 1]


def _declared(text: str) -> tuple[list[str], int]:
    words = qualified([w.text for w in words_of(text) if w.text not in _IGNORED])
    names = (w.removeprefix("::").removeprefix("std::") for w in words)
    return [name for name in names if all(part.isidentifier() for part in name.split("::"))], words.count("*")


def _names_in(value: str) -> frozenset[str] | None:
    """The names that a value is made of, or None for one with neither a name nor a number."""
    words = [word.text for word in words_of(value)]
    names = frozenset(word for word in words if _NAME.fullmatch(word)) - RAW - {"sizeof"}
    return names if names or any(map(_NUMBER.fullmatch, words)) else None


def is_constant_value(text: str, known: Iterable[str]) -> bool:
    """Whether a value is made of numbers and of constants alone."""
    names = _names_in(text)
    return names is not None and names <= set(known)


@dataclass(frozen=True)
class Declared:
    """What one text declares, before the texts beside it say what its names stand for. Reading a text is the dear part,
    and one that stands beside many others is read once."""

    typedefs: tuple[tuple[str, tuple[tuple[str, ...], int]], ...]
    defines: tuple[tuple[str, bool, tuple[str, ...], int], ...]  # (name, has parameters, words, stars)
    macros: Mapping[str, Macro]
    enumerators: frozenset[str]
    values: tuple[tuple[str, frozenset[str]], ...]  # (constant, the names that its value is made of)
    structs: tuple[tuple[tuple[str, ...], frozenset[str]], ...]  # (its names, the types of its arrays)
    bases: frozenset[str]


def _typedefs(code: str) -> Iterator[tuple[str, tuple[tuple[str, ...], int]]]:
    for text in _TYPEDEF.findall(code):
        first, *others = text.split(",")
        names, stars = _declared(first)
        if len(names) < 2:
            continue
        base = tuple(names[:-1])
        yield names[-1], (base, stars)
        for other in others:
            more, stars = _declared(other)
            yield from ((name, (base, stars)) for name in more[:1])
    for name, text in _USING.findall(code):
        names, stars = _declared(text)
        yield name, (tuple(names), stars)


def _outside_functions(code: str) -> str:
    """Keep names in headers, namespaces and class declarations available to the whole unit."""
    if "typedef" not in code and "using" not in code:
        return code
    parts = []
    start = 0
    for fn in functions(code):
        brace = code.find("{", fn.offset)
        parts.append(code[start:brace])
        start = brace + len(fn.body)
    return "{}".join([*parts, code[start:]])


def _structs(code: str) -> Iterator[tuple[tuple[str, ...], frozenset[str]]]:
    for match in _STRUCT.finditer(code):
        words = words_of(code, match.end() - 1)
        end = closing(words, 0)
        if end >= len(words):
            continue
        body = code[match.end() : words[end].start]
        if kinds := frozenset(_ARRAY.findall(body)):
            after = [word.text for word in words[end + 1 : end + 8]]
            after = after[: after.index(";")] if ";" in after else []
            is_type = code[: match.start()].rstrip().endswith("typedef")
            yield (match[1], *(filter(_NAME.fullmatch, after) if is_type else ())), kinds


def declared_in(code: str) -> Declared:
    """From a text without what its comments and literals hold, but with its directives."""
    macros, defines = {}, []
    values = [(one or two, first or second) for one, first, two, second in _CONSTANT.findall(code)]
    for name, parameters, body in _DEFINE.findall(code):
        names, stars = _declared(body)
        defines.append((name, bool(parameters), tuple(names), stars))
        taken = tuple(part.strip() for part in parameters[1:-1].split(",")) if parameters else None
        macros[name] = Macro(taken, tuple(word.text for word in words_of(body)))
        if not parameters:
            values.append((name, body))
    enumerators = (re.match(r"\s*(\w+)", part) for body in _ENUM.findall(code) for part in body.split(","))
    named = ((name, _names_in(value)) for name, value in values)
    return Declared(
        tuple(_typedefs(_outside_functions(code))), tuple(defines), macros,
        frozenset(found[1] for found in enumerators if found),
        tuple((name, names) for name, names in named if names is not None),
        tuple(_structs(code)), frozenset(_BASE.findall(code)),
    )  # fmt: skip


def _constants(texts: Sequence[Declared]) -> frozenset[str]:
    found = set().union(*(text.enumerators for text in texts))
    values = [value for text in texts for value in text.values]
    for _ in range(_PASSES):  # one constant may be made of others
        more = {name for name, names in values if names <= found}
        if more <= found:
            break
        found |= more
    return frozenset(found)


def facts_from(texts: Sequence[Declared], *, scoped_last: bool = False) -> Facts:
    """What all the texts say together. Where two give one name, the last one counts."""
    types = {name: what for text in texts for name, what in text.typedefs}
    for name, has_parameters, names, stars in (one for text in texts for one in text.defines):
        if not has_parameters and names and all(word in RAW or word in types for word in names):
            types[name] = names, stars
    raw = Facts({name: what for name, what in types.items() if name not in RAW and what[0] != (name,)})
    bytes_ = {kind for text in texts for _, kinds in text.structs for kind in kinds if set(raw.plain([kind], 0)[0]) <= RAW}
    # An array of bytes or numbers makes a struct one that is laid over an object. A real base class of something is none.
    overlays = {name for text in texts for names, kinds in text.structs if kinds & bytes_ for name in names}
    overlays -= {"", *(name for text in texts for name in text.bases)}
    macros = {name: macro for text in texts for name, macro in text.macros.items()}
    visible = raw.types
    if scoped_last and texts[-1].typedefs:
        # The current view installs its aliases in lexical order. Keep header bindings until then.
        local = {name for name, _ in texts[-1].typedefs}
        visible = {name: kind for name, kind in raw.types.items() if name not in local}
        visible.update((name, kind) for text in texts[:-1] for name, kind in text.typedefs if name in local)
    return Facts(visible, _constants(texts), frozenset(overlays), macros)


def fixed_locals(body: str, facts: Facts) -> frozenset[str]:
    """The variables of a function that get a constant and are never changed."""
    found = set()
    for name, value in _LOCAL.findall(body):
        changes = re.findall(rf"\b{name}\s*(?:=(?!=)|[-+*/%|&^]=|<<=|>>=|\+\+|--)|(?:\+\+|--|&)\s*{name}\b", body)
        if len(changes) == 1 and is_constant_value(value, facts.constants):
            found.add(name)
    return frozenset(found)


def constant_terms(terms: Iterable[list[str]], constants: frozenset[str], declared: Iterable[str]) -> list[str]:
    """The terms of a sum that are fixed numbers, however they are written. `sizeof(T)` alone and
    `offsetof` name what they stand for."""
    found, declared = [], set(declared)
    for term in terms:
        words = [Word(text, 0) for text in term]
        is_fixed = is_open = False
        at = 0
        while at < len(words):
            text = words[at].text
            if text in ("offsetof", "OFFSETOF"):
                is_open = True
            elif text == "sizeof":
                at = closing(words, at + 1) if at + 1 < len(words) and words[at + 1].text == "(" else at + 1
            elif _NUMBER.fullmatch(text):
                is_fixed = True
            elif _NAME.fullmatch(text) and text not in RAW:
                is_member = at and words[at - 1].text in (".", "->")
                is_named = text in constants or _LIKE_CONSTANT.fullmatch(text) and text not in declared
                is_fixed, is_open = is_fixed or bool(is_named), is_open or is_member or not is_named
            at += 1
        if is_fixed and not is_open:
            found.append(" ".join(term))
    return found


def address_base(words: list[Word], facts: Facts) -> list[str] | None:
    """One name or member plus or minus constant terms, with grouping on either side.
    Split only additive expressions. In particular, never descend into a call or subscript.
    """
    constants = facts.constants
    pending = [(0, len(words))]
    base = None
    fixed = False
    while pending:
        lo, hi = pending.pop()
        start = at = lo
        while at < hi:
            token = words[at].text
            if token == "(":
                at = closing(words, at)
            elif token in ("+", "-"):
                if start < at:
                    pending.append((start, at))
                start = at + 1
            at += 1
        if start > lo:
            pending.append((start, hi))
        elif hi == lo:
            return None
        elif all(_NUMBER.fullmatch(w.text) or w.text in constants or w.text in
                 ("(", ")", "+", "-", "*", "/", "%", "<<", ">>", "&", "|", "^", "~") for w in words[lo:hi]):
            fixed = True
        elif words[lo].text == "(":
            close = closing(words, lo)
            if close == hi - 1:
                pending.append((lo + 1, hi - 1))
                continue
            cast = [w.text for w in words[lo + 1:close] if w.text not in _IGNORED]
            names, stars = facts.plain(["".join(cast)] if "::" in cast else cast, 0)
            if close >= hi or not names or stars or not is_integer(" ".join(names)):
                return None
            pending.append((close + 1, hi))
        elif ((hi - lo) % 2 and words[lo].text not in constants
              and all(w.text in (".", "->") for w in words[lo + 1:hi:2])
              and all(w.text.isidentifier() for w in words[lo:hi:2])):
            if base:
                return None
            base = [w.text for w in words[lo:hi:2]]
        else:
            return None
    return base if fixed else None


# --- words as a rule can read them --------------------------------------------------------------


def with_plain_casts(words: list[Word]) -> list[Word]:
    """`reinterpret_cast<T>(x)` as `((T)(x))`."""
    result, ends, at = [], [], 0
    while at < len(words):
        word = words[at]
        if word.text in _NAMED_CAST and at + 1 < len(words) and words[at + 1].text == "<":
            depth, end = 0, at + 1
            while end < len(words):
                depth += words[end].text.count("<") - (words[end].text.count(">") if words[end].text != "->" else 0)
                if depth <= 0:
                    break
                end += 1
            if end + 1 < len(words) and words[end + 1].text == "(":
                result += [Word("(", word.start), Word("(", word.start), *words[at + 2 : end], Word(")", word.start)]
                ends.append(closing(words, end + 1))
                at = end + 1
                continue
        result.append(word)
        while ends and ends[-1] == at:
            result.append(Word(")", word.start))
            ends.pop()
        at += 1
    return result


def _pasted(body: list[str]) -> list[str]:
    """The words of a macro's body with `a ## b` as one."""
    found: list[str] = []
    at = 0
    while at < len(body):
        if body[at : at + 2] == ["#", "#"] and found and at + 2 < len(body):
            found[-1] += body[at + 2]
            at += 3
        else:
            found.append(body[at])
            at += 1
    return found


def expanded(words: list[Word], facts: Facts, objects: frozenset[str]) -> list[Word]:
    """The words with each macro written out that `this`, or one of `objects`, goes into."""
    wanted = objects | {"this"}
    for _ in range(_PASSES):
        result, at, is_changed = [], 0, False
        while at < len(words):
            word, macro = words[at], facts.macros.get(words[at].text)
            end, given = at, {}
            if macro and macro.parameters is not None:
                if at + 1 >= len(words) or words[at + 1].text != "(":
                    macro = None
                else:
                    end = min(closing(words, at + 1), len(words) - 1)
                    given = dict(zip(macro.parameters, _arguments(words[at + 2 : end])))
            used = {*(macro.body if macro else ()), *(text for value in given.values() for text in value)}
            if macro is None or not used & wanted or word.text in macro.body:
                result.append(word)
                at += 1
                continue
            body = [text for one in macro.body for text in given.get(one, [one])]
            result += [Word(text, word.start) for text in ("(", *_pasted(body), ")")]
            at, is_changed = end + 1, True
        words = with_plain_casts(result)
        if not is_changed or len(words) > _MOST_WORDS:
            break
    return words


def _arguments(words: list[Word]) -> list[list[str]]:
    found: list[list[str]] = [[]]
    depth = 0
    for word in words:
        depth += (word.text in "([{") - (word.text in ")]}")
        if word.text == "," and not depth:
            found.append([])
        else:
            found[-1].append(word.text)
    return found
