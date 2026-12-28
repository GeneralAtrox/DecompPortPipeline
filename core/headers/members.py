"""Split the body of a class into its members, and tell what each of them needs to be declared."""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from functools import cached_property, lru_cache
from typing import Callable, Iterator

from core.headers.parse import (
    _STOP,
    Decl,
    Macro,
    closing_brace,
    declarator_names,
    split_commas,
    squeeze,
    type_at,
)

_ACCESS = re.compile(r"\s*(public|protected|private)\s*:(?!:)")
_CALL = re.compile(r"\s*([A-Za-z_]\w*)\s*(\()?")
_WORD = re.compile(r"(?<!\w)[A-Za-z_]\w*(?:\s*::\s*~?[A-Za-z_]\w*)*")
_LITERAL = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'")
_FUNCTION_POINTER = re.compile(
    r"\(\s*(?:(?:__?(?:cdecl|stdcall|fastcall|thiscall|vectorcall|pascal)"
    r"|WINAPI|CALLBACK|APIENTRY)\s*)?(?:\w+\s*::\s*)*\*"
)
# `(*Name(` as in `const int (*Name(int a))[4]`, a method that returns a pointer to an array. There may be
# more of it, as in `void (*(*Name(int a))(int))(char)` or `void (WINAPI **volatile Name(int a))(int)`.
_HOW = r"(?:__?(?:cdecl|stdcall|fastcall|thiscall|vectorcall|pascal)|WINAPI|CALLBACK|APIENTRY)\b"
_POINTER_RESULT = re.compile(
    rf"(?:\(\s*(?:(?:{_HOW}|\w+\s*::)\s*)*(?:[*&]\s*(?:(?:(?:const|volatile)\b|{_HOW})\s*)*)+)+"
    r"(?!operator\b)\w+\s*(?=\()"
)
_MAX_EXPANSIONS = 200
KEYWORDS = frozenset(
    "alignas auto bool char class const double else enum explicit extern false float for friend if "
    "inline int long mutable namespace operator private protected public register return short "
    "signed sizeof static struct template this throw true typedef typename union unsigned using "
    "virtual void volatile wchar_t while new delete near far __int8 __int16 __int32 __int64 __cdecl "
    "__stdcall __thiscall __fastcall _cdecl _stdcall __declspec __inline __forceinline __unaligned "
    "align novtable dllimport dllexport naked defined NULL size_t ptrdiff_t".split()
)
MacroOf = Callable[[str], Macro | None]


@dataclass(frozen=True)
class Ref:
    """A type that a declaration names. `is_whole` means that its size has to be known here."""

    name: str  # may be qualified
    is_whole: bool
    arguments: tuple[tuple[Ref, ...], ...] = ()  # of a template


@dataclass(eq=False)
class Member:
    """`text` is the declaration on one line, without a function's body and without the `;`."""

    kind: str  # `field`, `method`, `type`, `typedef`, `forward`, `other`
    text: str
    names: tuple[str, ...]
    access: str
    decl: Decl | None = None  # of a type that is defined here
    is_virtual: bool = False
    is_static: bool = False

    @property
    def name(self) -> str:
        return self.names[0] if self.names else ""

    @property
    def params(self) -> str:
        """What stands between a method's parentheses."""
        opening = _parameters_at(self.text)
        return self.text[opening + 1 : _closing(self.text, opening)]

    @cached_property
    def signature(self) -> tuple[str, str]:
        """Name, parameter types and constness: what an override shares with the original."""
        if self.name.startswith("~"):
            return "~", ""
        after = self.text[_closing(self.text, _parameters_at(self.text)) + 1 :]
        types = ",".join(parameter_type(part) for part in split_commas(self.params))
        types = "" if types == "void" else types
        return self.name, f"({types}){'const' if re.match(r'\s*const', after) else ''}"

    @property
    def is_layout(self) -> bool:
        """Whether it takes part in the size and the offsets of the class."""
        if self.kind == "type" and self.decl.kind == "type":
            return bool(self.decl.tail) or not self.decl.names
        return self.kind == "field" and not self.is_static


def _parameters_at(text: str) -> int:
    """Where the parameter list of a function declaration opens."""
    found = re.search(r"\boperator\s*(?:\(\s*\)|[^\s\w(][^(]*|[\w\s*&:<>]+?)\s*(?=\()", text)
    opening = text.find("(", found.end() if found else 0)
    inner = _POINTER_RESULT.match(text, max(opening, 0))
    return inner.end() if inner and not found else opening


def _closing(text: str, opening: int) -> int:
    depth = 0
    for at in range(opening, len(text)):
        depth += (text[at] == "(") - (text[at] == ")")
        if not depth:
            return at
    return len(text)


def parameter_type(text: str) -> str:
    """`const Foo& foo = x` without the name and the default value, and without blanks."""
    text = re.sub(r"=.*$", "", text, flags=re.DOTALL).strip()
    if pointer := _FUNCTION_POINTER.search(text):
        close = text.find(")", pointer.end())
        params = split_commas(text[text.find("(", close) + 1 : text.rfind(")")])
        text = f"{text[: pointer.end()]})({','.join(map(parameter_type, params))})"
    elif "(" not in text:
        text, count = re.subn(r"\s*\[[^\]]*\]\s*$", "", text)
        words = re.findall(r"\w+(?:\s*::\s*\w+)*|\S", text)
        is_named = len(words) > 1 and re.fullmatch(r"\w+", words[-1]) and words[-1] not in KEYWORDS
        if is_named and any(w not in ("const", "struct", "class", "enum") for w in words[:-1]):
            text = text[: text.rindex(words[-1])]
        text += "*" * count
    text = re.sub(r"\b(?:struct|class|enum)\s+", "", text)
    return re.sub(r"\s+", " ", re.sub(r"\s*([*&<>,])\s*", r"\1", text)).strip()


def expand_macros(body: str, macro_of: MacroOf) -> str:
    """The class body with the macros expanded that stand where a member begins."""
    at = count = 0
    while at < len(body) and count < _MAX_EXPANSIONS:
        while access := _ACCESS.match(body, at):
            at = access.end()
        word = _CALL.match(body, at)
        macro = macro_of(word[1]) if word and word[1] != "static_assert" else None
        if macro and (macro.params is None or word[2]):
            end, arguments = word.end(1), []
            if macro.params is not None:
                close = _closing(body, word.end() - 1)
                arguments = [part.strip() for part in split_commas(body[word.end() : close])]
                end = close + 1
            body = body[: word.start(1)] + macro.expand(arguments) + " " + body[end:]
            count += 1
            continue
        stop = _STOP.search(body, at)
        while stop and stop[0][0] in "\"'":
            stop = _STOP.search(body, stop.end())
        if not stop:
            break
        at = closing_brace(body, stop.start()) + 1 if stop[0] == "{" else stop.end()
    return body


def members(body: str, key: str, macro_of: MacroOf) -> Iterator[Member]:
    body = expand_macros(body, macro_of)
    access = "private" if key == "class" else "public"
    start = at = 0
    while True:
        while label := _ACCESS.match(body, start):
            access, start = label[1], label.end()
        stop = _STOP.search(body, max(at, start))
        if not stop:
            return
        at = stop.end()
        if stop[0][0] in "\"'}":
            continue
        if stop[0] == ";":
            yield from _member(body[start : stop.start()], access)
            start = at
        elif found := type_at(body, start, stop.start()):
            names = tuple(declarator_names(found.tail)) if not found.is_typedef else ()
            head = squeeze(body[start : found.body[0] - 1])
            is_static = head.startswith("static ")
            yield Member("type", head, names, access, found, is_static=is_static)
            start = at = found.end
        else:
            yield from _member(body[start : stop.start()], access)
            start = at = closing_brace(body, stop.start()) + 1


@lru_cache(maxsize=65536)  # the trees of all builds share most classes
def _member(code: str, access: str) -> tuple[Member, ...]:
    text = squeeze(code)
    text = re.sub(r"\b(?:inline|__inline|__forceinline)\s+", "", text)
    if not text:
        return ()
    first = text.split(" ", 1)[0]
    if first in ("friend", "using", "template") or first.startswith(("static_assert", "typedef<")):
        return (Member("other", text, (), access),)
    if first == "typedef":
        return (Member("typedef", text, tuple(declarator_names(text[8:])), access),)
    if re.fullmatch(r"(?:class|struct|union|enum) \w+", text):
        return (Member("forward", text, (text.split()[1],), access),)
    if _is_method(text):
        opening = _parameters_at(text)
        text = _without_initializers(text, _closing(text, opening) + 1)
        name = re.search(r"(~\s*\w+|operator\b.*|\w+)\s*$", text[:opening])
        words = text[:opening].split()
        names = (squeeze(name[1]).replace("~ ", "~"),) if name else ("",)
        is_virtual, is_static = "virtual" in words, "static" in words
        return (Member("method", text, names, access, None, is_virtual, is_static),)
    is_static = bool(re.match(r"(?:const )?static\b", text))
    return (Member("field", text, tuple(_field_names(text)), access, is_static=is_static),)


def _is_method(text: str) -> bool:
    if re.search(r"\boperator\b", text):
        return True
    value = re.search(r"=(?!\s*0\s*$)", text)
    opening = text.find("(")
    if opening < 0 or value and value.start() < opening:
        return False
    if _POINTER_RESULT.match(text, opening):
        return True
    if _FUNCTION_POINTER.match(text, opening):
        return False
    bracket = text.find("[")
    return bracket < 0 or bracket > opening


def _without_initializers(text: str, after: int) -> str:
    """Up to the `: member(value)` of a constructor."""
    found = re.search(r"(?<!:):(?!:)", text[after:])
    return text[: after + found.start()].rstrip() if found else text


def _field_names(text: str) -> list[str]:
    """The names that a declaration of fields gives; an unnamed bit field gives none."""
    parts = split_commas(text)
    if bits := re.match(r"([\w\s]|::)+(?=:(?!:))", parts[0]):
        words = [word for word in bits[0].split() if word not in ("const", "volatile", "mutable")]
        if len(words) == 1 or words[-1] in KEYWORDS:
            parts = parts[1:]
    return [name for part in parts for name in declarator_names(part)[:1]]


# --- what a declaration needs -----------------------------------------------------------------


def constant_words(text: str) -> set[str]:
    """Names in array sizes, bit widths, default values and initial values."""
    text = _LITERAL.sub(" ", text)
    pieces = re.findall(r"\[([^\]]*)\]", text)
    pieces += re.findall(r"(?<!:):(?!:)([^,;]*)", text) + re.findall(r"=([^,;)]*)", text)
    return {re.sub(r"\s+", "", w) for piece in pieces for w in _WORD.findall(piece)} - KEYWORDS


def _type_ref(text: str, whole: bool) -> tuple[Ref | None, str]:
    """The type that `text` begins with, and what follows it."""
    text = re.sub(r"^(?:\s*(?:const|volatile|static|virtual|mutable|explicit|extern|struct|class|"
                  r"union|enum|typename|unsigned|signed|register|__unaligned)\b)+", "", text)  # fmt: skip
    text = re.sub(r"^\s*__declspec\s*\([^)]*\)", "", text).lstrip()
    word = _WORD.match(text)
    if not word:
        return None, text
    name, rest, arguments = re.sub(r"\s+", "", word[0]), text[word.end() :].lstrip(), []
    if rest.startswith("<"):
        depth, end = 0, len(rest)
        for at, char in enumerate(rest):
            depth += (char == "<") - (char == ">")
            if not depth:
                end = at
                break
        arguments = [tuple(type_refs(part)) for part in split_commas(rest[1:end])]
        rest = rest[end + 1 :].lstrip()
    is_pointer = bool(re.match(r"(?:const\s*)?(?:(?:__\w+|[A-Z][A-Z0-9_]+)\s*)?(?:\w+\s*::\s*)?[*&]", rest))
    is_pointer = is_pointer or bool(_FUNCTION_POINTER.match(rest))
    return Ref(name, whole and not is_pointer, tuple(arguments)), rest


def type_refs(text: str, whole: bool = True) -> list[Ref]:
    """The types in the declaration of a field, or in a template argument."""
    text = _LITERAL.sub(" ", text)
    found, rest = _type_ref(text, whole)
    refs = [found] if found and found.name not in KEYWORDS else []
    if found and _FUNCTION_POINTER.match(rest):
        inner = rest[rest.find(")") + 1 :].strip()
        refs += _parameter_refs(inner[1:-1])
    if refs and len(parts := split_commas(rest)) > 1 and not refs[0].is_whole:
        # `T *a, b;`: the second one is no pointer.
        if whole and any(not re.match(r"\s*[*&]", part) for part in parts[1:]):
            refs[0] = replace(refs[0], is_whole=True)
    return refs


def _parameter_refs(params: str) -> list[Ref]:
    return [ref for part in split_commas(params) for ref in type_refs(part, whole=False)]


def method_refs(member: Member) -> list[Ref]:
    """The types in a method's declaration. None of them has to be whole for that."""
    refs = _parameter_refs(member.params)
    head = member.text[: _parameters_at(member.text)]
    if member.name.startswith("operator"):
        name = re.sub(r"^operator\s*", "", member.name)
        head = head[: head.rfind("operator")]
        if re.match(r"[A-Za-z_]", name) and not re.match(r"(?:new|delete)\b", name):
            refs += type_refs(name, whole=False)
    else:
        head = head.rstrip()[: -len(member.name) or None]
    return refs + (type_refs(head, whole=False) if head.strip() else [])


def base_names(bases: str) -> list[str]:
    """`public A, private virtual B<C>` as `A`, `B<C>`."""
    found = [re.sub(r"\b(?:public|protected|private|virtual)\b", "", b) for b in split_commas(bases)]
    return [squeeze(base) for base in found]


def template_parameters(template: str) -> list[str]:
    inner = template[template.find("<") + 1 : template.rfind(">")]
    return [(declarator_names(part) or [part.strip()])[0] for part in split_commas(inner)]


@dataclass
class VirtualTable:
    """The virtual functions that a class adds, in groups of one name. The compiler gives a group
    the place of the first one and fills it from the last one to the first."""

    groups: dict[str, list[Member]] = field(default_factory=dict)

    @property
    def count(self) -> int:
        return sum(map(len, self.groups.values()))
