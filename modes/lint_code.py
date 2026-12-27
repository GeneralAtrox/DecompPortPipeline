"""What the Mode A lint refuses inside the code: tricks that make bytes match without a source, the
names that a decompiler gives, and places in an object that are written as numbers."""
from __future__ import annotations

import re
from typing import Iterable, Iterator, Mapping

from modes.lint_scope import free_inlines
from modes.lint_text import Finding, Function, blanked, closing, line_of, record_fields, words_of

ASM = re.compile(r"\b(?:asm|_asm|__asm|__asm__)\b")
_RAW_BYTES = re.compile(
    r"\.incbin|\.include\b|\b_?_?_emit(?:__)?\b|(?<![\w.])\.(?:byte|long|word|short|4byte|2byte)\b|\bopword\b"
)
# What no C++ of the time can say. Only these justify assembler, and only where the target has them.
_ONLY_IN_ASM = re.compile(
    r"cpuid|rdtsc|rdpmc|fs:|f?n?stcw|fldcw|fnstcw|int3|m[ft]msr|m[ft]spr|m[ft]sr(?:in)?|mftbu?|m[ft]crf?"
    r"|m[ft]fsf?|frsqrte|fres|icbi|dcb\w+|sync|isync|eieio|sc|rfi|twi?|tlb\w+|psq?_\w+"
    r"|emms|mov(?:q|aps|ups|ntq|ntps)|p(?:add|sub|mul|madd|unpck|shuf)\w+|(?:add|mul|sub|rsqrt|rcp)[ps]s"
)
_BYTE_ARRAY = re.compile(
    r"\b(?:char|uint8_t|u8|BYTE|byte|int|long|uint32_t|u32|DWORD)\s+(\w+)\s*\[[^\]]*\]\s*=\s*\{([^{}]*)\}"
)
_NUMBER = re.compile(r"\s*\(?(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*\)?\s*")
_LEAST_CODE = 4

_DECOMPILER = re.compile(
    r"\b(?:(?:u|i|c|s|b|f|d|l|p|pc|pu|pi|pf|pv|pp|ps|pb|pd|pl|au|ai|ac|af|as|ab|us|uc|ui|ul)Var\d+"
    # `in_EAX`, `in_stack_00000004` and `in_r3`, but not `in_addr` or a JPEG's `in_color_space`.
    r"|(?:unaff|extraout|CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+)_\w*"
    r"|in_(?:[A-Z]{2,}\w*|stack_\w+|(?:st|[rfv])\d+|xer\w*|cr\d?|ctr|lr)"
    r"|(?:CONCAT|SUB|ZEXT|SEXT)\d\d|undefined[1248]?"
    r"|(?:local|stack|in_stack)_(?:res)?[0-9a-fA-F]+|a?[a-z]{0,2}Stack_[0-9a-fA-F]+|param_\d+|arg_?\d+)\b"
)
_DISASSEMBLER = re.compile(
    r"\b(?:(?:FUN|DAT|PTR|LAB|SUB|UNK|EXT|PTR_FUN|PTR_LAB|PTR_DAT|s|u|switchD|caseD)_[0-9a-fA-F]{6,8}"
    r"|(?:FUN|DAT|PTR|LAB|sub|unk|loc|off|byte|word|dword|qword|flt|dbl|asc|nullsub|jpt|lbl)_[0-9a-fA-F]{4,})\b"
)
_ADDRESS = re.compile(r"\b(?!fn_)[A-Za-z]\w*?_(?:0x)?(?=[a-fA-F]*\d)[0-9a-fA-F]{8}\b|\b(?!fn_)[a-zA-Z]\w*?_(?:0x)?00[0-9a-fA-F]{4,6}\b")  # fmt: skip
_OFFSET = re.compile(r"\b(?!field_)[A-Za-z_]\w*?0x[0-9a-fA-F]{2,}\b")
_UNKNOWN = re.compile(r"\b\w*_UNKNOWN_\w*\b")  # with a number it is made up, else maybe a real name
_NUMBERED = re.compile(r"\w*_UNKNOWN_\w*\d\w*")
_FIELD = re.compile(r"\bfield_0x[0-9a-fA-F]+\w*\b")
_MEMBER = re.compile(r"^[ \t]*[\w:<>,* \t]+[ \t*]field_0x\w+[ \t]*(?:\[[^\]\n]*\][ \t]*)*(?::[ \t]*\d+[ \t]*)?;")
_STUB = re.compile(r"\bfn_[0-9a-fA-F]{6,8}\b")

RAW = frozenset(
    "char int short long float double void BYTE WORD DWORD byte undefined undefined1 undefined2 "
    "undefined4 int8_t int16_t int32_t uint8_t uint16_t uint32_t s8 u8 s16 u16 s32 u32 f32 f64 "
    "wchar_t __int64 size_t uintptr_t intptr_t signed unsigned uint ushort UINT ULONG LONG UCHAR".split()
)
_INTEGERS = RAW - {"float", "double", "f32", "f64", "void"}


_INLINE = frozenset("inline _inline __inline __inline__ __forceinline FORCEINLINE always_inline".split())
_MACRO = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)([^\n]*)", re.MULTILINE)
_SCOPE = r"[A-Za-z_]\w*\s*(?:<[^;{}]*>\s*)?::\s*"
# `Abode::Get` before its parameters, for which \x01 stands.
_METHOD = re.compile(rf"((?:{_SCOPE})+)(~?\s*(?:operator[^\x01]*|\w+))\s*\x01")


def _inline_words(code: str) -> set[str]:
    """The words for `inline`, and the macros of the text that say one of them."""
    words, bodies = set(_INLINE), {name: set(re.findall(r"\w+", body)) for name, body in _MACRO.findall(code)}
    while more := {name for name, body in bodies.items() if name not in words and body & words}:
        words |= more
    return words


def foreign_inlines(
    code: str, view: str, defined: Iterable[Function], allow_free: bool = True
) -> Iterator[Finding]:
    """`inline int Abode::Get() {...}` in a source: the original had it in the header of the class,
    where every other file sees it too. A class of the source's own may have such methods. With
    `allow_free` off, no function of the source itself may be inline either."""
    words = _inline_words(code)
    if not allow_free:
        yield from free_inlines(view, defined, words)
    for function in defined:
        start = max(view.rfind(mark, 0, function.offset) for mark in ";{}") + 1
        head = view[start : view.find(function.body, function.offset)]
        if words.isdisjoint(re.findall(r"\w+", head)):
            continue
        while (flat := re.sub(r"\([^()]*\)", "\x01", head)) != head:
            head = flat
        if not (method := _METHOD.search(re.split(r"(?<!:):(?!:)", head)[0])):
            continue
        owner = re.findall(r"([A-Za-z_]\w*)\s*(?:<[^;{}]*>\s*)?::", method[1])[-1]
        own = rf"\b(?:class|struct|union)\b(?:[^;{{}}:]|::)*\b{owner}\s*(?::(?!:)[^;{{}}]*)?\{{"
        if not re.search(own, view):
            name = "".join((method[1] + method[2]).split())
            yield Finding("inline-method", line_of(view, function.offset), f"{name} belongs into its header")


def anti_cheat(text: str, code: str, proven: frozenset[str]) -> Iterator[Finding]:
    """`proven` are the instructions of the target that C++ cannot say. Assembler is for them."""
    for match in _RAW_BYTES.finditer(text):
        if not match[0].startswith(".") or ASM.search(code):
            yield Finding("raw-bytes", line_of(text, match.start()), match[0])
    for match in ASM.finditer(code):
        block = _asm_block(text, code, match.end())
        used = {word for word in re.findall(r"fs:|[a-z]\w*", block.lower()) if _ONLY_IN_ASM.fullmatch(word)}
        if not used & proven:
            why = "the target has no instruction that needs it" if not proven else "it says none of them"
            yield Finding("assembler", line_of(code, match.start()), f"{match[0]}: {why}")
    for name, values in _BYTE_ARRAY.findall(code):
        numbers = [value for value in values.split(",") if value.strip()]
        is_data = len(numbers) >= _LEAST_CODE and all(map(_NUMBER.fullmatch, numbers))
        called = rf"\*\s*\w*\s*\)\s*\([^()]*\)\s*\)\s*\(?\s*&?\s*{name}\b"
        if is_data and re.search(called, code):
            yield Finding("raw-bytes", line_of(code, code.index(name)), f"{name} is code in an array")


def _asm_block(text: str, code: str, at: int) -> str:
    """What one `asm` holds: its braces, its parenthesis, or the rest of its line."""
    ends = [found for mark in "{;\n(" if (found := code.find(mark, at)) >= 0]
    first = min(ends, default=len(code))
    is_function = re.match(r"[^{;]*\)\s*\{", code[at:])
    if is_function:
        first = at + is_function.end() - 1
    if first < len(code) and code[first] in "{(":
        words = words_of(code, first)
        last = closing(words, 0)
        return text[first : words[last].start if last < len(words) else len(text)]
    line_end = code.find("\n", at)
    return text[at : line_end if line_end >= 0 else len(text)]


def identifiers(code: str) -> Iterator[Finding]:
    rules = (
        ("decompiler-name", _DECOMPILER), ("disassembler-name", _DISASSEMBLER),
        ("address-in-name", _ADDRESS), ("offset-in-name", _OFFSET), ("unknown-name", _UNKNOWN),
    )  # fmt: skip
    seen = set()  # by place: a name may fit two rules, and each use of it is judged
    for rule, pattern in rules:
        for match in pattern.finditer(code):
            if match.span() not in seen:
                seen.add(match.span())
                is_real = pattern is _UNKNOWN and not _NUMBERED.fullmatch(match[0])
                severity = "review" if is_real else "ban"
                yield Finding(rule, line_of(code, match.start()), match[0], severity)
    for match in _FIELD.finditer(code):
        start = code.rfind("\n", 0, match.start()) + 1
        end = code.find("\n", start)
        if not _MEMBER.match(code[start : end if end >= 0 else len(code)]):
            yield Finding("unnamed-field", line_of(code, match.start()), match[0])


def stubs(view: str, found: list[Function]) -> Iterator[Finding]:
    """`fn_<address>` may stay only as an empty function that nothing in the text calls."""
    empty = {f.name for f in found if not [w for w in f.words if w.text not in ("return", ";")]}
    for function in found:
        if _STUB.search(function.name) and function.name not in empty:
            yield Finding("unnamed-function", line_of(view, function.offset), function.name)
        for word in function.words:
            if _STUB.fullmatch(word.text):
                yield Finding("unnamed-function", line_of(view, word.start), f"{word.text} is used")


def numbered_locals(view: str, function: Function) -> Iterator[Finding]:
    """`v1`, `v2`, `v3` in a row are Hex-Rays'. Vertices count from `v0`, or stand beside `u1`."""
    names = {word.text for word in function.words}
    names |= set(re.findall(r"\w+", function.parameters))
    numbers = {int(name[1:]) for name in names if re.fullmatch(r"v[1-9]\d*", name)}
    line = line_of(view, function.offset)
    if not names & {"v0", "u1", "u0"}:
        if run := next((n for n in sorted(numbers) if {n + 1, n + 2} <= numbers), None):
            yield Finding("numbered-locals", line, f"v{run}, v{run + 1}, v{run + 2} in {function.name}")
        elif numbers and "a0" not in names and _are_parameters(function, ("a1", "a2")):
            yield Finding("numbered-locals", line, f"a1, a2 and v{min(numbers)} in {function.name}")


def _are_parameters(function: Function, names: tuple[str, ...]) -> bool:
    return set(names) <= set(re.findall(r"(\w+)\s*(?=[,)\[])", function.parameters))


def macros(text: str) -> Iterator[Finding]:
    """A macro that takes a cast of `this` out of the sight of the rules on casts."""
    for match in re.finditer(r"^[ \t]*#[ \t]*define\b.*\*[ \t]*\)[ \t(]*this\b.*$", blanked(text), re.MULTILINE):
        yield Finding("offset-cast", line_of(text, match.start()), "a macro that casts `this`")


def is_raw(base: str) -> bool:
    return all(word in RAW for word in base.split())


def is_integer(base: str) -> bool:
    return all(word in _INTEGERS for word in base.split())


def known_type(function: Function, chain: list[str], members: Mapping[str, str]) -> tuple[str, int] | None:
    """(type, number of `*`) of a name, or of the last member of `a->b.c`; None where unknown."""
    if len(chain) == 1:
        if chain[0] == "this":
            return "this", 1
        if found := function.pointers.get(chain[0]):
            return found
        if kind := function.values.get(chain[0]):
            return kind, 0
        if "::" not in function.name and function.members is None:
            return None
    if len(chain) == 1 or len(chain) == 2 and chain[0] == "this":
        if function.members and chain[-1] in function.members:
            return function.members[chain[-1]]
    elif len(chain) == 2:
        owner = function.pointers.get(chain[0], ("", 0))[0] or function.values.get(chain[0])
        if owner and (fields := record_fields(function.records, function.scope, owner)) and chain[-1] in fields:
            return fields[chain[-1]]
    if (kind := members.get(chain[-1])) is None:
        return None
    return kind.rstrip("*& "), kind.count("*")
