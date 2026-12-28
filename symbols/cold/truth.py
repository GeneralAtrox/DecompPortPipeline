"""What a program's own debug information says, as the held-out truth for `cold_eval`.

Nothing in `cold_types` or `cold_sigs` may import this module: a synthesizer that saw a PDB would
only repeat it. Names are Visual C++ ones, read far enough for conventions, arguments and results.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field

from symbols.readers.debug_model import DebugExtraction, DebugType

_BASIC = {
    "C": ("signed char", 1), "D": ("char", 1), "E": ("unsigned char", 1), "F": ("short", 2),
    "G": ("unsigned short", 2), "H": ("int", 4), "I": ("unsigned int", 4), "J": ("long", 4),
    "K": ("unsigned long", 4), "M": ("float", 4), "N": ("double", 8), "O": ("long double", 8),
    "X": ("void", 0), "_N": ("bool", 1), "_J": ("__int64", 8), "_K": ("unsigned __int64", 8),
    "_W": ("wchar_t", 2), "_D": ("__int8", 1), "_E": ("unsigned __int8", 1),
    "_F": ("__int16", 2), "_G": ("unsigned __int16", 2), "_H": ("__int32", 4),
    "_I": ("unsigned __int32", 4),
}  # fmt: skip
_CONVENTIONS = {"A": "__cdecl", "E": "__thiscall", "G": "__stdcall", "I": "__fastcall"}
_DECORATED = re.compile(r"([_@])[A-Za-z_]\w*@(\d+)\Z")
_MAX_ELEMENTS, _MAX_DEPTH = 65536, 12


class _Unreadable(ValueError):
    """A name uses something that this reader does not know."""


@dataclass(frozen=True)
class TrueType:
    name: str
    size: int | None  # None for a class passed by value
    kind: str = "plain"  # or "class", "pointer"


@dataclass(frozen=True)
class TrueSignature:
    """`stack_bytes` and `returns` are None where the name does not settle them."""

    convention: str
    stack_bytes: int | None
    returns: str | None


class _Reader:
    def __init__(self, text: str) -> None:
        self.text, self.at = text, 0
        self.names: list[str] = []
        self.types: list[TrueType] = []

    def peek(self) -> str:
        return self.text[self.at : self.at + 1]

    def next(self, count: int = 1) -> str:
        found = self.text[self.at : self.at + count]
        if len(found) < count:
            raise _Unreadable("the name ends early")
        self.at += count
        return found

    def number(self) -> int:
        sign = -1 if self.peek() == "?" and self.next() else 1
        first = self.next()
        if first.isdigit():
            return sign * (int(first) + 1)
        value = 0
        while first != "@":
            if not "A" <= first <= "P":
                raise _Unreadable("not a number")
            value, first = value * 16 + ord(first) - 65, self.next()
        return sign * value

    def fragment(self) -> str:
        """One part of a qualified name."""
        if self.peek().isdigit():
            index = int(self.next())
            if index >= len(self.names):
                raise _Unreadable("unknown name number")
            return self.names[index]
        if self.text.startswith("?$", self.at):
            self.at += 2
            outer, self.names, self.types = (self.names, self.types), [], []
            name = self.fragment()
            arguments = []
            while self.peek() != "@":
                if self.text.startswith("$0", self.at):
                    self.at += 2
                    arguments.append(str(self.number()))
                else:
                    arguments.append(self.type(keep=True).name)
            self.next()
            self.names, self.types = outer
            text = f"{name}<{','.join(arguments)}{' ' if arguments[-1:] and arguments[-1][-1:] == '>' else ''}>"
        elif self.peek() == "?":
            raise _Unreadable("a local scope")
        else:
            end = self.text.find("@", self.at)
            if end <= self.at:
                raise _Unreadable("no name")
            text, self.at = self.text[self.at : end], end + 1
        if len(self.names) < 10 and text not in self.names:
            self.names.append(text)
        return text

    def qualified(self) -> str:
        parts = []
        while self.peek() != "@":
            parts.append(self.fragment())
        self.next()
        return "::".join(reversed(parts))

    def type(self, keep: bool = False) -> TrueType:
        start, found = self.at, self._type()
        if keep and self.at - start > 1 and len(self.types) < 10:
            self.types.append(found)
        return found

    def _type(self) -> TrueType:
        code = self.next()
        if code.isdigit():
            if int(code) >= len(self.types):
                raise _Unreadable("unknown type number")
            return self.types[int(code)]
        if code == "_":
            code += self.next()
        if code in _BASIC:
            return TrueType(*_BASIC[code])
        if code == "?":  # a class result with its qualifiers
            self.next()
            return self._type()
        if code in "TUV":
            return TrueType(self.qualified(), None, "class")
        if code == "W":
            self.next()
            return TrueType(self.qualified(), 4)
        if code in "PQRSAB":
            suffix = " &" if code in "AB" else " *"
            if self.peek() in ("6", "8"):
                if self.next() == "8":
                    self.qualified()
                    self.next()
                self.function()
                return TrueType("function" + suffix, 4, "pointer")
            qualifier = self.next()
            if qualifier not in "ABCD":
                raise _Unreadable("a pointer to a member")
            while self.peek() == "Y":
                self.next()
                for _ in range(self.number()):
                    self.number()
            target = self.type().name
            return TrueType(("const " if qualifier in "BD" else "") + target + suffix, 4, "pointer")
        raise _Unreadable(f"unknown type code {code}")

    def function(self) -> tuple[str, TrueType | None, list[TrueType], bool]:
        """(convention, result, arguments, whether more may follow)."""
        convention = _CONVENTIONS.get(self.next())
        if convention is None:
            raise _Unreadable("unknown calling convention")
        result = None if self.peek() == "@" and self.next() else self.type()
        arguments: list[TrueType] = []
        if self.peek() == "X":
            self.next()
            self.next()
            return convention, result, arguments, False
        while self.peek() not in ("@", "Z"):
            arguments.append(self.type(keep=True))
        is_open = self.next() == "Z"
        self.next()
        return convention, result, arguments, is_open


def class_of_table(symbol: str) -> str | None:
    """`Outer::Inner` for `??_7Inner@Outer@@6B@`; None for the table of a secondary base."""
    if not symbol.startswith("??_7") or not symbol.endswith("@@6B@"):
        return None
    return class_of_descriptor(".?AV" + symbol[4:-3])


def class_of_descriptor(mangled: str) -> str | None:
    """The name behind `.?AVInner@Outer@@`, spelled as a PDB does, with template arguments."""
    try:
        return _Reader(mangled[4:]).qualified()
    except _Unreadable:
        return None


def true_signature(symbol: str, sizes: Mapping[str, int], has_hidden: bool | None) -> TrueSignature | None:
    """`has_hidden` tells whether the function's parameters have one for the result's address,
    None where it has no records of them."""
    if found := _DECORATED.match(symbol):
        count = int(found[2])
        if found[1] == "_":
            return TrueSignature("__stdcall", count, None)
        return TrueSignature("__fastcall", max(count - 8, 0), None)
    if not symbol.startswith("?"):
        return None
    reader = _Reader(symbol)
    try:
        reader.next()
        if reader.peek() == "?":
            reader.next()
            if reader.peek() == "$":
                return None
            if reader.next() == "_":
                reader.next()
        else:
            reader.fragment()
        reader.qualified()
        access = ord(reader.next()) - ord("A")
        if not 0 <= access <= 25:
            return None
        is_member = access < 24 and access % 8 not in (2, 3)
        if access < 24 and access % 8 in (6, 7):
            reader.number()
        if is_member:
            reader.next()
        convention, result, arguments, is_open = reader.function()
    except (_Unreadable, RecursionError):
        return None
    return TrueSignature(
        convention,
        None if is_open else _stack_bytes(convention, is_member, result, arguments, sizes, has_hidden),
        _category(result),
    )


def _stack_bytes(
    convention: str, is_member: bool, result: TrueType | None, arguments: list[TrueType],
    sizes: Mapping[str, int], has_hidden: bool | None,
) -> int | None:  # fmt: skip
    widths = []
    if result and result.kind == "class":
        if not is_member and has_hidden is None:
            return None  # a small one may come back in registers
        widths += [(4, True)] if is_member or has_hidden else []
    if is_member and convention != "__thiscall":
        widths.insert(0, (4, True))
    for one in arguments:
        size = sizes.get(one.name) if one.size is None else one.size
        if size is None:
            return None
        fits = one.size is not None and one.size <= 4 and one.name not in ("float", "double")
        widths.append((size + 3 & ~3, fits))
    if convention == "__fastcall":
        for _ in range(2):  # the first two that fit go into ecx and edx
            first = next((i for i, (_, fits) in enumerate(widths) if fits), None)
            if first is not None:
                widths.pop(first)
    return sum(size for size, _ in widths)


def _category(result: TrueType | None) -> str | None:
    if result is None:
        return None
    if result.name in ("float", "double", "long double"):
        return "float"
    if result.kind == "class" or result.size in (4, 8):
        return "uint32_t"
    return {0: "void", 1: "uint8_t", 2: "uint16_t"}[result.size]


@dataclass
class TrueLayout:
    """`places` has every offset at which something begins, in bases, members and arrays too, with
    the categories of the plain values there. `leaves` are the plain values and arrays of them."""

    size: int
    places: dict[int, set[str]] = field(default_factory=lambda: defaultdict(set))
    direct: set[int] = field(default_factory=set)  # its own and its bases' members only
    leaves: dict[int, int] = field(default_factory=dict)  # offset: size of all elements


class Truth:
    def __init__(self, found: DebugExtraction, base_va: int) -> None:
        self.types: dict[str, DebugType] = {}
        for one in found.types:
            if one.kind in ("struct", "class", "union") and (
                one.name not in self.types or one.fields and not self.types[one.name].fields
            ):
                self.types[one.name] = one
        self.enums = {one.name for one in found.types if one.kind == "enum"}
        sizes = {name: one.size for name, one in self.types.items()}
        self.functions, self.signatures, self.tables = set(), {}, {}
        for symbol in found.symbols:
            va = symbol.va + base_va
            if symbol.kind == "vtable":
                self.tables[va] = symbol.name
            if symbol.kind != "func" or symbol.section.startswith(".") and symbol.section != ".text":
                continue
            self.functions.add(va)
            parameters = {one.name for one in symbol.locals_info}
            hidden = "__$ReturnUdt" in parameters if parameters else None
            if one := true_signature(symbol.name, sizes, hidden):
                self.signatures[va] = one
        self._layouts: dict[str, TrueLayout | None] = {}

    def layout(self, name: str) -> TrueLayout | None:
        """None for a class without members to compare, or with a virtual base."""
        if name not in self._layouts:
            layout = TrueLayout(self.types[name].size) if name in self.types else None
            fits = layout and self._fill(layout, self.types[name], 0, True, 0)
            self._layouts[name] = layout if fits else None
        return self._layouts[name]

    def _fill(self, into: TrueLayout, one: DebugType, at: int, direct: bool, depth: int) -> bool:
        if depth > _MAX_DEPTH or any(base.offset < 0 for base in one.base_types):
            return False
        for base in one.base_types:
            if base.name in self.types and not self._fill(
                into, self.types[base.name], at + base.offset, direct, depth + 1
            ):
                return False
        for member in one.fields:
            if direct:
                into.direct.add(at + member.offset)
            if not self._member(into, member.type_name, member.size, at + member.offset, depth):
                return False
        return True

    def _member(self, into: TrueLayout, kind: str, size: int, at: int, depth: int) -> bool:
        kind = re.sub(r"^(?:const |volatile )+", "", kind)
        into.places[at]  # something begins here, whatever it is
        array = re.fullmatch(r"(.*)\[(\d*)\]", kind)
        if array and not kind.endswith("*"):
            count = int(array[2] or 0)
            for index in range(min(count, _MAX_ELEMENTS)):
                self._member(into, array[1], size // count, at + index * (size // count), depth + 1)
                if array[1] not in self.types:
                    into.leaves.pop(at + index * (size // count), None)
            if count and array[1] not in self.types:
                into.leaves[at] = size
            return True
        if kind in self.types:
            return self._fill(into, self.types[kind], at, False, depth + 1)
        into.leaves[at] = max(size, into.leaves.get(at, 0))
        kind = kind.partition(" : ")[0]
        into.places[at].add(
            {"float": "float", "double": "double"}.get(kind, {1: "1", 2: "2", 4: "4"}.get(size, "?"))
        )
        return True
