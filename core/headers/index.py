"""The headers of a project as one build sees them, by the names that they define."""
from __future__ import annotations

import copy
import re
from collections import defaultdict
from pathlib import Path
from typing import Iterable, Mapping

from core.headers.members import (
    KEYWORDS,
    Member,
    VirtualTable,
    base_names,
    members,
    template_parameters,
    type_refs,
)
from core.headers.parse import (
    ConstantError,
    Decl,
    Macro,
    SourceText,
    declarations,
    evaluate,
    preprocess,
    split_commas,
    squeeze,
)
from core.headers.sources import HeaderSources
from core.headers.lean_system import PLAIN

_COMPILER_MACROS = {"_WIN32": "1", "_M_IX86": "600", "_MSC_VER": "1200", "__cplusplus": "1"}
_DERIVED = ("_members", "_values", "_aliases", "_virtuals", "_signatures", "_inner", "_reads")
MEMBER_ARGUMENT = re.compile(r"[<,]\s*&\s*(\w+)\s*::\s*(\w+)\s*(?=[,>])")  # `List<T, &T::Next>`
_DEFINED = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w+)", re.MULTILINE)
_NAME = re.compile(r"(?<![\w:])[A-Za-z_]\w*(?!\s*::)")


class HeaderTree:
    """`HeaderSources` under the macro definitions of one build."""

    def __init__(self, sources: HeaderSources, defines: Mapping[str, str] | None = None) -> None:
        self.sources = sources
        given = {**_COMPILER_MACROS, **(defines or {})}
        self._defines = {name: Macro(name, None, str(value)) for name, value in given.items()}
        self.types: dict[str, list[Decl]] = defaultdict(list)
        self.enumerators: dict[str, list[Decl]] = defaultdict(list)
        self.forwards: dict[str, Decl] = {}
        self.constants: dict[str, list[Decl]] = defaultdict(list)
        self.macros: dict[str, list[tuple[Path, Macro]]] = defaultdict(list)
        self.files: dict[Path, SourceText] = {}
        self.member_arguments: set[tuple[str, str]] = set()  # class and member, in templates
        self.rank: dict[Path, int] = {}
        self._first: tuple[Path, ...] = ()  # what a unit includes, in its order
        # What has been worked out so far; it follows from which definitions count.
        self._members: dict[int, tuple[Member, ...]] = {}
        self._values: dict[str, int | None] = {}
        self._aliases: dict[str, str] = {}
        self._virtuals: dict[int, VirtualTable] = {}
        self._signatures: dict[int, frozenset[tuple[str, str]]] = {}
        self._inner: dict[int, tuple[frozenset[str], frozenset[str]]] = {}
        self._reads: dict[tuple[Path, ...], dict[Path, int]] = {}
        self._parse(self.sources.texts)

    def with_changes(self, changed: Mapping[Path, str]) -> HeaderTree:
        """The tree with another text for some files. This one stays as it is."""
        other, files = copy.copy(self), {str(path) for path in changed}
        other.sources = self.sources.with_changes(changed)
        for name in ("types", "enumerators", "constants"):
            kept = defaultdict(list)
            for key, found in getattr(self, name).items():
                if left := [decl for decl in found if decl.file not in files]:
                    kept[key] = left
            setattr(other, name, kept)
        other.macros = defaultdict(list)
        for key, found in self.macros.items():
            other.macros[key] = [item for item in found if item[0] not in changed]
        other.forwards, other.files = dict(self.forwards), dict(self.files)
        other.member_arguments = set(self.member_arguments)
        for name in _DERIVED:
            setattr(other, name, {})
        other._parse(changed)
        return other

    def with_defines(self, defines: Mapping[str, str]) -> HeaderTree:
        """The tree of another build. Only the files are read again that a macro can change."""
        other = copy.copy(self)
        given = {**_COMPILER_MACROS, **defines}
        other._defines = {name: Macro(name, None, str(value)) for name, value in given.items()}
        both = {*self._defines, *other._defines}
        pending = {name for name in both if self._defines.get(name) != other._defines.get(name)}
        words = self.sources.words
        changed: set[Path] = set()
        while pending:
            more = {path for path in words if path not in changed and words[path] & pending}
            changed |= more
            pending = {name for path in more for name in _DEFINED.findall(self.sources.texts[path])}
        return other.with_changes({path: self.sources.texts[path] for path in changed})

    def _parse(self, texts: Mapping[Path, str]) -> None:
        asked: dict[Path, set[str]] = defaultdict(set)
        for path, text in texts.items():
            self.files[path] = preprocess(text, self._defines, asked[path].add)
            for macro in self.files[path].macros.values():
                self.macros[macro.name].append((path, macro))
        for path, names in asked.items():  # now the macros of all files are known
            if any(name in self.macros for name in names):
                text = self.sources.texts[path]
                self.files[path] = preprocess(text, self._defines, self._macro_value)
        for path in texts:
            source = self.files[path]
            self.member_arguments.update(MEMBER_ARGUMENT.findall(source.code))
            for decl in declarations(source.code):
                decl.file = str(path)
                decl.pack = source.pack_at(decl.body[0] if decl.body else decl.start)
                self._add(decl)

    def _add(self, decl: Decl) -> None:
        if decl.kind == "forward":
            if decl.name not in self.forwards or decl.template and not self.forwards[decl.name].template:
                self.forwards[decl.name] = decl
        elif decl.kind == "constant":
            self.constants[decl.name].append(decl)
        else:
            for name in decl.names:
                self.types[name].append(decl)
        if decl.kind == "enum":
            for name in enum_names(decl):
                self.enumerators[name].append(decl)

    def _macro_value(self, name: str) -> int | None:
        found = [macro for _, macro in self.macros.get(name, ()) if macro.params is None]
        try:
            return evaluate(found[0].body, lambda _: None) if found else None
        except ConstantError:
            return None

    @property
    def defines(self) -> Mapping[str, Macro]:
        """The macros that the flags and the compiler define."""
        return self._defines

    # --- names --------------------------------------------------------------------------------

    def start_from(self, files: Iterable[Path], first: Iterable[Path] = ()) -> None:
        """Of two definitions of a name, the one counts that these files reach first through
        their includes. `first` are the files in the order in which the compiler reads them."""
        self.rank, pending = {}, list(files)
        self._first = tuple(first) or tuple(pending)
        for name in _DERIVED:
            getattr(self, name).clear()
        for path in pending:
            if path in self.rank or path not in self.files:
                continue
            self.rank[path] = len(self.rank)
            pending += self._included(path)

    def is_defined_before(self, decl: Decl, other: Decl) -> bool:
        """Whether whoever reads `other` has seen the whole of `decl` by then. Between headers
        that include each other, that hangs on which of them the unit includes first."""
        if decl.file == other.file:
            return decl.end <= other.start
        there, here = Path(decl.file), Path(other.file)
        order = self._read_order(self._first)
        if here not in order:
            order = self._read_order((here,))
        return there in order and order[there] < order[here]

    def is_pointed_into_early(self, decl: Decl) -> bool:
        """Whether something names a pointer to a member of the class ahead of its definition."""
        home, order = Path(decl.file), self._read_order(self._first)
        if home not in order:
            order = self._read_order((home,))
        use = re.compile(rf"\b{decl.name}\s*::\s*\*")
        codes = (self.files[path].code for path in order if order[path] < order[home])
        return bool(use.search(self.files[home].code[: decl.start]) or any(map(use.search, codes)))

    def _read_order(self, first: tuple[Path, ...]) -> dict[Path, int]:
        """The files that these include, each with its place among the ends of the files."""
        if first not in self._reads:
            order, entered = {}, set()
            pending = [(path, False) for path in reversed(first)]
            while pending:
                path, is_over = pending.pop()
                if is_over:
                    order[path] = len(order)
                elif path not in entered and path in self.files:
                    entered.add(path)
                    pending.append((path, True))
                    pending += [(found, False) for found in reversed(self._included(path))]
            self._reads[first] = order
        return self._reads[first]

    def reached_from(self, path: Path) -> set[Path]:
        """The file and all that it includes."""
        return {path, *self._read_order((path,))}

    def _included(self, path: Path) -> list[Path]:
        names = (text.strip("<>\"' ") for text in self.files[path].includes)
        return [found for name in names if (found := self.sources.find(name, path))]

    def _nearest(self, found: list[Decl]) -> Decl | None:
        far = len(self.files)
        key = lambda d: (self.rank.get(Path(d.file), far), d.kind == "typedef", d.file)  # noqa: E731
        return min(found, key=key) if found else None

    def find_type(self, name: str) -> Decl | None:
        return self._nearest(self.types.get(name, []))

    def find_enum_of(self, name: str) -> Decl | None:
        return self._nearest(self.enumerators.get(name, []))

    def find_constant(self, name: str) -> Decl | None:
        return self._nearest(self.constants.get(name, []))

    def find_macro(self, name: str) -> Macro | None:
        found = self.macros.get(name)
        if not found:
            return self._defines.get(name)
        return min(found, key=lambda item: self.rank.get(item[0], len(self.files)))[1]

    # --- classes ------------------------------------------------------------------------------

    def members(self, decl: Decl) -> tuple[Member, ...]:
        if id(decl) not in self._members:
            self._members[id(decl)] = tuple(members(decl.inner, decl.key, self.find_macro))
            if decl.file and self.files[Path(decl.file)].packs:
                self._pack_inner(decl)
        return self._members[id(decl)]

    def _pack_inner(self, decl: Decl) -> None:
        """A `#pragma pack` inside a class counts for the classes in it that follow."""
        source = self.files[Path(decl.file)]
        for member in self._members[id(decl)]:
            if member.decl and member.decl.names and member.decl.kind == "type":
                head = rf"\b{member.decl.key}\s+{member.decl.name}\b[^;{{]*{{"
                if found := re.search(head, decl.inner):
                    pack = source.pack_at(decl.body[0] + found.start())
                    member.decl.pack = pack if pack != decl.pack else None

    def bases(self, decl: Decl) -> list[Decl]:
        names = [name.partition("<")[0].strip() for name in base_names(decl.bases)]
        found = [self.find_type(name.rpartition("::")[2]) for name in names]
        return [self.class_behind(base) for base in found if base]

    def class_behind(self, decl: Decl) -> Decl:
        """The class that a plain `typedef Class Name;` stands for."""
        for _ in range(8):
            if decl.kind != "typedef":
                break
            refs = type_refs(decl.source.strip()[len("typedef") :].strip(" ;"))
            behind = self.find_type(refs[0].name) if refs and refs[0].is_whole else None
            if behind is None or behind is decl:
                break
            decl = behind
        return decl

    def virtuals(self, decl: Decl) -> VirtualTable:
        """The slots that the class adds to those of its bases."""
        if id(decl) not in self._virtuals:
            self._virtuals[id(decl)] = self._find_virtuals(decl)
        return self._virtuals[id(decl)]

    def _find_virtuals(self, decl: Decl) -> VirtualTable:
        known = set().union(*(self._virtual_signatures(base) for base in self.bases(decl)))
        table = VirtualTable()
        order: dict[str, list[Member]] = {}
        for member in self.members(decl):
            if member.kind == "method":
                own = order.setdefault(member.signature[0], [])
                if member.is_virtual and self.signature(member) not in known:
                    own.append(member)
        table.groups = {name: own for name, own in order.items() if own}
        return table

    def signature(self, member: Member) -> tuple[str, str]:
        """The member's signature with plain names such as `uint8_t` replaced by what they mean."""
        name, params = member.signature
        return name, _plain_number(_NAME.sub(lambda match: self._plain_type(match[0]), params))

    def _plain_type(self, name: str) -> str:
        if name not in self._aliases:
            self._aliases[name] = name  # ends a circle
            decl = None if name in KEYWORDS else self.find_type(name)
            meaning = PLAIN.get(name, "")
            if not meaning and decl and decl.kind == "typedef":
                text = squeeze(decl.source).rstrip("; ")
                match = re.fullmatch(r"typedef ((?:\w+ )*\w+) (\w+)", text)
                meaning = match[1] if match and match[2] == name else ""
            if meaning:
                self._aliases[name] = " ".join(map(self._plain_type, meaning.split()))
        return self._aliases[name]

    def _virtual_signatures(self, decl: Decl) -> frozenset[tuple[str, str]]:
        if id(decl) not in self._signatures:
            found = set().union(*(self._virtual_signatures(base) for base in self.bases(decl)))
            own = (m for m in self.members(decl) if m.kind == "method" and m.is_virtual)
            self._signatures[id(decl)] = frozenset(found | {self.signature(member) for member in own})
        return self._signatures[id(decl)]

    def has_virtuals(self, decl: Decl) -> bool:
        return bool(self._virtual_signatures(decl))

    def virtual_names(self, decl: Decl) -> set[str]:
        return {name for name, _ in self._virtual_signatures(decl)}

    def pure_virtuals(self, decl: Decl) -> frozenset[tuple[str, str]]:
        """Functions that a class still has to define before there can be an object of it."""
        found = set().union(*(self.pure_virtuals(base) for base in self.bases(decl)))
        for member in self.members(decl):
            if member.kind == "method":
                found.discard(self.signature(member))
                if member.is_virtual and re.search(r"=\s*0\s*$", member.text):
                    found.add(self.signature(member))
        return frozenset(found)

    def names_inside(self, decl: Decl) -> tuple[frozenset[str], frozenset[str]]:
        """The types, and the fields and enumerators, that code in the class can use by their bare
        name: its own and those of its bases."""
        if id(decl) not in self._inner:
            types, values = set(decl.names), set()
            if decl.template:
                types |= set(template_parameters(decl.template))
            for member in self.members(decl):
                if member.kind in ("type", "typedef", "forward"):
                    types |= set(member.decl.names if member.decl else member.names)
                elif member.kind == "field":
                    values |= set(member.names)
                if member.decl and member.decl.kind == "enum":
                    values |= set(enum_names(member.decl))
            for base in self.bases(decl):
                inner = self.names_inside(base)
                types, values = types | inner[0], values | inner[1]
            self._inner[id(decl)] = frozenset(types), frozenset(values)
        return self._inner[id(decl)]

    def whole_parameters(self, decl: Decl) -> set[int]:
        """Which parameters of a template have to be whole types for its size to be known."""
        params, found = template_parameters(decl.template), set()
        for member in self.members(decl):
            if member.is_layout and member.kind == "field":
                for ref in type_refs(member.text):
                    names = [ref.name] if ref.is_whole else []
                    if ref.is_whole:
                        names += [a.name for part in ref.arguments for a in part if a.is_whole]
                    found |= {params.index(name) for name in names if name in params}
        return found

    # --- values -------------------------------------------------------------------------------

    def enum_values(self, decl: Decl) -> dict[str, int | None]:
        """None for a value that can't be worked out, and for those that count on from it."""
        values: dict[str, int | None] = {}
        last: int | None = -1
        for part in split_commas(decl.inner):
            name, _, text = part.partition("=")
            if not name.strip():
                continue
            if text.strip():
                try:
                    last = evaluate(text, lambda n: values[n] if n in values else self.value(n))
                except ConstantError:
                    last = None
            else:
                last = None if last is None else last + 1
            values[name.strip()] = last
        return values

    def value(self, name: str) -> int | None:
        """The number behind an enumerator, a macro or a constant."""
        if name not in self._values:
            self._values[name] = None  # ends a circle
            self._values[name] = self._find_value(name)
        return self._values[name]

    def _find_value(self, name: str) -> int | None:
        name = name.rpartition("::")[2]
        if decl := self.find_enum_of(name):
            return self.enum_values(decl).get(name)
        macro, constant = self.find_macro(name), self.find_constant(name)
        text = macro.body if macro and macro.params is None else constant.tail if constant else ""
        try:
            return evaluate(text, self.value) if text else None
        except ConstantError:
            return None


def enum_names(decl: Decl) -> list[str]:
    return [name for part in split_commas(decl.inner) if (name := part.partition("=")[0].strip())]


def _plain_number(text: str) -> str:
    """One spelling for types such as `unsigned` and `unsigned int`."""
    text = re.sub(r"\bsigned (?=short|int|long)", "", text)
    text = re.sub(r"\bunsigned\b(?! (?:char|short|int|long|__int))", "unsigned int", text)
    return re.sub(r"\b(short|long) int\b", r"\1", text)
