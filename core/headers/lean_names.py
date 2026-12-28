"""Declare what a text names before its first use: types, constants, macros and enums."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from core.headers.index import MEMBER_ARGUMENT, HeaderTree, enum_names
from core.headers.members import KEYWORDS, Ref, constant_words, template_parameters, type_refs
from core.headers.parse import Decl, squeeze
from core.headers.lean_system import INCLUDES, SCALARS, std_header
from core.headers.lean_text import SLOT_MACROS

SMALL_ENUM = 8  # enumerators; a larger enum keeps those that are used
_POINTER_NAME = re.compile(r"LP[A-Z]\w*|H[A-Z0-9]{3,}")  # as Windows and its kits name them
_MEMBER_POINTER = re.compile(r"\(\s*(?:__\w+\s+)?(\w+)\s*::\s*\*")


@dataclass
class Names:
    """The declarations gathered so far. `whole` writes a class in full."""

    tree: HeaderTree
    unresolved: set[str] = field(default_factory=set)  # whole types and constants not found
    guessed: set[str] = field(default_factory=set)  # taken for a class, or for a pointer to one
    includes: set[str] = field(default_factory=set)
    has_slots: bool = False
    _done: set[int] = field(default_factory=set)
    _order: list[str | Decl] = field(default_factory=list)  # an enum as its declaration
    _forwards: dict[str, str] = field(default_factory=dict)
    _pointed: dict[str, str] = field(default_factory=dict)
    _scalars: dict[str, str] = field(default_factory=dict)
    _macros: dict[str, str] = field(default_factory=dict)
    _enums: dict[int, set[str]] = field(default_factory=dict)

    def whole(self, decl: Decl) -> None:
        raise NotImplementedError

    def need(self, name: str, whole: bool, scope: tuple[Decl, ...] = ()) -> None:
        first, _, rest = name.partition("::")
        if first in KEYWORDS or self._is_local(first, scope):
            return
        if first == "std":
            self.includes.add(std_header(rest))
            return
        if first in SCALARS or first in INCLUDES:
            self._system(first)
            return
        decl = self.tree.find_type(first)
        if decl is None and rest:
            self._in_namespace(first, rest, whole)
        elif decl is None:
            self._undefined(first, whole)
        elif decl.kind == "enum":
            self._enum(decl)
        elif decl.kind == "typedef":
            self._typedef(decl)
        elif whole or rest:
            self.whole(decl)
        else:
            self._forward(first, decl)

    def _system(self, name: str) -> None:
        if name in SCALARS:
            self._scalars[name] = SCALARS[name]
        else:
            self.includes |= set(INCLUDES[name].split())

    def _undefined(self, name: str, whole: bool) -> None:
        """A name without a definition in the headers, or no type but a template's number."""
        tree = self.tree
        if forward := tree.forwards.get(name):
            template = f"{forward.template} " if forward.template else ""
            text = forward.in_namespace(f"{template}{forward.key} {name};")
            self._forwards.setdefault(name, text)
        elif tree.find_enum_of(name) or tree.find_macro(name) or tree.find_constant(name):
            self._constant(name, ())
            return
        elif _POINTER_NAME.fullmatch(name):
            self._forwards[name] = f"typedef struct {name}__* {name};"
            self.guessed.add(name)
            return
        elif not whole:
            self._forwards.setdefault(name, f"struct {name};")
            self.guessed.add(name)
        if whole:
            self.unresolved.add(name)

    def _in_namespace(self, namespace: str, name: str, whole: bool) -> None:
        decl = self.tree.find_type(name)
        if decl and decl.namespace == namespace and decl.kind == "type":
            self.whole(decl) if whole else self._forward(name, decl)
        elif whole or decl is None or decl.kind != "type" or "::" in name:
            self.unresolved.add(f"{namespace}::{name}")
        else:
            self._forwards[name] = f"namespace {namespace} {{ {decl.key} {name}; }}"

    def _is_local(self, name: str, scope: tuple[Decl, ...]) -> bool:
        """A template's parameter, or a type inside one of the classes around or their bases."""
        return any(name in self.tree.names_inside(decl)[0] for decl in scope)

    def refer(self, refs: list[Ref], scope: tuple[Decl, ...] = ()) -> None:
        for ref in refs:
            self.need(ref.name, ref.is_whole, scope)
            template = self.tree.find_type(ref.name) if ref.arguments else None
            whole = self.tree.whole_parameters(template) if template and template.template else set()
            if ref.name.startswith("std::"):
                whole = set(range(len(ref.arguments)))
            for index, argument in enumerate(ref.arguments):
                self.refer([Ref(a.name, a.is_whole and index in whole and ref.is_whole, a.arguments)
                            for a in argument], scope)  # fmt: skip

    def _forward(self, name: str, decl: Decl) -> None:
        if self.template_types(decl):  # these have to stand before it
            self.whole(decl)
        elif not decl.is_typedef:
            template = f"{decl.template} " if decl.template else ""
            self._forwards[name] = decl.in_namespace(f"{template}{decl.key} {name};")
        elif re.search(rf"\b{decl.key}\s+{decl.name}\b", decl.text[decl.start : decl.body[0]]):
            again = f"typedef {decl.key} {decl.name} {decl.tail};"
            self._forwards[decl.name] = decl.in_namespace(f"{decl.key} {decl.name};")
            self._forwards[f"typedef {decl.name}"] = decl.in_namespace(again)
        else:  # it has no name of its own, so only the whole declaration gives it one
            self.whole(decl)

    def template_types(self, decl: Decl) -> list[str]:
        """What `template <class T, Order (*Compare)(T*)>` names besides its parameters."""
        if not decl.template:
            return []
        known = {*template_parameters(decl.template), *KEYWORDS}
        return [word for word in re.findall(r"[A-Za-z_]\w*", decl.template) if word not in known]

    def _typedef(self, decl: Decl) -> None:
        if id(decl) in self._done:
            return
        self._done.add(id(decl))
        text = squeeze(decl.source).rstrip("; ")
        for word in re.findall(r"\b[A-Z][A-Z0-9_]+\b", text):
            if word not in decl.names and self.tree.find_macro(word):  # such as `FAR`
                self._constant(word, ())
        self.refer(type_refs(text[len("typedef ") :]))
        self.constants(text)
        self.point_into(text, decl)
        self._order.append(decl.in_namespace(text + ";"))

    def constants(self, text: str, scope: tuple[Decl, ...] = ()) -> None:
        """Whatever the array sizes and default values in `text` are made of."""
        for word in sorted(constant_words(text)):
            self._constant(word, scope)

    def _constant(self, word: str, scope: tuple[Decl, ...]) -> None:
        first, _, rest = word.partition("::")
        if first in self._macros or self._is_local(first, scope) or self._is_member(first, scope):
            return
        if first in INCLUDES:
            self._system(first)
            return
        macro = self.tree.find_macro(first)
        if rest or self.tree.find_type(first):
            self.need(first, True, scope)
        elif enum := self.tree.find_enum_of(first):
            self._enum(enum).add(first)
        elif macro:
            params = "" if macro.params is None else f"({', '.join(macro.params)})"
            self._macros[first] = f"#define {first}{params} {macro.body}"
            self.constants(f"[{macro.body}]", scope)
        elif found := self.tree.find_constant(first):
            if id(found) not in self._done:
                self._done.add(id(found))
                self.constants(f"[{found.tail}]")
                self._order.append(found.in_namespace(squeeze(found.source)))
        elif first not in ("true", "false", "NULL"):
            self.unresolved.add(first)

    def _is_member(self, name: str, scope: tuple[Decl, ...]) -> bool:
        return any(name in self.tree.names_inside(decl)[1] for decl in scope)

    def need_enum(self, decl: Decl) -> None:
        """The enum with all of its enumerators."""
        self._enum(decl).update(enum_names(decl))

    def _enum(self, decl: Decl) -> set[str]:
        """The enumerators that are used, to which the caller may add."""
        if id(decl) not in self._enums:
            self._enums[id(decl)] = set()
            self._order.append(decl)
        return self._enums[id(decl)]

    def point_into(self, text: str, holder: Decl) -> None:
        """MSVC gives a pointer to a member of a class that is not defined yet four words, and one
        that is as few as its bases allow. The first use decides that for the whole file. A member
        as a template's argument needs its class to be defined."""
        for name, _ in MEMBER_ARGUMENT.findall(text):
            self.need(name, True)
        for name in _MEMBER_POINTER.findall(text):
            decl = self.tree.find_type(name)
            if decl is None or decl.kind != "type" or decl.namespace or name in self._pointed:
                continue
            self._forward(name, decl)
            kind = "multiple" if self._has_two_bases(decl) else "single"
            is_known = self.tree.is_defined_before(decl, holder)
            is_known = is_known and not self.tree.is_pointed_into_early(decl)
            known = f"{decl.key} __{kind}_inheritance {name};"
            self._pointed[name] = known if is_known else f"struct dp_into_{name} {{ void ({name}::*p)(); }};"

    def _has_two_bases(self, decl: Decl) -> bool:
        bases = self.tree.bases(decl)
        return len(bases) > 1 or any(map(self._has_two_bases, bases))

    def enumerators(self) -> list[tuple[str, Decl]]:
        """The enumerators that the text gives, as code outside of any scope names them."""
        found = []
        for part in self._order:
            if isinstance(part, Decl):
                names = enum_names(part)
                if not self._is_complete(part):
                    names = [name for name in names if name in self._enums[id(part)]]
                scope = f"{part.namespace}::" if part.namespace else ""
                found += [(scope + name, part) for name in names]
        return found

    # --- the text -----------------------------------------------------------------------------

    def render(self, title: str) -> str:
        for part in self._order:  # grows when the values of an enum need another declaration
            if isinstance(part, Decl):
                for word in self._words_of(part):
                    self._constant(word, ())
        body: list[str] = []
        placed: set[int] = set()
        for part in self._order:
            self._place(part, body, placed)
        last = lambda name: (name == "commctrl.h", name)  # noqa: E731 - it needs `windows.h`
        parts = [f"// {title}", "#include <stddef.h>"]
        parts += [f"#include <{name}>" for name in sorted(self.includes, key=last)]
        parts += SLOT_MACROS if self.has_slots else ()
        parts += [self._scalars[name] for name in sorted(self._scalars)]
        parts += [self._macros[name] for name in sorted(self._macros)]
        names = sorted(self._forwards, key=lambda n: (n.startswith("typedef "), n))
        parts += [self._forwards[name] for name in names]
        if self._pointed:
            parts += ["#ifdef _MSC_VER", *map(self._pointed.get, sorted(self._pointed)), "#endif"]
        return "\n".join(parts + body) + "\n"

    def _place(self, part: str | Decl, body: list[str], placed: set[int]) -> None:
        """Put an enum behind those that its values are made of."""
        if isinstance(part, str):
            body.append(part)
        elif id(part) not in placed:
            placed.add(id(part))
            for word in self._words_of(part):
                if other := self.tree.find_enum_of(word):
                    self._place(other, body, placed)
            body.append(self._enum_text(part))

    def _is_complete(self, decl: Decl) -> bool:
        values = self.tree.enum_values(decl)
        return len(values) <= SMALL_ENUM or any(values[n] is None for n in self._enums[id(decl)])

    def _words_of(self, decl: Decl) -> list[str]:
        if not self._is_complete(decl):
            return []
        return sorted(constant_words(f"[{decl.inner}]") - set(enum_names(decl)))

    def _enum_text(self, decl: Decl) -> str:
        head, used = squeeze(decl.text[decl.start : decl.body[0] - 1]), self._enums[id(decl)]
        if self._is_complete(decl):
            body = squeeze(decl.inner).rstrip(", ")
        else:
            values = self.tree.enum_values(decl)
            body = ", ".join(f"{name} = {value}" for name, value in values.items() if name in used)
            body = body or f"dp_{decl.name}_trimmed"
        return decl.in_namespace(f"{head} {{ {body} }} {decl.tail}".rstrip() + ";")
