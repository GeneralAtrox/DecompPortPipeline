"""Write the declarations that some classes need into one text, each before its first use.

A class keeps every field, base and virtual slot, so its size, its offsets and its virtual table
are those of the full headers. What is left out are function bodies and, as far as asked, the names
of functions. A virtual function without a name keeps its slot through a placeholder.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from typing import Collection, Mapping

from core.headers.index import enum_names
from core.headers.members import (
    KEYWORDS,
    Member,
    Ref,
    base_names,
    constant_words,
    method_refs,
    type_refs,
)
from core.headers.parse import Decl, squeeze
from core.headers.lean_names import Names
from core.headers.lean_system import INCLUDES, SCALARS
from core.headers.lean_text import KeptClass, MemberLines, slot_placeholders

SLOTS, VIRTUALS, EVERYTHING = 0, 1, 2  # how much of a class's functions is named


@dataclass
class Emitter(Names):
    """`whole` lists the classes to write in full; what they need follows from that. `detail` says
    how much of a class is named, by its name, and `used` names functions that are always."""

    detail: Mapping[str, int] = field(default_factory=dict)
    used: Collection[str] = ()
    kept: list[KeptClass] = field(default_factory=list)
    inner_enumerators: list[str] = field(default_factory=list)  # of enums that anyone may use
    _slot_runs: int = 0
    _overridden: dict[int, set[str]] = field(default_factory=dict)  # names a base has to show
    # Virtual functions that are named, by class, and whether they are pure.
    _shown: dict[int, dict[tuple[str, str], bool]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for name, level in self.detail.items():
            decl = self.tree.find_type(name) if level >= EVERYTHING else None
            if decl and decl.kind == "type":
                methods = (m for m in self.tree.members(decl) if m.kind == "method" and m.is_virtual)
                self._show_in_bases(decl, {member.signature[0] for member in methods})

    def _show_in_bases(self, decl: Decl, names: set[str]) -> None:
        for base in self.tree.bases(decl):
            self._overridden.setdefault(id(base), set()).update(names)
            self._show_in_bases(base, names)

    def whole(self, decl: Decl) -> None:
        if id(decl) in self._done:
            return
        self._done.add(id(decl))
        for name in self.template_types(decl):
            self.need(name, False)
        for base in base_names(decl.bases):
            self.refer(type_refs(base))
        for word in re.findall(r"\w+", decl.text[decl.start : decl.body[0]]):
            if word != decl.name and self.tree.find_macro(word):  # such as `ENGINE_API`
                self._constant(word, ())
        body = self._body(decl, (decl,), decl.qualified, not decl.template)
        lines = squeeze(decl.text[decl.start : decl.body[0] - 1]) + "\n{\n" + body + "}"
        text = decl.in_namespace(f"{lines} {decl.tail}".rstrip() + ";")
        if decl.pack:
            text = f"#pragma pack(push, {decl.pack})\n{text}\n#pragma pack(pop)"
        self._order.append(text)

    def _body(self, decl: Decl, scope: tuple[Decl, ...], name: str, is_open: bool) -> str:
        """The members of a class. `is_open` means that its name can be used from outside."""
        level = max(self.detail.get(name, SLOTS), self.detail.get("*", SLOTS))
        out = MemberLines("private" if decl.key == "class" else "public")
        fields, unproven = [], []
        in_layout = " ".join(m.text for m in self.tree.members(decl) if m.is_layout)
        for member in self.tree.members(decl):
            if member.kind in ("typedef", "forward"):
                is_needed = any(re.search(rf"\b{name}\b", in_layout) for name in member.names)
                if (
                    is_needed
                    or member.kind == "forward"
                    or self._can_be_named(type_refs(member.text[8:]), scope)
                ):
                    self.refer(type_refs(member.text[8:]) if member.kind == "typedef" else [], scope)
                    self.point_into(member.text, scope[-1])
                    out.add(member.access, member.text + ";")
            elif member.kind == "type":
                out.add(member.access, self._inner(member, scope, name, is_open, fields, unproven))
            elif member.is_layout or self._is_kept_static(member, level, scope):
                refs = type_refs(member.text)
                if member.is_static:  # it takes no room, so its type may come later
                    refs = [replace(ref, is_whole=False) for ref in refs]
                self.refer(refs, scope)
                self.constants(member.text, scope)
                self.point_into(member.text, scope[-1])
                out.add(member.access, member.text + ";")
                if member.is_layout:
                    is_plain = member.access == "public" and "&" not in member.text
                    is_plain = is_plain and not re.search(r"(?<!:):(?!:)", member.text)
                    (fields if is_plain else unproven).extend(member.names)
        functions, dropped = self._functions(decl, scope, level, out)
        if is_open and name:
            self.kept.append(
                KeptClass(name, decl, tuple(fields), tuple(unproven), tuple(functions), dropped)
            )
        return out.text

    def _is_kept_static(self, member: Member, level: int, scope: tuple[Decl, ...]) -> bool:
        if member.kind != "field":
            return False
        is_used = "const" in member.text and "=" in member.text or member.name in self.used
        return (is_used or level == EVERYTHING) and self._can_be_named(type_refs(member.text), scope)

    def _inner(
        self, member: Member, scope: tuple[Decl, ...], outer: str, is_open: bool,
        fields: list[str], unproven: list[str],
    ) -> str:  # fmt: skip
        decl = member.decl
        if decl.kind == "enum":
            for word in constant_words(f"[{decl.inner}]") - set(enum_names(decl)):
                self._constant(word, scope)
            if is_open and outer and member.access == "public":
                self.inner_enumerators += [f"{outer}::{name}" for name in enum_names(decl)]
            return f"{member.text} {{ {squeeze(decl.inner).rstrip(', ')} }} {decl.tail}".rstrip() + ";"
        for base in base_names(decl.bases):
            self.refer(type_refs(base), scope)
        is_open = is_open and member.access == "public" and not decl.template
        name = f"{outer}::{decl.name}" if decl.name else ""
        body = self._body(decl, (decl, *scope), name, is_open)
        if not decl.names and not decl.tail:  # its members are members of the class around it
            open_names, closed = self._anonymous_fields(decl)
            (fields if is_open else unproven).extend(open_names)
            unproven.extend(closed)
        elif member.is_layout:
            (fields if member.access == "public" else unproven).extend(member.names)
        if "\n#" not in f"\n{body}":
            body = body.replace("\n", " ").strip()
        text = f"{member.text} {{ {body} }} {decl.tail}".rstrip() + ";"
        if decl.pack:
            text = f"#pragma pack(push, {decl.pack})\n{text}\n#pragma pack(pop)"
        return text

    def _anonymous_fields(self, decl: Decl) -> tuple[list[str], list[str]]:
        plain, closed = [], []
        for member in self.tree.members(decl):
            if member.kind == "type" and not member.decl.names and not member.decl.tail:
                inner = self._anonymous_fields(member.decl)
                plain, closed = plain + inner[0], closed + inner[1]
            elif member.is_layout:
                is_bits = member.kind == "field" and re.search(r"(?<!:):(?!:)", member.text)
                (closed if is_bits or member.access != "public" else plain).extend(member.names)
        return plain, closed

    def _can_be_named(self, refs: list[Ref], scope: tuple[Decl, ...]) -> bool:
        """Whether these headers define all of the types."""
        for ref in refs:
            first = ref.name.partition("::")[0]
            known = first in KEYWORDS or first in self.tree.types or first in self.tree.forwards
            known = known or first in SCALARS or first in INCLUDES or first == "std"
            if not (known or self._is_local(first, scope)):
                return False
            if not all(self._can_be_named(list(argument), scope) for argument in ref.arguments):
                return False
        return True

    def _functions(
        self, decl: Decl, scope: tuple[Decl, ...], level: int, out: MemberLines
    ) -> tuple[list[Member], int]:
        named, dropped, run = [], 0, 0

        def fill() -> None:
            nonlocal run
            if run:
                self._slot_runs, self.has_slots = self._slot_runs + 1, True
                out.add("", slot_placeholders(f"{self._slot_runs}_", run))
                run = 0

        groups = self.tree.virtuals(decl).groups
        shown = {}
        for base in self.tree.bases(decl):
            shown.update(self._shown.get(id(base), {}))
        wanted = self.used if level < VIRTUALS else groups
        for name, group in groups.items():
            is_named = name in wanted or name in self._overridden.get(id(decl), ())
            if is_named and all(self._can_be_named(method_refs(m), scope) for m in group):
                fill()
                for member in group:
                    self._method(member, scope, out)
                    named.append(member)
            else:
                run, dropped = run + len(group), dropped + len(group)
        fill()
        for member in self.tree.members(decl):
            if member.kind != "method" or any(member in group for group in groups.values()):
                continue
            is_named = level >= EVERYTHING or member.name in self.used
            is_named = is_named or (decl.name, member.name) in self.tree.member_arguments
            if member.is_virtual:  # behind a placeholder it would take a slot of its own
                is_pure = shown.get(self.tree.signature(member))
                is_named = is_pure or is_named and is_pure is not None
            if is_named and self._can_be_named(method_refs(member), scope):
                self._method(member, scope, out)
            else:
                dropped += 1
        is_pure = re.compile(r"=\s*0\s*$").search
        own = {self.tree.signature(member): bool(is_pure(member.text)) for member in named}
        self._shown[id(decl)] = shown | own
        return named, dropped

    def _method(self, member: Member, scope: tuple[Decl, ...], out: MemberLines) -> None:
        self.refer(method_refs(member), scope)
        sizes = re.findall(r"\[[^\]]*\]", member.text)  # also of what it returns
        self.constants(f"{member.params} {' '.join(sizes)}", scope)
        out.add(member.access, member.text + ";")
