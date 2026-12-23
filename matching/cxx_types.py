"""The types that a source text itself shows: members of its classes, globals, locals, parameters."""
from __future__ import annotations

from functools import cached_property

from matching.cxx_source import FunctionSource, Range


class TypedFunction(FunctionSource):
    """A function whose expressions can be given a type, where the text shows it."""

    @cached_property
    def classes(self) -> dict[str, dict[str, str]]:
        """Members of each class; a method has the type `()`. A base's members are included."""
        found: dict[str, dict[str, str]] = {}
        for at, token in enumerate(self.toks):
            if token.text not in ("struct", "class") or self.toks[at + 1].kind != "name":
                continue
            name, brace = self.word(at + 1), at + 2
            bases = []
            if self.word(brace) == ":":
                while self.word(brace) not in ("{", ";", ""):
                    bases.append(self.word(brace))
                    brace += 1
            if self.word(brace) != "{":
                continue
            members = {k: v for base in bases for k, v in found.get(base, {}).items()}
            found[name] = members | self._members(brace + 1, self.close[brace])
        return found

    def class_body(self, name: str) -> Range | None:
        """The tokens between the braces of a class that the text defines."""
        for at, token in enumerate(self.toks):
            if token.text in ("struct", "class") and self.word(at + 1) == name:
                end = at + 2
                while self.word(end) not in ("{", ";", "", ")", "*", "&", "="):
                    end += 1
                if self.word(end) == "{":
                    return end + 1, self.close[end]
        return None

    def member_spans(self, lo: int, hi: int) -> list[Range]:
        """Each declaration in a class body, without access labels."""
        spans, start, at = [], lo, lo
        while at < hi:
            word = self.word(at)
            if word in ("public", "private", "protected") and self.word(at + 1) == ":":
                at = start = at + 2
                continue
            if word == "{" and any(self.word(i) == "(" for i in range(start, at)):
                at = self.close[at] + 1
                at += self.word(at) == ";"
            elif word == ";":
                at += 1
            else:
                at = self.step(at)
                continue
            spans.append((start, at))
            start = at
        return spans

    def _members(self, lo: int, hi: int) -> dict[str, str]:
        found = {}
        for start, end in self.member_spans(lo, hi):
            bracket = next((i for i in range(start, end) if self.word(i) == "("), None)
            if bracket is not None:
                found[self.word(bracket - 1)] = "()"
            else:
                found |= {name: kind for name, kind, _ in self._declarators(start, end - 1)}
        return found

    @cached_property
    def globals(self) -> dict[str, str]:
        found, at, start = {}, 0, 0
        while at < len(self.toks):
            if self.word(at) == ";":
                found |= {name: kind for name, kind, _ in self._declarators(start, at)}
            if self.word(at) in (";", "{"):
                start = self.step(at)
            at = self.step(at)
        return found

    @cached_property
    def locals(self) -> dict[str, str]:
        found = {}
        for lo, hi in self.split(self.params_at + 1, self.close[self.params_at], ","):
            found |= {name: kind for name, kind, _ in self._declarators(lo, hi)}
        for stmt in self.statements():
            found |= {name: kind for name, kind, _ in self.declared(stmt)}
            if stmt.kind == "for":
                first = self.split(*stmt.cond, ";")[0]
                found |= {name: kind for name, kind, _ in self._declarators(*first)}
        return found

    @property
    def own_members(self) -> dict[str, str]:
        return self.classes.get(self.scope[-1], {}) if self.scope else {}

    def is_implicit_member(self, at: int) -> bool:
        """Whether the name at `at` is a member of the function's own class, reached by `this`."""
        name = self.word(at)
        return (
            self.toks[at].kind == "name"
            and name in self.own_members
            and name not in self.locals
            and self.word(at - 1) not in (".", "->", "::")
            and self.word(at + 1) != "::"
        )

    def type_of(self, lo: int, hi: int) -> str | None:
        """The type of a chain such as `p->n[i].x`; None if the text does not show it."""
        name, at = self.word(lo), lo + 1
        if name == "this":
            kind = f"{self.scope[-1]}*" if self.scope else None
        else:
            kind = self.locals.get(name) or self.own_members.get(name) or self.globals.get(name)
        while kind and at < hi:
            word = self.word(at)
            if word in (".", "->"):
                owner = kind.removesuffix("*" if word == "->" else "&")
                kind = self.classes.get(owner, {}).get(self.word(at + 1))
                at += 2
            elif word == "[" and kind.endswith(("[]", "*")):
                kind = kind[:-2] if kind.endswith("[]") else kind[:-1]
                at = self.close[at] + 1
            else:
                return None
        return kind.removesuffix("&") if kind and kind != "()" else None

    def uses(self, name: str, lo: int | None = None, hi: int | None = None) -> list[int]:
        """Where the body names a local or a global of that name."""
        lo, hi = self.body_at if lo is None else lo, self.end_at if hi is None else hi
        return [
            at
            for at in range(lo, hi)
            if self.toks[at].text == name and self.word(at - 1) not in (".", "->", "::")
        ]

    def fresh(self, stem: str) -> str:
        """A name that the text does not use."""
        taken = {token.text for token in self.toks}
        return next(n for n in (f"{stem}{i or ''}" for i in range(1000)) if n not in taken)
