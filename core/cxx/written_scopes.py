"""What a text of C++ declares, each with the namespace or class that it stands in and its place, for
`written_types`: classes, namespaces, and every other name of a type or a namespace, by a `typedef`,
a `using` or a `namespace A = B;`. One name may be another thing in each scope, and ahead of a place
only what was declared before it counts. What a function has inside is no other's, and left out.

An enumerator, a function or a variable hides a type of its name where a number may stand as well. So
these are kept too, but apart: ahead of a `::`, and where only a type can stand, they hide nothing.
"""
from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator
from typing import NamedTuple

from core.cxx.definition_scan import _is_type, _scope_of
from core.cxx.head_tokens import (
    _CLASS, _TAGS, ClassName, Tokens, _class_name, _cut, _is_instance_head, _is_name, _is_unclear, _outside,
    _read, _template_lists,
)  # fmt: skip
from core.cxx.symbol_scopes import Path
from core.cxx.written_heads import (
    BRACKETS, CV, LATE, base_end, enumerators, head_key, listed_places, loose_names, own_name, parameters,
    split, tagged, tagged_apart, tagged_values, taken, typedef_text, value_names,
)  # fmt: skip

_TYPEDEF = re.compile(r"\btypedef\b")
_BRACE = re.compile(r"[{}]")
_OPENS = re.compile(r'\b(?:namespace|class|struct|union|enum)\b|\bextern\s*"')
_ACCESS = frozenset("public private protected virtual".split())
Place = tuple[int, int]  # the number of the reading, and where in that


class Declared(NamedTuple):
    """`kind` is "class", for an enumeration too, "space", "parameter" for that of a class template, "value"
    for what is no type, "template" for a function that is one, "loose" for what may be no type, "open" for
    what can't be told, or "other" for another name: then `base` is the type ahead of the declarator `tail`.
    A class that another is made from is one of these without a name. "using" is what a `using N::V;` says,
    whose `base` may be a value as well as a type. `index` is which argument of a template a parameter
    stands for, or how much more a "value" is than its `base`, if that can be told.

    "friend" is a class that only a friend declares: some compilers see it in the namespace around, and
    some don't. "maybe" is one that a `struct V*` declares there if no other is seen, where this can't be
    told. Neither counts beside another declaration in the same scope, nor hides one further out."""

    kind: str
    scope: Path
    place: Place
    base: tuple[str, ...] = ()
    tail: tuple[str, ...] = ()
    index: int | None = None


class Table:
    """What is declared of each name in each scope. A header says the same many times over: of what is
    said again in a reading only the first counts, as all that comes behind the others is behind it too.
    Two classes without a name have one scope here, so of what their types say none is left out."""

    def __init__(self) -> None:
        self.scopes: defaultdict[str, dict[Path, dict[tuple, Declared]]] = defaultdict(dict)

    def add(self, name: str, one: Declared) -> None:
        found = self.scopes[name].setdefault(one.scope, {})
        is_shared = one.base and None in one.scope
        key = (one.place if is_shared else one.place[0], one.kind, one.base, one.tail, one.index)
        if key not in found or one.place < found[key].place:
            found[key] = one

    def of(self, name: str, scope: Path) -> Collection[Declared]:
        scopes = self.scopes.get(name)
        return scopes[scope].values() if scopes and scope in scopes else ()

    def all(self, name: str | None) -> Iterator[Declared]:
        return (one for found in self.scopes.get(name, {}).values() for one in found.values())


# A `struct V`: its name and scope, the number of the reading, whether a friend says it, and what is in
# doubt of it: `INNER` if it may be the class of another scope, `ELSEWHERE` if compilers differ.
Tagged = tuple[str, Path, int, bool, int]
INNER, ELSEWHERE = 1, 2
# For which arguments a template is something else, or None if that can't be told: the number of the reading and
# the scope that says it, the name up to the arguments and with them, and the parameters that stand ahead of them.
Varied = tuple[int, Path, "tuple[str, ...] | None", frozenset[str]]


class Declarations:
    """All that the readings of a text declare. `bases` are those of each class, all of the name "", and
    `opened` what `using namespace` says in each scope and reading, with its first place. `templates` are
    the classes that take arguments, `mains` where the braces of what each is for all others open, by the
    reading, and `varied` the names of those that are something else for some arguments, with these. `takes`
    is what the templates of a name take in each scope, and `elaborated` each `struct V` that may declare a
    class, with its first place. `values` are the names that are no types. `heads` tells of each head of a
    function in a scope, with a body or without, where it first stands in each reading.
    `unnamed` are the scopes that a path with None in it may mean, as a `typedef` may give the class a name,
    and `written` is that path of each such scope. `listed` are the parameters of the class templates, each in
    the scope of its class and where the braces of that open, and `ends` tells where these close. `members` are
    the heads that declare a function of a class, of None if that has no name, with their places, and whether
    each is a template. `orders` are the names of the parameters of each class template, as they stand."""

    def __init__(self, codes: Iterable[str]) -> None:
        self.named, self.values, self.bases, self.listed = Table(), Table(), Table(), Table()
        self.ends: dict[Place, int] = {}
        self.takes: defaultdict[str, defaultdict[Path, set[tuple[str, ...]]]]
        self.takes = defaultdict(lambda: defaultdict(set))
        self.elaborated: dict[Tagged, Place] = {}
        self.spaces: set[Path] = {()}
        self.templates: set[Path] = set()
        self.mains: defaultdict[Path, dict[int, Place]] = defaultdict(dict)
        self.varied: defaultdict[str | None, dict[Varied, Place]] = defaultdict(dict)
        self.opened: defaultdict[Path, dict[tuple[int, tuple[str, ...]], Place]] = defaultdict(dict)
        self.late: set[str] = set()
        self.heads: defaultdict[tuple[str, Path, bool], dict[int, Place]] = defaultdict(dict)
        self.members: defaultdict[tuple[Path | None, str], dict[tuple[str, Place], bool | None]]
        self.members = defaultdict(dict)
        self.unnamed: defaultdict[Path, set[Path]] = defaultdict(set)
        self.orders: defaultdict[Path, set[tuple[str | None, ...]]] = defaultdict(set)
        self.written: dict[Path, Path] = {}
        for index, code in enumerate(sorted(codes)):
            self._walk(index, code)

    def _walk(self, index: int, code: str) -> None:
        # With each, what the names behind its `}` are: a "value", or what a "typedef" gives, or neither. Then
        # where it opened.
        scopes: list[tuple[Path, str, Place]] = [((), "", (index, -1))]
        at, start, behind = 0, 0, ""
        while stop := BRACKETS.search(code, at):
            head, place, at = code[start : stop.start()], (index, stop.start()), stop.end()
            scope, own = scopes[-1][0], None
            for name, is_parameter in tagged_apart(head):
                self._tag((name,), scope, (index, start), doubt=ELSEWHERE if is_parameter else 0)
            if found := _TYPEDEF.search(head):
                ahead = _read(head[: found.start()])[0]
                own = self._typedef(code, start + found.end(), scope, index, ahead, behind == "value")
            if stop[0] == "}":
                _, behind, opened = scopes.pop() if len(scopes) > 1 else ((), "", place)
                self.ends[opened] = place[1]
            elif stop[0] == ";":
                self._statement(head, scope, (index, start), place, "typedef" if found else behind)
                behind = ""
            elif _OPENS.search(head) and (inside := self._opened(head, scope, place, own)) is not None:
                kind = "typedef" if found else "value"
                scopes.append((inside, "" if inside in self.spaces or inside == scope else kind, place))
                behind = ""
            else:
                depth = 1
                while depth and (brace := _BRACE.search(code, at)):
                    depth, at = depth + (1 if brace[0] == "{" else -1), brace.end()
                if depth:
                    return
                inside = code[stop.end() : at - 1]
                goes_on = self._skipped(head, inside, scope, (index, start), place, behind == "value")
                behind = ("typedef" if found else "value") if goes_on else ""
            start = at

    def _add(self, name: str, one: Declared) -> None:
        """What stands in a class without a name may be seen from around it."""
        self.named.add(name, one)
        if one.scope in self.written:
            self.named.add(name, Declared("open", self.written[one.scope], one.place))
        while one.scope[-1:] == (None,):
            one = Declared("open", one.scope[:-1], one.place)
            self.named.add(name, one)

    def _add_enumerators(self, body: str, scope: Path, place: Place) -> None:
        """Each is seen from behind its own value on."""
        for one in enumerators(body):
            here = place[0], place[1] + 1 + one.end
            told = Declared("value", scope, here, one.value, index=one.more)
            self._add_values([(one.name, one.is_sure)], scope, here, told)

    def _add_values(self, names: Iterable[tuple[str, bool]], scope: Path, place: Place,
                    told: Declared | None = None) -> None:  # fmt: skip
        """With each name comes whether it surely is that of a value, and what is `told` of one."""
        for name, is_sure in names:
            self.values.add(name, told or Declared("value", scope, place) if is_sure
                            else Declared("loose", scope, place))  # fmt: skip
            if scope in self.written:
                self.values.add(name, Declared("loose", self.written[scope], place))
            around = scope
            while around[-1:] == (None,):
                around = around[:-1]
                self.values.add(name, Declared("loose", around, place))

    def _tag(self, names: Iterable[str], scope: Path, place: Place, is_friend: bool = False,
             doubt: int = 0) -> None:  # fmt: skip
        """The classes that something names by a `struct V`."""
        for name in names:
            key = name, scope, place[0], is_friend, doubt
            self.elaborated[key] = min(place, self.elaborated.get(key, place))

    def _add_class(self, name: str, scope: Path, place: Place) -> None:
        self._add(name, Declared("class", scope, place))

    def _space_of(self, scope: Path) -> Path:
        """The namespace around."""
        while scope not in self.spaces:
            scope = scope[:-1]
        return scope

    def _skipped(self, head: str, inside: str, scope: Path, start: Place, place: Place,
                 is_behind: bool) -> bool:  # fmt: skip
        """What the head of a function declares, of an enumeration or of a variable with its values in
        braces, and whether the statement goes on behind these."""
        tokens, is_template = _read(head)
        ahead = _cut(tokens, ":")
        if _is_type(ahead, _TAGS):
            if _CLASS.isdisjoint(ahead):  # the names of an `enum class` are its own
                self._add_enumerators(inside, scope, place)
                self._tag(tagged_values(inside), scope, place)
            return True
        self._add_head(head, scope, start, True)
        has_values = any(tokens[at] == "=" for at in _outside(tokens))
        if has_values:
            self._tag(tagged_values(inside), scope, place, doubt=INNER if "::" in tokens else 0)
        self._declare(tokens if has_values else ahead, head, scope, start, place, is_behind, is_template)
        return has_values

    def _add_head(self, head: str, scope: Path, start: Place, has_body: bool) -> None:
        if "(" in head:
            self.heads[head_key(head), scope, has_body].setdefault(start[0], start)

    def _declare(self, tokens: Tokens, head: str, scope: Path, start: Place, place: Place,
                 is_behind: bool, is_template: bool) -> None:  # fmt: skip
        """The functions and variables of a statement, and the classes that it names by a `struct V`. What
        `int C::f(struct V* a)` takes may be a class of `C`. If it isn't told where the list behind a
        `template` ends, each name may be that of anything."""
        if tokens[:1] == ["template"]:
            for name in filter(_is_name, tokens):
                self._add(name, Declared("open", scope, place))
        is_friend = "friend" in tokens
        self._tag(tagged(tokens), scope, start, is_friend, INNER if "::" in tokens else 0)
        found = dict.fromkeys(loose_names(tokens), False) if _is_unclear(head) else {}
        names = found or dict(value_names(tokens, is_behind))
        if is_friend:  # not each compiler sees it in the namespace around
            names, scope = dict.fromkeys(names, False), self._space_of(scope)
        is_maker = is_template or "template" in head and _is_instance_head(head)
        told = Declared("template", scope, place) if is_maker else None
        self._add_values(names.items(), scope, place, told)
        if scope not in self.spaces:  # a constructor and an operator are no values
            ahead = (one for one, sign in zip(tokens, tokens[1:]) if sign == "(" and _is_name(one))
            kind = None if found or tokens[:1] == ["template"] else is_maker
            for name in {*names, *ahead}:
                self.members[None if None in scope else scope, name][head, place] = kind
        if is_template and (kinds := taken(head)):
            for name in names:
                self.takes[name][scope].add(kinds)

    def _opened(self, head: str, scope: Path, place: Place, own: str | None) -> Path | None:
        """The scope that a `{` opens, or None if that is no namespace and no class. `own` is what a
        `typedef` calls a class without a name."""
        tokens, is_template = _read(head)
        found, ahead = _scope_of(tokens, is_template), _cut(tokens, ":")
        if found is None:
            if _is_type(ahead, _TAGS) and (name := _class_name(ahead)) and len(name.path) == 1:
                self._add_class(name.path[0], scope, place)
            return None
        if found.is_c:
            return scope
        if not found.is_class:
            for name in found.names:
                self._add(name, Declared("space", scope, place))
                if name == "":
                    self.opened[scope].setdefault((place[0], ("",)), place)
                scope = (*scope, name)
                self.spaces.add(scope)
            return scope
        names = (own,) if found.names == (None,) else found.names
        name = _class_name(ahead) or ClassName((None,), len(ahead), len(ahead), {})
        others = (one for one in tagged(tokens[name.start :]) if one != names[-1])
        self._tag(others, scope, (place[0], place[1] - 1))
        listed = parameters(head)
        own, varied = frozenset(one for one, _ in listed), _varied(name, head, ahead)
        for one, arguments in (dict.fromkeys(names) if _is_unclear(head) else varied).items():
            self.varied[one].setdefault((place[0], scope, arguments, own), place)
        if len(names) > 1:  # `struct N::V {`: that of an outer scope, if it is no other name
            fits = (scope[:end] for end in range(len(scope), -1, -1))
            scope = next((one for one in fits if self._is_class((*one, *names))), (*scope, None))
            names = names if None not in scope else (None,)
        elif names != (None,):
            self._add_class(names[0], scope, place)
        inside = (*scope, *names)
        told = (*self.written.get(scope, scope), *((None,) if found.names == (None,) else names))
        if None in told:
            self.unnamed[told].add(inside)
        if told != inside:
            self.written[inside] = told
        for one in split(tokens[len(ahead) + 1 :]):
            if base := [token for token in one if token not in _ACCESS]:
                is_whole = base_end(base) == len(base)  # else it is any class, as is `X<K < 2>::Q`
                self.bases.add("", Declared("other", inside, place, tuple(base) if is_whole else ()))
        if is_template:
            self._add_template(inside, name, head)
            if not name.instances:
                self.mains[inside].setdefault(place[0], place)
                self.orders[inside] |= {tuple(listed_places(one)) for one in [*_template_lists(head, False)][-1:]}
        for one, index in listed:
            self.listed.add(one, Declared("parameter", inside, place, index=index))
        return inside

    def _add_template(self, path: Path, name: ClassName, head: str) -> None:
        self.templates.add(path)
        if path[-1] is not None and not name.instances and (kinds := taken(head)):
            self.takes[path[-1]][path[:-1]].add(kinds)

    def _is_class(self, path: Path) -> bool:
        return any(one.kind == "class" for one in self.named.of(path[-1], path[:-1]))

    def _statement(self, head: str, scope: Path, start: Place, place: Place, behind: str) -> None:
        """What a statement without braces declares. What a `typedef` does is told elsewhere."""
        tokens, is_template = _read(head)
        if behind == "typedef":
            self._tag(tagged(tokens), scope, start)
        elif tokens[:2] == ["using", "namespace"]:
            self.opened[scope].setdefault((place[0], tuple(tokens[2:])), place)
        elif len(tokens) > 3 and tokens[0] in ("using", "namespace") and tokens[2] == "=":
            base, tail = tokens[3 : 3 + base_end(tokens[3:])], tokens[3 + base_end(tokens[3:]) :]
            one = Declared("other", scope, place, tuple(base), tuple(tail))
            self._add(tokens[1], Declared("open", scope, place) if is_template else one)
            self._tag(tagged(tokens), scope, start)
            if is_template and (kinds := taken(head)):
                self.takes[tokens[1]][scope].add(kinds)
        elif tokens[:1] == ["using"]:
            for one in filter(None, split(tokens[1:])):
                base = one[1:] if one[0] == "typename" else one
                self._add(one[-1], Declared("using", scope, place, tuple(base)))
        elif found := _alone(tokens):
            if len(found.path) == 1 and found.path != (None,):
                self._add_class(found.path[0], scope, place)
                if is_template:
                    self._add_template((*scope, *found.path), found, head)
        elif tokens:
            self._add_head(head, scope, start, False)
            self._declare(tokens, head, scope, start, place, behind == "value", is_template)

    def _typedef(self, code: str, start: int, scope: Path, index: int, ahead: Tokens,
                 is_behind: bool) -> str | None:  # fmt: skip
        """What the `typedef` that ends at a place declares, and the name that it gives a class
        without one, which is the first. It need not be the first word: what is `ahead` of it says
        something of the type too, or the class with its braces does, if that `is_behind`."""
        text = typedef_text(code, start)
        if text is None:
            return None
        head, tail, place = [*ahead, *_read(text[0])[0]], text[1], (index, text[2])
        own = None
        if is_behind or _is_unclear(text[0]) or tail and _is_unclear(tail):  # what it is can't be told
            for name in loose_names([*head, *_read(tail or "")[0]]):
                self._add(name, Declared("open", scope, place))
            return None
        if tail is None:
            at = base_end(head)
            base, tokens = head[:at], head[at:]
            if not tokens and base[-1:] and base[-1] in LATE:
                self.late.add(base[-1])
        else:
            tokens, head = _read(tail)[0], _cut(head, ":")
            if found := _class_name(head):
                base = ["struct", *head[found.start :]]
            else:
                own = next((one[0] for one in split(tokens) if len(one) == 1 and _is_name(one[0])), None)
                base = ["struct", own] if own else []
                if own:
                    self._add_class(own, scope, (index, start))
            if words := [token for token in head if token in CV]:
                base = [*words, *base] if base else base
                if own:  # that is the class and more
                    self._add(own, Declared("open", scope, place))
        for one in split(tokens):
            if (name := own_name(one)) and one != [own]:
                self._add(name, Declared("other", scope, place, tuple(base), tuple(one)))
        return own


def _alone(tokens: Tokens) -> ClassName | None:
    """The class of `struct V;`, a statement that does nothing but declare it."""
    if not tokens or tokens[0] not in _TAGS:
        return None
    found = _class_name(tokens := _cut(tokens, ":"))
    is_alone = found and found.end == len(tokens) and _TAGS.issuperset(tokens[: found.start])
    return found if is_alone else None


def _varied(name: ClassName, head: str, tokens: Tokens) -> dict[str | None, tuple[str, ...] | None]:
    """The templates that are something else for the arguments that they have in the name of a class, and that
    name up to these: in `struct N::X<257> {` it is the `X` of `N` that tells what becomes of the 257.
    With the parameters of a list ahead of it, as in `template<class T> struct X<T>::Inner {`, they
    are what they always are."""
    lists = [[one[-1:] for one in split(tokens) if "=" not in one] for tokens in _template_lists(head)]
    start = name.start - (tokens[name.start - 1 : name.start] == ["::"])
    ends = {tokens[at]: at + 1 for at in _outside(tokens) if at >= start and tokens[at + 1 : at + 2] == ["<"]}
    return {
        one: None if arguments is None else tuple(tokens[start : ends[one] + len(arguments) + 2])
        for one, arguments in name.instances.items()
        if arguments is None or split(arguments) not in lists
    }  # fmt: skip
