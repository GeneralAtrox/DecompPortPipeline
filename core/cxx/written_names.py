"""What a name in a text of C++ stands for, looked up in what `written_scopes` found declared. The
members of `X<int>` are those of the template `X` with `int` for its parameter, unless the text has
another `X` for some arguments: unless these surely are others, such members stay open.
"""
from __future__ import annotations

import threading
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager

from core.cxx.head_tokens import Tokens
from core.cxx.open_types import is_around, is_dependent
from core.cxx.special_types import Specials
from core.cxx.symbol_scopes import Path
from core.cxx.symbol_types import Type
from core.cxx.written_numbers import number
from core.cxx.written_scopes import ELSEWHERE, INNER, Declarations, Declared, Place, Varied

Names = tuple[tuple[str | None, tuple | None], ...]
VALUE = "N", None  # what is surely a number, but it is not told which
OWN = (("?", ((None, None),), ()),)  # the arguments of a class around where these are its own parameters
# The same of a function that is a template, so that a `<` behind its name opens a list, and of what may be one.
TEMPLATE, OVERLOADED = (*VALUE, "template"), (*VALUE, "overloaded")
_WEAK = ("friend", "maybe")  # see `Declared`
_MOST = 64  # of the scopes that one name may stand for, and of the names, bases or spaces that lead to one
_MOST_INSTANCES = 4096  # of what is read for arguments of templates: each may lead to more


def size(one: Type) -> int:
    is_one = not isinstance(one, tuple) or one[:1] == ("?",) and len(one) > 2  # a parameter of a template
    return 1 if is_one else 1 + sum(map(size, one))


def _are_values(found: set[Type]) -> bool:
    return bool(found) and all(one is not None and one[0] == "N" for one in found)


def one_of(found: set[Type], names: Names) -> Type:
    """What a name stands for that may be any of these."""
    if len(found) == 1:
        return next(iter(found))
    return OVERLOADED if _are_values(found) else ("?", names)


def _is_dependent(names: Names) -> bool:
    """Whether some argument of a template is open."""
    return any(is_dependent(one) for _, arguments in names for one in arguments or ())


def _path(names: Names) -> Path:
    return tuple(name for name, _ in names)


class Lookup(Declarations):
    """A name is looked up from `scope`, where it stands, outwards. Of what stands at no known
    `place`, such as the head of a function, it is not known what was declared ahead of it, so there
    each scope around may be meant. But if the text says where the function stands, that is `head`, in
    each reading that has it, and a value that is declared ahead of it hides what is further out. `Types` reads
    the types that this asks for.

    The parameters of a `template` ahead of what is read are `own`, and hide all of their name, ahead of a
    `::` too: each stands for what is said there, and None is what is not told. Those of a function,
    `taken`, are objects: none hides a type, and what else they hide is not the same for each compiler."""

    def __init__(self, codes: Iterable[str], is_msvc: bool = False) -> None:
        """`codes` are the readings of the text, without comments, its literals empty. Which compiler reads it
        tells what becomes of a `const` that a reference or a function has."""
        super().__init__(codes)
        self.is_msvc = is_msvc
        self.known: dict[tuple[Declared, Names, bool, bool], Type] = {}
        self.dependent: dict[tuple[Declared, Names], bool | None] = {}
        self.reaches: dict[Path, frozenset[Path] | None] = {}
        self.specials: dict[str, Specials] = {}
        self.lock, self.depth, self.instances = threading.RLock(), 0, 0
        self.scope: Names | None = ()  # None if it can't be told
        self.place: Place | None = None
        self.head: tuple[Place, ...] = ()
        self.taken: set[str] = set()
        self.own: Mapping[str, Type] = {}
        self.is_given = self.is_form = False  # whether arguments of a specialization, or forms of `Placed`, are read
        self.marks: dict[str, Type] = {}  # which parameter of a class around a function each of its own is
        self._declare_tagged()

    def _base(self, tokens: Tokens) -> tuple[Type, int]:
        raise NotImplementedError

    def _names(self, tokens: Tokens, at: int) -> tuple[Names, bool, int]:
        raise NotImplementedError

    def declared(self, base: Type, tokens: Tokens, is_alone: bool = False, named: Tokens | None = None) -> Type:
        raise NotImplementedError

    def _placed(self, made: Type, base: Tokens, tail: Tokens, is_taken: bool = False) -> Type:
        raise NotImplementedError

    @contextmanager
    def _at(self, scope: Names | None, place: Place | None = None,
            own: Mapping[str, Type] | None = None, is_given: bool = False) -> Iterator[None]:  # fmt: skip
        with self.lock:
            before = self.scope, self.place, self.taken, self.own, self.is_given, self.is_form
            self.scope, self.place, self.taken, self.own = scope, place, set(), own or {}
            self.is_given, self.is_form = is_given, False
            try:
                yield
            finally:
                self.scope, self.place, self.taken, self.own, self.is_given, self.is_form = before

    def _told(self, name: str, one: Declared, owner: Names, has_values: bool = False) -> Type:
        """What a declaration in the scope `owner` says of a name. One that leads to itself, or too
        far, tells nothing. A parameter is the argument that the owner has for it. What a `using N::V;`
        says may be no type, if that is asked for."""
        if one.kind in ("open", "maybe", "parameter"):
            arguments = owner[-1][1] or () if owner and owner[-1][1] != OWN else ()
            if one.kind == "parameter" and one.index is not None and one.index < len(arguments):
                return self._marked(arguments[one.index])
            is_own = one.kind == "parameter" and not arguments  # else it is what the template has for that
            return self._marked(("?", ((name, None),), one.scope)) if is_own else ("?", ((name, None),))
        if one.kind == "template":
            return TEMPLATE
        is_form = self.is_form and bool(name) and is_around(owner, self.scope or ())
        if (key := (one, owner, has_values and one.kind == "using", is_form)) not in self.known:
            self.known[key] = VALUE if one.kind == "value" else ("?", ((name, None),))
            self.instances += any(arguments is not None for _, arguments in owner)
            self.depth += 1
            if self.depth <= _MOST and self.instances <= _MOST_INSTANCES:
                with self._at(owner, one.place):
                    self.is_form = is_form
                    if one.kind == "value":
                        self.known[key] = self._reckoned(one)
                    elif one.kind == "using":
                        names, is_global, _ = self._names([*one.base], 0)
                        found = self._named(names, is_global, has_values=has_values) if names else set()
                        self.known[key] = one_of(found, ((name, None),))
                    else:
                        base, tail = [*one.base], [*one.tail]
                        made = self.declared(self._base(base)[0], tail, named=base)
                        self.known[key] = self._placed(made, base, tail)
            self.depth -= 1
        return self.known[key]

    def _marked(self, one: Type) -> Type:
        """What a parameter stands for, as such in a form."""
        return ("T", one, True) if self.is_form and one is not None else one

    def _reckoned(self, one: Declared) -> Type:
        """The number that an enumerator stands for."""
        value = self.number([*one.base]) if one.base else 0
        return VALUE if one.index is None or value is None else ("N", value + one.index)

    def number(self, tokens: Tokens) -> int | None:
        """The value of a whole number that a text writes, from where a name in it is looked up."""
        return number(tokens, self._number_named)

    def _number_named(self, tokens: Tokens, at: int) -> tuple[int | None, int]:
        names, is_global, end = self._names(tokens, at)
        found = self._named(names, is_global, has_values=True) if names else {VALUE}
        told = found.pop() if len(found) == 1 else VALUE
        return told[1] if told[0] == "N" else None, end

    def _is_before(self, place: Place, is_whole: bool = False) -> bool:
        return self.place is None or place[0] == self.place[0] and (is_whole or place < self.place)

    def _declare_tagged(self) -> None:
        """What each `struct V*` declares of which no class is seen from there: one of the namespace
        around, not of the class (C++98 3.3.1/5)."""
        for (name, scope, _, is_friend, doubt), place in self.elaborated.items():
            space = self._space_of(scope)
            with self._at(tuple((one, None) for one in scope), place):
                found = self._tagged(self._lookup(name), name)
            if not found or any(one is None or one[0] == "?" for one in found):
                is_inner = doubt == INNER and not self.spaces.issuperset(self.named.scopes.get(name, ()))
                is_told = not (found or is_inner or doubt == ELSEWHERE)
                kind = "maybe" if not is_told else "friend" if is_friend else "class"
                self._add(name, Declared(kind, space, place))
        self.known.clear()
        self.reaches.clear()
        self.specials.clear()
        self.instances = 0

    def _spaces_told(self, owner: Names, space: tuple[str, ...], place: Place) -> set[Type]:
        """What a `using namespace` in the scope `owner` means."""
        if space == ("",):
            return {("C", (*owner, ("", None)))}
        with self._at(owner, place):
            return self._named(*self._names([*space], 0)[:2])

    def _reach(self, start: Path) -> frozenset[Path] | None:
        """The namespaces that are seen from one by any `using namespace`, also by one in another of these;
        None if this can't be told. So not each has to be searched for a name that is in none."""
        if start not in self.reaches:
            self.reaches[start], reach, pending = None, {start}, [start]
            while pending:
                owner = tuple((one, None) for one in pending.pop())
                for (_, space), place in self.opened.get(_path(owner), {}).items():
                    told = self._spaces_told(owner, space, place)
                    paths = {_path(one[1]) if one[0] == "C" else (None,) for one in told}
                    if not paths <= self.spaces:
                        return None
                    pending += paths - reach
                    reach |= paths
            self.reaches[start] = frozenset(reach)
        return self.reaches[start]

    def _says(self, name: str, path: Path, is_whole: bool, has_values: bool) -> list[Declared]:
        """What is declared of a name in one scope. See `Declared` for what counts only alone."""
        found = [one for one in self.named.of(name, path) if self._is_before(one.place, is_whole)]
        if has_values:
            found += (one for one in self.values.of(name, path) if self._is_before(one.place, is_whole))
        return [one for one in found if one.kind not in _WEAK] or found

    def _members(self, owner: Names, name: str, is_whole: bool = False, has_values: bool = False,
                 seen: frozenset[Path] = frozenset()) -> tuple[set[Type], bool]:  # fmt: skip
        """What a name is in a scope, and whether that says it itself, or a class that it is made
        from, and no `using namespace` in it. `is_whole` says that this is a class that is asked for
        its member from outside: then the place does not matter, and it has no parameters. From
        inside, a class that depends on a parameter may be passed over, as compilers differ. With
        `has_values` it need not be a type.

        A parameter of the class itself is hidden by a member of what it is made from (C++98 14.6.1/7), but
        if that depends on a parameter only MSVC 6.5 has it so. Behind the braces of the class the name is that
        of what is around, as in `template<> int R<float>::f(P a)`, but not for MSVC 6.5: so it may be both."""
        path, found, unknown = _path(owner), set(), ("?", ((name, None),))
        says, bases = self._says(name, path, is_whole, has_values), self.bases.of("", path)
        is_varied = self._is_varied(owner, [one.place for one in (*says, *bases)])
        if not is_varied and path[-1:] and path[-1] in self.varied and path not in self.spaces:
            says, bases = ([one for one in some if self._is_in_main(one.place, path)] for some in (says, bases))
        for one in says:
            if is_varied or one.kind == "loose":  # what another instance says of it may be this one's
                found.add(unknown)
            elif one.kind in ("class", "friend", "space"):
                found.add(("C", (*owner, (name, None))))
            else:
                found.add(self._told(name, one, owner, has_values))
        if found:
            return found, any(one.kind not in _WEAK for one in says)
        if path in seen and path in self.spaces:
            return set(), False
        if path in seen or len(seen) > _MOST:
            return {unknown}, True
        seen |= {path}
        inside = owner if is_whole else tuple((one, None) for one in path)
        listed = [one for one in self.listed.of(name, path) if self.place is None or one.place[0] == self.place[0]]
        listed = [] if is_whole else listed
        for base in bases:
            if not self._is_before(base.place, is_whole):  # what stands in the head of the class itself
                continue
            told = None if is_varied else self._told("", base, inside)
            if told is None or told[0] != "C" or not is_whole and _is_dependent(told[1]):
                own = self._told("", base, owner) if listed and not is_varied else None
                if own is None or own[0] != "C" or self._members(own[1], name, True, has_values, seen)[0]:
                    found.add(unknown)
            else:
                found |= self._members(told[1], name, True, has_values, seen)[0]
        if found:
            return found, True
        if listed:
            mains = {} if is_varied else self.mains.get(path, {})
            found = {
                self._told(name, one, owner) if mains.get(one.place[0]) == one.place else unknown for one in listed
            }  # fmt: skip
            return found, any(self._is_inside(one.place) for one in listed)
        opened = self.opened.get(path, {})
        if opened and (reach := self._reach(path)) is not None:
            if all(reach.isdisjoint(table.scopes.get(name, ())) for table in (self.named, self.values)):
                return found, False
        for (_, space), place in opened.items():
            if not self._is_before(place):
                continue
            for one in self._spaces_told(owner, space, place):
                if one[0] == "C":
                    found |= self._members(one[1], name, False, has_values, seen)[0]
                else:
                    found.add(unknown)
        return found, False

    def _lookup(self, name: str, has_values: bool = False) -> set[Type]:
        """What a name without its scopes may be."""
        if name in self.own:
            return {self._marked(("?", ((name, None),), ()) if (told := self.own[name]) is None else told)}
        found: set[Type] = set()
        for end in range(len(self.scope), -1, -1) if self.scope is not None else ():
            here, is_own = self._members(self.scope[:end], name, has_values=has_values)
            found |= here
            if is_own and (self.place is not None or _are_values(here) and self._is_hiding(name, self.scope[:end])):
                break
        return found

    def _is_inside(self, opened: Place) -> bool:
        """Whether what is read stands in the braces that open at a place, or in the head of these."""
        return self.place is not None and self._is_within(self.place, opened)

    def _is_within(self, place: Place, opened: Place) -> bool:
        return opened <= place < (opened[0], self.ends.get(opened, place[1] + 1))

    def _is_in_main(self, place: Place, path: Path) -> bool:
        return self._is_within(place, self.mains[path][place[0]])

    def _is_varied(self, owner: Names, places: Iterable[Place] = ()) -> bool:
        """Whether some class of a scope may be another than what its template is for most arguments. Of the last
        it is none if its arguments surely are others than those that it is something else for, and if it can be
        told what of all that these `places` say is said of it."""
        path = _path(owner)
        varied = [at for at, one in enumerate(path, 1) if one in self.varied and path[:at] not in self.spaces]
        if not varied:
            return False
        (name, arguments), mains = owner[-1], self.mains.get(path, {})
        is_told = varied == [len(path)] and all(one[0] in mains and one >= mains[one[0]] for one in places)
        if arguments is None or not is_told:
            return True
        return not self._specials(name).are_others(arguments)

    def _specials(self, name: str) -> Specials:
        """The arguments for which the text has something else than the template of a name."""
        if name not in self.specials:
            self.specials[name] = Specials([None])  # what leads to itself is not told
            sources = [*self.varied[name].items()]
            self.specials[name] = Specials([self._given(*one) for one in sources], sources, self.is_msvc)
        return self.specials[name]

    def _given(self, one: Varied, place: Place) -> tuple | None:
        _, scope, given, own = one
        with self._at(tuple((around, None) for around in scope), place, dict.fromkeys(own), True):
            return None if given is None else self._names([*given], 0)[0][-1][1]

    def _is_hiding(self, name: str, scope: Names) -> bool:
        """Whether a name surely is that of a value in a scope from ahead of the function that is read."""
        found = self.values.of(name, _path(scope))
        return bool(self.head) and all(
            any(one.kind != "loose" and one.place[0] == head[0] and one.place < head for one in found)
            for head in self.head
        )

    def _tagged(self, found: set[Type], name: str) -> set[Type]:
        """What of that a `struct V` may mean, which is no `typedef`."""
        return {
            one for one in found if one is None or one[0] == "?" or one[0] == "C" and one[1][-1][0] == name
        }  # fmt: skip

    def _named(self, names: Names, is_global: bool = False, is_tagged: bool = False,
               has_values: bool = False) -> set[Type]:  # fmt: skip
        """What a name with its scopes may be. Ahead of a `::` it can only be a class or a namespace."""
        if len(names) == 1 and names[0][1] is None and names[0][0] in self.own and not (is_global or is_tagged):
            return self._lookup(names[0][0])
        found: set[Type] = set()
        for index, (name, arguments) in enumerate(names):
            may_be = has_values and index == len(names) - 1
            if index:
                owners = {one[2] if one is not None and one[0] == "Q" else one for one in found}
                found = set()
                for one in owners:
                    if one is None or one[0] == "?":
                        found.add(("?", names))
                    elif one[0] == "C":
                        is_whole = _path(one[1]) not in self.spaces
                        found |= self._members(one[1], name, is_whole, may_be)[0]
            else:
                found = self._members((), name, False, may_be)[0] if is_global else self._lookup(name, may_be)
                if is_tagged and len(names) == 1:  # `struct V` may declare it
                    found = self._tagged(found, name) or {("C", (*self._space(), (name, None)))}
            if arguments is not None:
                found = {
                    ("C", (*one[1][:-1], (name, arguments)))
                    if one is not None and one[0] == "C" and one[1][-1] == (name, None) else ("?", names)
                    for one in found
                }  # fmt: skip
        found = {("?", names) if one is None else one for one in found}
        return found if 0 < len(found) <= _MOST else {("?", names)}

    def _is_template(self, one: Type) -> bool | None:
        """Whether a `<` behind a name that stands for this opens a list; None if that is not told, as of a
        class that no `template` was seen ahead of: a friend may have declared it."""
        if one[0] == "N":
            return None if one == OVERLOADED else one == TEMPLATE
        is_known = one[0] == "C" and one[1][-1][1] is None and _path(one[1]) in self.templates
        return True if is_known else None

    def _taken(self, names: Names, is_global: bool) -> tuple[set[tuple[str, ...]], bool]:
        """What the parameters take of the template that the last of the names is that of, and whether this
        is known to be the one. Else it is what those of any template of its name take."""
        if not (scopes := self.takes.get(names[-1][0])):
            return set(), False
        found = self._named(names, is_global, has_values=True)
        paths = {_path(one[1])[:-1] if one[0] == "C" else None for one in found}
        if is_known := paths <= scopes.keys():
            scopes = {path: scopes[path] for path in paths}
        return {kinds for taken in scopes.values() for kinds in taken}, is_known

    def _space(self) -> Names:
        """The namespace around."""
        scope = self.scope or ()
        while _path(scope) not in self.spaces:
            scope = scope[:-1]
        return scope

    def is_class(self, name: str | None) -> bool:
        """Whether a name ahead of a `::` is that of a class, and of no namespace."""
        kinds = {one.kind for one in self.named.all(name)}
        return "class" in kinds and "space" not in kinds
