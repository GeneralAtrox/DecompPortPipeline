"""What two compiles say about the same classes, and where they differ.

A fact is one member of a class: where it is, of what type, and who may use it. The facts come from
the type records and the virtual tables of an object, so private members, bit fields and overloaded
functions have them too.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from typing import Literal

PLACEHOLDER = "dp_slot_"  # begins the name of a virtual function that only keeps a slot
PURE = "__purecall"  # what a table holds for a function that a derived class has to define
SIZE, TABLE = "sizeof", "vtable"  # keys that no member can have
_ANY = "*"  # at the end of an expected text: whatever follows
_FUNCTIONS = ("slot", "override", "overload")


@dataclass(frozen=True)
class Fact:
    """`at` is an offset in bytes, for a virtual function the one in the virtual table. `holds`
    names the classes that are part of this one because of the member.

    `overload` is a function that shares its name with others of the class. The record says little
    about it: MSVC 6 notes for all of them what is true for the first. An `entry` is what one place
    of the virtual table refers to, which leaves no doubt."""

    kind: Literal["size", "table", "base", "field", "slot", "override", "overload", "entry", "enum"]
    at: int
    text: str = ""
    bit: int = 0
    holds: tuple[str, ...] = field(default=(), compare=False)

    def __str__(self) -> str:
        place = f"{self.at:#x}" + (f" bit {self.bit}" if self.bit else "")
        return f"at {place}, {self.text}" if self.text else place

    def is_met_by(self, other: Fact) -> bool:
        if not self.text.endswith(_ANY):
            return self == other
        return other.text.startswith(self.text[:-1]) and replace(other, text=self.text) == self


ClassFacts = Mapping[str, Fact]  # by the member's name; a function's has its parameters


@dataclass(frozen=True)
class Added:
    """A member that an edit adds to `owner`. `at` is None where nothing is known about it."""

    owner: str
    name: str
    at: int | None = None

    def fits(self, key: str, fact: Fact) -> bool:
        place = fact.at + fact.bit // 8
        return _name(key) == self.name and self.at in (None, place)


@dataclass(frozen=True)
class TypeFacts:
    """`roots` gives the classes that were asked about, with their names in the records."""

    roots: Mapping[str, str] = field(default_factory=dict)
    classes: Mapping[str, ClassFacts] = field(default_factory=dict)
    added: tuple[Added, ...] = ()  # expected, but with no more known about it than that
    loose: frozenset[tuple[str, str]] = frozenset()  # functions that only the tables tell of

    @property
    def count(self) -> int:
        return sum(map(len, self.classes.values()))

    def of(self, name: str) -> ClassFacts:
        return self.classes.get(self.roots.get(name, name), {})

    def fields(self, name: str) -> dict[str, int]:
        """The byte in which each field of the class begins."""
        own = {k: f.at + f.bit // 8 for k, f in self.of(name).items() if f.kind == "field"}
        owner = self.roots.get(name, name)
        return own | {a.name: a.at for a in self.added if a.owner == owner and a.at is not None}

    # --- what an edit changes -----------------------------------------------------------------

    def with_fields(self, name: str, removed: str, added: Mapping[str, int | None]) -> TypeFacts:
        """One field out, others in."""
        owner = self.roots.get(name, name)
        left = {key: fact for key, fact in self.of(name).items() if key != removed}
        more = tuple(Added(owner, new, at) for new, at in added.items())
        return replace(self, classes={**self.classes, owner: left}, added=(*self.added, *more))

    def with_function(self, name: str, old: Fact, new: str) -> TypeFacts:
        """Another function in every place of a table that referred to `old`, an `entry`."""
        owner = self.roots.get(name, name)
        # The class in the name stays the same: a derived one would override the function.
        scope = old.text.partition("@")[2].partition("@@")[0]
        fresh = replace(old, text=f"?{new}@{scope}@@{_ANY}")
        classes = {
            other: {
                key: replace(fact, text=fresh.text) if _is_entry(fact, old.text) else fact
                for key, fact in facts.items()
            }
            for other, facts in self.classes.items()
        }
        loose = {(owner, new), (owner, _name(old.text.lstrip("?").replace("@", "(", 1)))}
        return replace(self, classes=classes, loose=self.loose | loose)

    def with_pure_function(self, name: str, at: int, old: str, new: str) -> TypeFacts:
        """The table doesn't name a pure function, but the record of one without overloads does."""
        owner = self.roots.get(name, name)
        left = {key: fact for key, fact in self.of(name).items() if key != old}
        place = at if old in self.of(name) else None
        more = (*self.added, Added(owner, new, place))
        return replace(self, classes={**self.classes, owner: left}, added=more)

    # --- comparing ----------------------------------------------------------------------------

    def differences(self, other: TypeFacts) -> tuple[str, ...]:
        """What is not the same in `other`, apart from the members that were to be added."""
        found = [f"{n} is another type" for n, r in self.roots.items() if other.roots.get(n) != r]
        for name in dict.fromkeys([*self.classes, *other.classes]):
            if name not in other.classes:
                found.append(f"{name} is no longer part of any class")
            elif name in self.classes:
                mine, theirs = (
                    {k: f for k, f in facts.classes[name].items() if not self._is_loose(name, k, f)}
                    for facts in (self, other)
                )
                found += _compare(name, mine, theirs, self.added)
            elif not self.added:
                found.append(f"{name} is part of a class now")
        return tuple(found)

    def _is_loose(self, owner: str, key: str, fact: Fact) -> bool:
        return fact.kind in _FUNCTIONS and (owner, _name(key)) in self.loose

    def lean_differences(self, lean: TypeFacts, names: Iterable[str]) -> tuple[str, ...]:
        """What a lean header has otherwise in these classes and in all that they consist of. It
        may leave out overrides, and may keep a slot with a placeholder."""
        found, pending, seen = [], [], set()
        for name in names:
            root = self.roots.get(name)
            if root is None or lean.roots.get(name) != root:
                found.append(f"{name} is another type")
            else:
                pending.append(root)
        while pending:
            name = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            mine, theirs = self.classes.get(name), lean.classes.get(name)
            if mine is None or theirs is None:
                found.append(f"{name} has no type record")
                continue
            found += _compare_lean(name, mine, theirs, self.classes)
            pending += [part for fact in mine.values() for part in fact.holds]
        return tuple(found)


def _name(key: str) -> str:
    return key.partition("(")[0]


def _is_entry(fact: Fact, text: str) -> bool:
    return fact.kind == "entry" and fact.text == text


def _compare(
    name: str, mine: ClassFacts, theirs: ClassFacts, added: Iterable[Added] = ()
) -> Iterator[str]:
    missing = [item for item in added if item.owner == name]
    for key, fact in theirs.items():
        if key in mine:
            if not mine[key].is_met_by(fact):
                yield f"{name}::{key} is {fact}, expected {mine[key]}"
        elif expected := next((item for item in missing if item.fits(key, fact)), None):
            missing.remove(expected)
        else:
            yield f"{name}::{key} was not expected {fact}"
    for key, fact in mine.items():
        if key not in theirs:
            yield f"{name}::{key} is missing, expected {fact}"
    for item in missing:
        place = "" if item.at is None else f" at {item.at:#x}"
        yield f"{name} has no {item.name}{place}"


# --- a lean header ----------------------------------------------------------------------------


def _compare_lean(
    name: str, mine: ClassFacts, theirs: ClassFacts, classes: Mapping[str, ClassFacts]
) -> Iterator[str]:
    plain, lean = ({k: f for k, f in facts.items() if f.kind not in _FUNCTIONS and f.kind != "entry"}
                   for facts in (mine, theirs))  # fmt: skip
    yield from _compare(name, plain, lean)
    stand_ins = {f.at for k, f in theirs.items() if f.kind == "slot" and k.startswith(PLACEHOLDER)}
    functions = {k: f for k, f in mine.items() if f.kind in ("slot", "override")}
    if entries := {k: f for k, f in mine.items() if f.kind == "entry"}:
        others = {k: f for k, f in theirs.items() if f.kind == "entry"}
        for key in entries.keys() | others.keys():
            if key not in entries or key not in others:
                yield f"{name}::{key} is not in both tables"
            elif not _is_kept(name, entries[key].text, others[key].text):
                yield f"{name}::{key} is {others[key]}, expected {entries[key]}"
        pure = {fact.at for fact in entries.values() if fact.text == PURE}
        functions = {k: f for k, f in functions.items() if f.kind == "slot" and f.at in pure}
        if untold := pure - {f.at for f in functions.values()} - stand_ins - _inherited(mine, classes):
            yield f"{name}: overloaded pure functions at {sorted(untold)} can't be told apart"
    elif _has_untold_slots(mine, classes):
        yield f"{name}: overloaded virtual functions can't be told apart without its table"
    for key, fact in functions.items():
        if key in theirs:
            if theirs[key] != fact:
                yield f"{name}::{key} is {theirs[key]}, expected {fact}"
        elif fact.kind == "slot" and fact.at not in stand_ins:
            yield f"{name}::{key} is missing, expected {fact}"
    if not entries:
        overloads = {_name(key) for key, fact in mine.items() if fact.kind == "overload"}
        for key, fact in theirs.items():
            is_known = key in mine or key.startswith(PLACEHOLDER) or _name(key) in overloads
            if fact.kind in _FUNCTIONS and not is_known:
                yield f"{name}::{key} was not expected {fact}"


def _is_kept(name: str, full: str, lean: str) -> bool:
    """Whether a place of the lean table may hold this. A base's function stands there when an
    override was left out; that base is compared too."""
    if full == lean or lean.startswith(f"?{PLACEHOLDER}"):
        return True
    mine, theirs = (re.match(r"\?(\?\w|\w+@)(.*?)@@", text) for text in (full, lean))
    if mine is None or theirs is None or mine[1] != theirs[1]:
        return False
    own = "@".join(reversed(name.split("::")))
    return theirs[2] not in (own, mine[2])


def _first_new_slot(facts: ClassFacts, classes: Mapping[str, ClassFacts]) -> int:
    """Where the slots behind those of the first base with a table begin."""
    bases = [part for fact in facts.values() if fact.kind == "base" for part in fact.holds]
    tables = (classes.get(base, {}).get(TABLE) for base in bases)
    return next((4 * table.at for table in tables if table), 0)


def _inherited(facts: ClassFacts, classes: Mapping[str, ClassFacts]) -> set[int]:
    return set(range(0, _first_new_slot(facts, classes), 4))


def _has_untold_slots(facts: ClassFacts, classes: Mapping[str, ClassFacts]) -> bool:
    if TABLE not in facts:
        return False
    new = facts[TABLE].at - _first_new_slot(facts, classes) // 4
    return new != sum(fact.kind == "slot" for fact in facts.values())
