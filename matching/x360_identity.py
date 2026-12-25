"""Whether a decorated name can be that of the function at an address, by what the project knows.

A decorated name says more than the code does: who may call a method, and what its parameters are.
So code that is right can still have a name that is not.
"""
from __future__ import annotations

import re

from matching.x360_binding import HASH, STATED, KnownNames, Problem
from projects.x360_reach import simple_name

NAME = "symbol_name_mismatch"
_PLACEHOLDER = re.compile(  # with a number, so that `funcAdd` is not one
    r"_*(?:sub|fn|func|function|FUN|lbl|loc|unk|nullsub|thunk|j_sub|j_fn)_?(?:0x)?(?:\d+|(?=[A-Fa-f]*\d)[0-9A-Fa-f]{6,8})"
)
_PLAIN = re.compile(r"\?(?!\?)(\w+)@((?:\w+@)*)@")
_SPECIAL = re.compile(r"\?\?(_E|_F|0|1)((?:\w+@)+)@")
_INITIALIZER = {"_E": "`dynamic initializer'", "_F": "`dynamic atexit destructor'"}
_MADE_FOR = re.compile(r"\?\?__([EF])(\w+)@((?:\w+@)*)@?")
_ANONYMOUS = "A0x"


def is_placeholder(name: str) -> bool:
    """A name that only says that nobody knows the real one."""
    return bool(STATED.search(name) or _PLACEHOLDER.fullmatch(name))


def _scopes(text: str, first: list[str]) -> list[str] | None:
    """The scopes of a decorated name from the inside out. A digit stands for a name before it."""
    names, found = list(first), []
    for part in text.split("@")[:-1]:
        if part.isdigit():
            if len(part) > 1 or int(part) >= len(names):
                return None
            part = names[int(part)]
        elif part.startswith(_ANONYMOUS):
            return None
        else:
            names.append(part)
        found.append(part)
    return found


def source_name(name: str) -> str | None:
    """`Abode::Get` of `?Get@Abode@@QAAHXZ`; None for a name that this does not read."""
    if not name.startswith("?"):
        return name
    if made := _MADE_FOR.match(name):
        scopes = _scopes(made[3], [made[2]])
        return None if scopes is None else "::".join([*reversed(scopes), made[2], _INITIALIZER["_" + made[1]]])
    if special := _SPECIAL.match(name):
        scopes = _scopes(special[2], [])
        if special[1] not in ("0", "1") or not scopes:
            return None
        return "::".join([*reversed(scopes), "~" * (special[1] == "1") + scopes[0]])
    if not (plain := _PLAIN.match(name)):
        return None
    scopes = _scopes(plain[2], [plain[1]])
    return None if scopes is None else "::".join([*reversed(scopes), plain[1]])


def _plain(name: str) -> str:
    return HASH.sub("?A0x", name)


def places_of(known: KnownNames, name: str) -> frozenset[int]:
    """Every address that the project has for a name, also where it has several, or where it only has
    the name in the source."""
    if (va := known.address(name)) is not None:
        return frozenset({va})
    if places := known.overlay.shared.get(name):
        return places
    said = source_name(name)
    return frozenset(known.labelled.get(name, ()) or known.labelled.get(said, ()) if said else ())


def name_problem(known: KnownNames, name: str, va: int) -> Problem | None:
    """Why a function that is called `name` cannot be the one at `va`."""
    said = known.names_at(va) | known.overlay.shared_at.get(va, frozenset())
    real = sorted(own for own in said if not is_placeholder(own))
    if real:
        if _plain(name) in map(_plain, real):
            return None
        return Problem(NAME, 0, f"the project has {', '.join(real)} at {va:#x}, not {name}")
    label = known.overlay.labels.get(va, "")
    if label and not is_placeholder(label):
        own = source_name(name)
        is_same = label == name or label == own
        if own is None:  # a template or an operator: at least its last name has to be there
            is_same = is_same or simple_name(name).lstrip("~") in re.findall(r"\w+", label)
        if not is_same:
            return Problem(NAME, 0, f"the project has {label} at {va:#x}, not {own or name}")
    places = {known.address(name)} - {None} or known.overlay.shared.get(name, frozenset())
    if places and va not in places:
        where = ", ".join(f"{place:#x}" for place in sorted(places))
        return Problem(NAME, 0, f"the project has {name} at {where}, not at {va:#x}")
    return None
