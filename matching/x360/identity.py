"""Whether a decorated name can be that of the function at an address, by what the project knows.

A decorated name says more than the code does: who may call a method, and what its parameters are.
So code that is right can still have a name that is not.
"""
from __future__ import annotations

from formats.xenon_names import is_placeholder
from matching.x360.binding import HASH, KnownNames, Problem
from matching.x360.names import decorated_name, is_same_function

NAME = "symbol_name_mismatch"


def _plain(name: str) -> str:
    return HASH.sub("?A0x", name)


def places_of(known: KnownNames, name: str) -> frozenset[int]:
    """Every address that the project has for a name, also where it has several, or where it only has
    the name in the source."""
    if (va := known.address(name)) is not None:
        return frozenset({va})
    if places := known.overlay.shared.get(name):
        return places
    if places := known.labelled.get(name):
        return frozenset(places)
    # What a template is called does not say which of its functions this is.
    said = decorated_name(name)
    return frozenset(() if said is None or said.is_template else known.labelled.get(said, ()))


def name_problem(known: KnownNames, name: str, va: int) -> Problem | None:
    """Why a function that is called `name` cannot be the one at `va`."""
    said = known.names_at(va) | known.overlay.shared_at.get(va, frozenset())
    real = sorted(own for own in said if not is_placeholder(own))
    if real:
        if _plain(name) in map(_plain, real):
            return None
        return Problem(NAME, 0, f"the project has {', '.join(real)} at {va:#x}, not {name}")
    label = known.overlay.labels.get(va, "")
    if label and not is_placeholder(label) and not is_same_function(name, label):
        own = decorated_name(name)
        return Problem(NAME, 0, f"the project has {label} at {va:#x}, not {own.text if own else name}")
    places = {known.address(name)} - {None} or known.overlay.shared.get(name, frozenset())
    if places and va not in places:
        where = ", ".join(f"{place:#x}" for place in sorted(places))
        return Problem(NAME, 0, f"the project has {name} at {where}, not at {va:#x}")
    return None
