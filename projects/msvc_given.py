"""Whether a function may write into a variable that it was not given itself, by a pointer that it was: one that was read
from a variable, the address of a variable that has pointers in it, or anything else that may be an address. What it
finds on its own is not looked into.
"""
from __future__ import annotations

from collections.abc import Callable, Iterator
from typing import NamedTuple

import capstone

from projects.msvc_loops import Loops
from projects.msvc_names import places_given
from projects.msvc_state import State, is_frame, is_stack
from projects.msvc_uses import given_to
from projects.msvc_values import Symbol, Value

Leads = Callable[[str], bool]  # whether a variable has any pointer in it: see `msvc_types`


class Open(NamedTuple):
    """What a call is given to write by. `is_any`: something that may be an address of anything. `names`: the variables
    whose address, or what was read from which, it is given: these tell if that leads on."""

    is_any: bool = False
    names: frozenset[str] = frozenset()

    def leads_on(self, leads: Leads) -> bool:
        return self.is_any or any(map(leads, sorted(self.names)))


def all_lead(name: str) -> bool:
    return True


def open_to(flow: Loops, one: capstone.CsInsn, state: State) -> Open:
    is_any, names = False, set()
    for value, may_be in _given(flow, one, state):
        if is_frame(value):
            continue
        if value.base:
            names.add(value.base)
        elif value.terms:
            names |= {source for symbol, _ in value.terms if (source := _source(symbol))}
            is_any |= may_be
    return Open(is_any, frozenset(names))


def _source(symbol: Symbol) -> str:
    """The variable that an unknown was read from."""
    return symbol[2].base if symbol[0] == "made" and isinstance(symbol[2], Value) else ""


def _given(flow: Loops, one: capstone.CsInsn, state: State) -> Iterator[tuple[Value, bool]]:
    """(each value that a function is given, whether it may be an address there). What stands on the stack where the
    function may read it is as good as given."""
    places, top = places_given(flow.callee(one)), state.held["esp"]
    if places is None or not is_stack(top):
        yield from ((value, True) for value in given_to(flow, one, state))
        return
    first = top.const + 4 * (one.mnemonic != "call")
    own = {first + place if isinstance(place, int) else place: may_be for place, may_be in places}
    yield from ((state.held[place], may_be) for place, may_be in own.items() if place in state.held)
    for place in [*state.held] if state.is_taken else ():
        if isinstance(place, int) and place not in state.private and place not in own and place not in state.pushed:
            yield state.held[place], True
