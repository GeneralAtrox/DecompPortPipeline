"""In which branches of `#if` a name of an SH-2 source file is given.

Nothing here decides which branch the compiler takes. So what stands in one branch holds there and
in the branches inside it, but not in the `#else` beside it nor behind the `#endif`; unless every
branch has it, down to an `#else`.
"""
from __future__ import annotations

from typing import Collection, Iterable

# A branch by its conditions, from that of the `#if` to its own: the `#else` of `#ifdef X` is
# ("ifdef X @0", "else"). The number says how often X may have changed, so equal texts are equal.
Arm = tuple[str, ...]
Branch = frozenset[Arm]  # all the branches around some text, so none for text that is always there
Group = frozenset[Arm]  # the branches of one `#if` of which the compiler surely takes one


def is_covered(places: Collection[Branch], branch: Branch, groups: Collection[Group] = ()) -> bool:
    """Whether text in `branch` always has something with it that stands in each of `places`."""
    if any(place <= branch for place in places):
        return True
    named = frozenset().union(*places)
    usable = [group for group in groups if group <= named and not group & branch]
    return any(all(is_covered(places, branch | {arm}, usable) for arm in group) for group in usable)


def excludes(one: Branch, other: Branch) -> bool:
    """Whether the compiler can never take both: what one needs to be true, the other needs false."""
    if one == other:
        return False
    needs, others = ({arm[-1] for arm in branch} for branch in (one, other))
    denied, denies = ({c for arm in branch for c in arm[:-1]} for branch in (one, other))
    return bool(needs & denies or others & denied)


class Given:
    """Names, each with the branches where something gives it."""

    def __init__(self, names: Iterable[str] = (), groups: Collection[Group] = ()) -> None:
        self._groups = groups
        self._places: dict[str, list[Branch]] = {name: [Branch()] for name in names}

    def add(self, name: str, branch: Branch) -> None:
        self._places.setdefault(name, []).append(branch)

    def covers(self, name: str, branch: Branch) -> bool:
        return name in self._places and is_covered(self._places[name], branch, self._groups)
