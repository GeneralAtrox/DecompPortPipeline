"""The basic blocks of a function, from what each of its instructions does next."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence


@dataclass(frozen=True)
class Step:
    """One instruction. `targets` are where it may jump to; `falls` whether the next one can follow."""

    at: int
    targets: tuple[int, ...] = ()
    falls: bool = True


def blocks_of(steps: Sequence[Step]) -> dict[int, int]:
    """The block of each instruction, named by the block's first one. What cannot be reached from the
    start is left out: padding, and handlers that no jump leads to."""
    if not steps:
        return {}
    after = {step.at: following.at for step, following in zip(steps, steps[1:])}
    by_place = {step.at: step for step in steps}
    leaders = {steps[0].at}
    for step in steps:
        leaders |= {target for target in step.targets if target in by_place}
        if (step.targets or not step.falls) and step.at in after:
            leaders.add(after[step.at])
    reached, pending = set(), [steps[0].at]
    while pending:
        at = pending.pop()
        if at in reached or at not in by_place:
            continue
        reached.add(at)
        pending += by_place[at].targets
        if by_place[at].falls and at in after:
            pending.append(after[at])
    found, leader = {}, steps[0].at
    for step in steps:
        leader = step.at if step.at in leaders else leader
        if step.at in reached:
            found[step.at] = leader
    return found
