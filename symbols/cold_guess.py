"""How many bytes a callee takes off the stack that is not known: a pointer, a virtual function, or an
import that no caller shows more of.

What was pushed last is for it, that is the first guess. The code behind the call tells more: `esp` has to
be at the return address where the function ends, and a clean-up takes off what is still there. The other
callees that are not known on the way are guessed at the same way, each by itself: what one takes says
nothing of another one. If that does not fit, one of them has left something for its caller.
"""
from __future__ import annotations

from collections.abc import Sequence

from symbols.cold_code import Insn, Mem
from symbols.cold_facts import SAVED
from symbols.cold_stack import Stack
from symbols.cold_ways import follow_loads


class Guess(Stack):
    """The part of `Flow` that knows what an unknown callee takes."""

    def _pops_unknown(self, later: Sequence[Insn], callee: object = None) -> int:
        """Bytes that a callee takes off which is not known. What is called in the same way takes the same.
        Another one that is not known is taken to have all that is pushed for it."""
        state, made = self.state, self._new_object(0)
        if made is not None:
            return made.start - state.sp  # what a constructor gets lies below its object
        likely = 4 * (len(state.pushes) + len({*self._reachable(), *self._left_over()}))
        if state.sp is None:
            return likely
        there = 4 * (len(state.pushes) + len(state.open) + len(state.spent))
        more, guess, is_seen, count = 0, likely, False, 1  # `more` bytes, as if this callee took nothing
        own = outer = 0  # pushed for the next callee, and up to the result of the last one
        others: list[tuple[int, int]] = []  # the same of each other callee that is not known
        loaded = {name: self._at_slot(name) for name in SAVED}  # registers that callees do not change
        kept, before, is_result = self._kept(), "", True  # `eax` has what the last callee returned
        saved = {name for name, value in state.regs.items() if value and value[0] == "E"}
        for insn in later:
            name, target = insn.name, insn.ops[0] if insn.ops else None
            if name == "ret" or name == "pop" and target in kept and before != "push":
                level = kept[target] if name == "pop" else 0
                break
            called, is_constant = follow_loads(insn, loaded), name == "pop" and before == "push"
            target = called if name == "call" else target  # `mov esi, [slot]; call esi`
            before, step = name, self._taken_by(target) if name == "call" else self._step(insn)
            if name == "call" and target not in self.helpers:
                if step is None and target == callee and is_fixed(callee):
                    count += 1
                elif step is None:
                    more -= own
                    others.append((own, outer))
                own, outer, is_result = 0, 0, True
                if step is None:
                    continue
            if step is None:
                return guess
            if step < 0 and name != "call" and target not in saved:  # else a register is kept only now
                own -= step
                outer = own if target == "eax" and is_result else outer
            elif name == "pop" and (is_constant or target != "ecx"):  # `push 5; pop esi` is no argument
                own = max(own - step, 0)
                outer = min(outer, own)
                saved.discard(target)
            elif step > 0 and target in ("esp", "ecx"):
                more += _left_by(others, step - there - more)
            elif not step and name not in ("cmp", "test"):
                is_result &= target != "eax"
                saved.discard(target)
            more -= step
            if more < 0 and not is_seen and step and (name == "call" or target in ("esp", "ecx")):
                is_seen, guess = True, _share(there + more, count)
                guess = guess if 0 < guess <= likely else 0
        else:
            level = self._level_behind()
            if level is None:
                return guess
        if is_seen and others:
            return guess
        rest = more - state.sp + level
        rest = max(rest + _left_by(others, -rest), 0)
        if is_seen and rest % (4 * count):
            return guess  # not the same for each call, so an earlier guess is wrong: the first clean-up tells more
        return min(_share(rest, count), likely)


def _left_by(others: list[tuple[int, int]], missing: int) -> int:
    """Bytes that other callees have left after all, as so many are missing. With `f(g(a), h(), b)` what
    `h` returned lies below the argument of `g`, and is for `f`. The last ones have left theirs first. Where
    that is not all of it, as in `f(g(a), h(b), k(c))`, each of several left what the one before it returned.
    It can be more than is missing: the rest is what the callee that is looked at has taken itself."""
    if missing <= 0:
        return 0
    found, index = 0, len(others)
    while found < missing and index and 0 < others[index - 1][1] < others[index - 1][0]:
        index -= 1
        found += others[index][1]
    if found == missing:
        others[index:] = [(own - outer, 0) for own, outer in others[index:]]
        return found
    for part in (1, 0):
        for index in reversed(range(len(others))):
            if others[index][part] == missing:
                others[index] = (others[index][0] - missing, 0)
                return missing
    found, index = 0, len(others)
    while found < missing and index:
        index -= 1
        found += others[index][0]
    if found < missing:
        return 0
    others[index:] = [(0, 0)] * (len(others) - index)
    return found


def is_fixed(callee: object) -> bool:
    """Whether an operand calls the same function each time: an import's thunk, or a pointer at one place."""
    return isinstance(callee, int) or isinstance(callee, Mem) and callee.base is None and callee.index is None


def _share(size: int, count: int) -> int:
    """What each of several calls through one pointer takes."""
    return size // count if size % (4 * count) == 0 else size
