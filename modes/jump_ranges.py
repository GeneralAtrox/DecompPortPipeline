"""What is known of a function's registers at each of its instructions, for the index of a jump table.

An index has a bound where every way to the jump gives it one: a compare of that register and the
side of the branch that was taken, or a mask. A register that is written again loses what was known
of it, and where two ways meet only what holds on both is kept. A compare of another register, or of
this one on the way that did not come here, says nothing.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Hashable, Iterable
from dataclasses import dataclass, field
from heapq import heappop, heappush

Reg = Hashable
Targets = tuple[int, ...] | None
WIDTHS = (1, 2, 4, 8)
_LOW = 0xFFFFFFFF
_MERGES = 16  # after so many at one place, a span that still grows is given up


@dataclass(frozen=True)
class Span:
    """The multiples of `step`, a power of two, from `least` to `most`."""

    least: int
    most: int
    step: int = 1

    def meet(self, other: Span) -> Span:
        """What both say. Where they contradict each other the way is never taken, and either holds."""
        step = max(self.step, other.step)
        least = -(-max(self.least, other.least) // step) * step
        most = min(self.most, other.most) // step * step
        return Span(least, most, step) if least <= most else self

    def join(self, other: Span) -> Span:
        return Span(min(self.least, other.least), max(self.most, other.most), min(self.step, other.step))

    def plus(self, number: int, width: int) -> Span | None:
        """None where the sum may go round the end of a register."""
        if self.least + number < 0 or self.most + number >= 1 << 8 * width:
            return None
        step = min(self.step, number & -number) if number else self.step
        return Span(self.least + number, self.most + number, step)

    def left(self, by: int, width: int) -> Span | None:
        most = self.most << by
        return None if most >= 1 << 8 * width else Span(self.least << by, most, self.step << by)

    def right(self, by: int) -> Span:
        step = max(self.step >> by, 1)
        return Span((self.least >> by) // step * step, (self.most >> by) // step * step, step)

    def masked(self, mask: int) -> Span:
        if self.most <= mask and not mask & mask + 1:
            return self
        step = max(self.step, mask & -mask)
        return Span(0, min(self.most, mask) // step * step, step)


def whole(width: int) -> Span:
    return Span(0, (1 << 8 * width) - 1)


def number(value: int) -> Span:
    return Span(value, value, value & -value or 1 << 64)


@dataclass
class State:
    """`values` are addresses and table entries. `spans` are the numbers that the low `width` bytes of
    a register can be, by (register, width). `same` are the registers with equal low bytes, and how
    many; `lines` gives by (register, other) a factor and a number, where the low four bytes of the one
    are the other's times that factor plus that number, as a loop counts an index and its place in a
    table side by side; `signed` those whose bytes from one width to another repeat the sign.
    `compared` has, for each set of flags, the registers that were held against a number, and that
    number."""

    values: dict[Reg, Hashable] = field(default_factory=dict)
    spans: dict[tuple[Reg, int], Span] = field(default_factory=dict)
    same: dict[frozenset[Reg], int] = field(default_factory=dict)
    lines: dict[tuple[Reg, Reg], tuple[int, int]] = field(default_factory=dict)
    signed: dict[Reg, tuple[int, int]] = field(default_factory=dict)
    compared: dict[int, tuple[frozenset[tuple[Reg, int]], int]] = field(default_factory=dict)

    def copy(self) -> State:
        tables = self.values, self.spans, self.same, self.lines, self.signed, self.compared
        return State(*map(dict, tables))

    def span(self, reg: Reg, width: int) -> Span:
        """What the low `width` bytes of a register can be, with no sign."""
        known = self._known(reg, whole(4))
        for (one, other), (factor, more) in self.lines.items():
            if one == reg:
                source = self._known(other, whole(4))[4]
                least = source.least * factor + more & _LOW
                most = least + (source.most - source.least) * factor
                if most <= _LOW:
                    step = source.step * (factor & -factor)
                    line = Span(least, most, min(step, least & -least) if least else step)
                    known = self._known(reg, known[4].meet(line))
        return known[width]

    def _known(self, reg: Reg, low: Span) -> dict[int, Span]:
        """The same by width, from what is noted of this register and from `low`, its low four bytes."""
        known = {w: self.spans.get((reg, w), whole(w)) for w in WIDTHS}
        known[4] = known[4].meet(low)
        for _ in WIDTHS:
            for low in WIDTHS:
                for high in (w for w in WIDTHS if w > low):
                    if known[high].most < 1 << 8 * low:  # the bytes above are 0
                        known[low] = known[high] = known[low].meet(known[high])
                    elif self.signed.get(reg) == (low, high) and known[low].most < 1 << 8 * low - 1:
                        known[high] = known[low]
        return known

    # --- one instruction ---

    def write(self, reg: Reg, span: Span | None = None, width: int = 8) -> None:
        """Forget a register. Its low `width` bytes are then `span`."""
        for table in (self.values, self.signed):
            table.pop(reg, None)
        for w in WIDTHS:
            self.spans.pop((reg, w), None)
        for pair in [pair for pair in self.same if reg in pair]:
            del self.same[pair]
        for pair in [pair for pair in self.lines if reg in pair]:
            del self.lines[pair]
        for flags, (held, limit) in list(self.compared.items()):
            if kept := frozenset(one for one in held if one[0] != reg):
                self.compared[flags] = kept, limit
            else:
                del self.compared[flags]
        if span:
            self.spans[reg, width] = span

    def copied(self, to: Reg, source: Reg, width: int, sign_to: int = 0) -> None:
        """The low `width` bytes of `source` were put into `to`. Those above them are 0, or repeat
        the sign up to the byte `sign_to`."""
        lows = {(to, w): self.span(source, w) for w in WIDTHS if w <= width}
        equal = {other: min(w, width) for pair, w in self.same.items() for other in pair if source in pair}
        held = [
            (flags, w, limit) for flags, (regs, limit) in self.compared.items()
            for reg, w in regs if reg == source and w <= width
        ]  # fmt: skip
        self.lined(to, source, 1, 0, whole(sign_to) if sign_to else lows[to, width], 8)
        if width < 4:  # less than the bytes that a line is about
            self.lines = {pair: line for pair, line in self.lines.items() if to not in pair}
        self.spans |= lows
        if width < sign_to:
            self.signed[to] = width, sign_to
        self.same |= {frozenset((to, other)): w for other, w in (equal | {source: width}).items() if other != to}
        for flags, w, limit in held:
            regs = self.compared.get(flags, (frozenset(), 0))[0]
            self.compared[flags] = regs | {(to, w)}, limit

    def lined(self, to: Reg, source: Reg, factor: int, more: int, span: Span | None, width: int) -> None:
        """`to` is now `source` times `factor` plus `more`; its low `width` bytes are `span`."""
        found = {} if to == source else {(to, source): (factor, more & _LOW)}
        if factor == 1 and to != source:
            found[source, to] = 1, -more & _LOW
        for (one, other), (by, plus) in self.lines.items():
            if one == source and other != to:
                found[to, other] = by * factor & _LOW, plus * factor + more & _LOW
            if other == source and one != to and factor == 1:
                found[one, to] = by, plus - by * more & _LOW
        self.write(to, span, width)
        self.lines |= found

    def compare(self, flags: int, reg: Reg, width: int, limit: int) -> None:
        held = {(reg, width)}
        for pair, w in self.same.items():
            if reg in pair and w >= width:
                held |= {(other, width) for other in pair - {reg}}
        self.compared[flags] = frozenset(held), limit

    def learn(self, flags: int, how: str) -> bool:
        """What a branch shows of the registers that were compared: that they are `below` the number,
        `upto` it, `from` it on, `above` it or `equal` to it. False where they cannot be, so that
        nothing goes this way."""
        regs, limit = self.compared.get(flags, (frozenset(), 0))
        for reg, width in regs:
            top = (1 << 8 * width) - 1
            least = {"from": limit, "above": limit + 1, "equal": limit}.get(how, 0)
            most = {"below": limit - 1, "upto": limit, "equal": limit}.get(how, top)
            known = self.span(reg, width)
            if max(least, known.least) > min(most, known.most):
                return False
            self.spans[reg, width] = known.meet(Span(least, most))
        return True

    # --- where two ways meet ---

    def join(self, other: State, is_last: bool) -> bool:
        """Keep what holds in both, and say whether that is less than before."""
        before = self.copy()
        self.values = {reg: one for reg, one in self.values.items() if other.values.get(reg) == one}
        self.signed = {reg: one for reg, one in self.signed.items() if other.signed.get(reg) == one}
        self.compared = {
            flags: (held & other.compared[flags][0], limit)
            for flags, (held, limit) in self.compared.items()
            if flags in other.compared and other.compared[flags][1] == limit
        }
        self.same = {pair: min(w, other.same[pair]) for pair, w in self.same.items() if pair in other.same}
        self.lines = before.common_lines(other)
        spans = {}
        for (reg, width), span in self.spans.items():
            both = before.span(reg, width).join(other.span(reg, width))
            if both != whole(width) and (both == span or not is_last):
                spans[reg, width] = both
        self.spans = spans
        return self != before

    def common_lines(self, other: State) -> dict[tuple[Reg, Reg], tuple[int, int]]:
        """The lines that hold in both. Two registers that are plain numbers in both lie on one."""
        ours, theirs = self._numbers(), other._numbers()
        found = {}
        for x, old in ours.items():
            for y in ours.keys() & theirs.keys() if theirs.get(x, old) != old else ():
                factor, rest = divmod(theirs[y] - ours[y], theirs[x] - old)
                if y != x and factor > 0 and not rest:
                    found[y, x] = factor, ours[y] - factor * old & _LOW

        def holds(state: State, numbers: dict[Reg, int], pair: tuple[Reg, Reg], line: tuple[int, int]) -> bool:
            if state.lines.get(pair) == line:
                return True
            y, x = map(numbers.get, pair)
            return None not in (x, y) and x * line[0] + line[1] & _LOW == y

        lines = (*self.lines.items(), *other.lines.items())
        return found | {
            pair: line for pair, line in lines
            if holds(self, ours, pair, line) and holds(other, theirs, pair, line)
        }  # fmt: skip

    def _numbers(self) -> dict[Reg, int]:
        """The registers whose low four bytes are one known number."""
        return {
            reg: span.least for (reg, width), span in self.spans.items()
            if width >= 4 and span.least == span.most <= _LOW
        }  # fmt: skip


@dataclass(frozen=True)
class Step:
    """How one instruction goes on: `ways` are the places it leads to, with what is known there. An
    indirect jump, which `jumps` says it is, has its `targets`, or None where they cannot be read."""

    ways: tuple[tuple[int, State], ...] = ()
    jumps: bool = False
    targets: Targets = ()
    then: State | None = None  # what is known at the targets


# Changes the state by the instruction at a place. None: the next one follows, and nothing else.
Stepper = Callable[[int, State], Step | None]


def follow(places: Iterable[int], start: State, step: Stepper) -> dict[int, Targets]:
    """Where the indirect jumps that can be reached from the first place lead. Each is looked at
    again whenever less is known at it, until nothing changes. One that was ever unread stays so."""
    listed = tuple(places)
    order = {place: at for at, place in enumerate(listed)}
    found: dict[int, Targets] = {}
    if not listed:
        return found
    states, merges = {listed[0]: start}, Counter()
    block_of: dict[int, int] = {}  # where the walk that passed an instruction began
    waiting = [0]

    def arrive(place: int, state: State) -> None:
        if place not in order:
            return
        if place not in states:
            states[place] = state.copy()
            if place in block_of:  # a walk went over it without a stop
                heappush(waiting, order[block_of[place]])
        else:
            merges[place] += 1
            if not states[place].join(state, merges[place] > _MERGES):
                return
        heappush(waiting, order[place])

    while waiting:
        at = heappop(waiting)
        while waiting and waiting[0] == at:
            heappop(waiting)
        first, state = listed[at], states[listed[at]].copy()
        while True:
            place = listed[at]
            block_of[place] = first
            done = step(place, state)
            at += 1
            if done is None and at < len(listed) and listed[at] not in states:
                continue
            if done is None:
                done = Step(((listed[at], state),) if at < len(listed) else ())
            if done.jumps:
                old = found.get(place, ())
                known = None if old is None or done.targets is None else (*old, *done.targets)
                found[place] = None if known is None else tuple(dict.fromkeys(known))
                for target in found[place] or ():
                    arrive(target, done.then or state)
            for target, then in done.ways:
                arrive(target, then)
            break
    return found
