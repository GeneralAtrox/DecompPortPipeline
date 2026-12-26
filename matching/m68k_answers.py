"""What the harness's program answers, and how the runs in it are read.

One program may have no room for the runs of all candidates, and then several answer. A run is known by the
answer that it is in and its place there, so it makes no difference to a verdict where one answer ended.
"""
from __future__ import annotations

import zlib
from collections import OrderedDict
from typing import Sequence

from matching.m68k_bus import MMIO_READ, MMIO_WRITE, PRIVILEGE
from matching.m68k_cpu import CALL, OBSERVE
from matching.m68k_trace import Moment, Run
from matching.m68k_vint import VINT

_REACHED, _FIRST_EVENT = 25, 33
_UNPACKED = 2  # answers that stay as they came. More of them could take all memory, and most of it is the same
_ENDLESS, _TOO_LONG = 7, 12  # after one of these the program gives a candidate up
_NEVER_ENDS = "no end: the run took too long"
_TEXTS = {
    1: "address error: word/long access at odd address {0:#08x}",
    2: "write to read-only ROM at {0:#08x}",
    3: "access to {0:#08x}, where the console has nothing",
    4: "{0:#08x} is a device, which only gen_device_rd and gen_device_wr reach",
    5: "read of device address {0:#08x}, which has no script",
    6: "gen_call of {0:#08x}, which is no declared callee",
    7: "no end: more accesses than any routine makes",
    8: "far more events than the original has",
    9: "it crashed with exception {0:#x}",
    10: "clocks were counted without gen_native_charge",
    11: "an access of {0} bytes",
    12: "too much: the trace of one vector alone takes more than {0} words",
    14: PRIVILEGE,
    15: "a V-Int of the harness writes outside of work RAM",
}
_KINDS = {1: OBSERVE, 2: CALL, 3: MMIO_READ, 4: MMIO_WRITE, 5: VINT}
Place = tuple[int, int]  # the answer, and the word in it at which the run starts


def _changes(words: memoryview) -> dict[int, int]:
    return {word >> 8: word & 0xFF for word in words}


def _run_of(words: memoryview) -> Run:
    """What the C program's `run` wrote."""
    code, place = words[1], words[2]
    if code:
        text = _TEXTS.get(code, "it failed with code {1}")
        return Run(fault=text.format(place, code))
    moments, at = [], _FIRST_EVENT
    for _ in range(words[7]):
        kind = _KINDS[words[at]]
        if kind in (OBSERVE, CALL, VINT):
            count = words[at + 19]
            memory = _changes(words[at + 20 : at + 20 + count])
            numbers = tuple(words[at + 2 : at + 18])
            moments.append(Moment(kind, words[at + 1], numbers, words[at + 18] >> 8, memory))
            at += 20 + count
        else:
            moments.append(Moment(kind, 0, tuple(words[at + 1 : at + 4])))
            at += 4
    return Run(
        tuple(words[8:24]), words[24], words[4], words[3], words[5], words[6], moments, _changes(words[at:])
    )


class Answers:
    """All answers of one harness. The ones used last are at hand, and the others are packed."""

    def __init__(self) -> None:
        self._packed: list[bytes | None] = []
        self._at_hand: OrderedDict[int, memoryview] = OrderedDict()

    def add(self, answer: bytes) -> list[Place]:
        """The places of the runs in it."""
        number, words = len(self._packed), memoryview(answer).cast("I")
        self._packed.append(None)
        self._keep(number, words)
        places, at = [], 0
        while at < len(words):
            places.append((number, at))
            at += words[at]
        return places

    def _keep(self, number: int, words: memoryview) -> None:
        self._at_hand[number] = words
        while len(self._at_hand) > _UNPACKED:
            oldest, held = self._at_hand.popitem(last=False)
            if self._packed[oldest] is None:
                self._packed[oldest] = zlib.compress(held, 1)

    def run(self, place: Place) -> memoryview:
        number, at = place
        if number in self._at_hand:
            self._at_hand.move_to_end(number)
        else:
            self._keep(number, memoryview(zlib.decompress(self._packed[number])).cast("I"))
        words = self._at_hand[number]
        return words[at : at + words[at]]

    def given_up(self, places: Sequence[Place]) -> int:
        """Why the program would not go on with a candidate that has these runs behind it, or 0."""
        code = self.run(places[-1])[1] if places else 0
        return code if code in (_ENDLESS, _TOO_LONG) else 0


class Results:
    """The runs of one candidate, in the order of the harness's. Each is read when it is asked for."""

    def __init__(self, answers: Answers, places: Sequence[Place], count: int) -> None:
        self._answers, self._places, self._count = answers, places, count
        self._known: dict[int, Run] = {}

    def __len__(self) -> int:
        return self._count

    def __getitem__(self, number: int) -> Run:
        if not 0 <= number < self._count:
            raise IndexError(number)
        if number not in self._known:
            found = Run(fault=_NEVER_ENDS)
            if number < len(self._places):
                found = _run_of(self._answers.run(self._places[number]))
            self._known[number] = found
        return self._known[number]

    def reached(self) -> int:
        """A bit for each place that any of the runs came to. Only a probe notes them."""
        found = 0
        for place in self._places:
            found |= int.from_bytes(self._answers.run(place)[_REACHED:_FIRST_EVENT], "little")
        return found
