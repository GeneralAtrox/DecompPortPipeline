"""Faults that reading, listing, splitting, naming and dating must not accept, in a made-up program.

A fault maps to True if it was accepted: if damaged input was read, or if something wrong was
called sure. The controls are correct inputs that have to be accepted.
"""
from __future__ import annotations

import struct
from collections import Counter
from typing import Callable

from formats.base import FormatError
from formats.ps2 import Ps2Program, overlays_in, parse_overlay, parse_program
from symbols.ps2_archive_plants import run_archives
from symbols.ps2_compilers import GCC, METROWERKS, UNKNOWN, all_makers, copies, dating, lowest_cases
from symbols.ps2_fixture import (
    A0, BASE, FUNCTIONS, NOP, S0, SLOT, SP, V0, Layout, Piece, call, container, elf, framed, imm, leaf, lw,
    main_pieces, move, overlay, switch,
)  # fmt: skip
from symbols.ps2_functions import list_functions
from symbols.ps2_library import JUMP, Known, difference
from symbols.ps2_names import AMBIGUOUS, Library, name_functions
from symbols.ps2_truth import Truth, score

Results = tuple[dict[str, bool], dict[str, bool]]
_SIZE = len(overlay(1, 21, "one")) + 64


def _refused(run: Callable[[], object]) -> bool:
    try:
        run()
    except FormatError:
        return True
    return False


def _program(layout: Layout, *files: bytes) -> Ps2Program:
    return parse_program(elf(layout.data, [(SLOT, _SIZE)] * len(files)), [parse_overlay(data) for data in files])


def _truth(layout: Layout, names: tuple[str, ...] = FUNCTIONS) -> Truth:
    return Truth({("main", layout.places[name]): layout.sizes[name] for name in names},
                 {("main", layout.places[name]): frozenset((name,)) for name in names})  # fmt: skip


def _with(name: str, body: Callable, align: int = 16) -> Layout:
    """The program with another function in the place of one."""
    pieces = [Piece(name, body, align) if piece.name == name else piece for piece in main_pieces()]
    return Layout(pieces, BASE)


def _reading() -> Results:
    one, two = overlay(1, 21, "one"), overlay(2, 31, "two")
    layout = Layout(main_pieces(), BASE)
    slots = [(SLOT, _SIZE)] * 2
    good = parse_program(elf(layout.data, slots), overlays_in(container(one, two)))

    def loaded(*files: bytes, places: list = slots, **options) -> Callable[[], object]:
        return lambda: parse_program(elf(layout.data, places, **options), [parse_overlay(data) for data in files])

    def damaged(at: int, value: int) -> bytes:
        return one[:at] + struct.pack("<I", value) + one[at + 4 :]

    table = bytearray(container(one, two))
    struct.pack_into("<I", table, 16, struct.unpack_from("<I", table, 8)[0] + 16)
    faults = {
        "an address of two overlays without a name": lambda: good.at(SLOT + 64),
        "an address that the named overlay does not have": lambda: good.at(BASE, "one"),
        "an address of an overlay that is not loaded": lambda: loaded()().at(SLOT + 64),
        "an overlay whose size the program does not expect": loaded(damaged(20, 128), two),
        "an overlay at another address": loaded(overlay(1, 21, "one", SLOT + 0x100), two),
        "an overlay whose number the program does not have": loaded(overlay(3, 21, "one")),
        "two overlays with one number": loaded(one, overlay(1, 31, "two")),
        "an overlay that ends too early": loaded(one[:-32], two),
        "an overlay with initialisers outside of it": loaded(damaged(28, SLOT + 0x9000), two),
        "a table whose entries overlap": lambda: overlays_in(bytes(table)),
        "a table that ends too early": lambda: overlays_in(container(one, two)[:-64]),
        "a program for another MIPS": loaded(one, two, flags=0x20000001),
    }
    controls = {
        "two overlays at one address, read by name": good.part("one").words(SLOT + 64, SLOT + 260)
        != good.part("two").words(SLOT + 64, SLOT + 260),
        "an address of the main program": good.at(BASE + 64).name == "main",
    }
    return {name: not _refused(run) for name, run in faults.items()}, controls


def _listing() -> Results:
    def wrong(layout: Layout, names: tuple[str, ...] = FUNCTIONS) -> bool:
        return not score(list_functions(_program(layout)), _truth(layout, names)).passed

    good = Layout(main_pieces(), BASE)
    listed = list_functions(_program(good))
    result = score(listed, _truth(good))
    sizes = dict(_truth(good).sizes)
    key = "main", good.places["other"]
    moved = {**{k: v for k, v in sizes.items() if k != key}, ("main", key[1] - 16): 160}
    beyond = _with("chooser", lambda at, va: _far_case(at, va))
    garbage = _with("after", lambda at, va: [0xFFFFFFFF, 0x4C123456, *leaf(13)[2:]])
    crossing = _with("pointed", lambda at, va: [imm(4, 0, A0, 200), NOP, *leaf(11)[2:]])
    controls = {
        "every function of the program, all sure": result.passed and result.counts["right", "sure"] == len(FUNCTIONS),
        "an extra function between two is no wrong bound": not wrong(good, tuple(n for n in FUNCTIONS if n != "after")),
    }
    faults = {
        "an end that is four bytes off": score(listed, Truth({**sizes, key: sizes[key] + 4})).passed,
        "a start that is not at the function's": score(listed, Truth(moved)).passed,
        "a list with nothing right in it": score([], Truth(sizes)).passed,
        "a case outside of the function": any(f.sure and f.start == beyond.places["chooser"]
                                              for f in list_functions(_program(beyond))),  # fmt: skip
        "data in the place of a function": any(f.sure and f.start == garbage.places["after"]
                                               for f in list_functions(_program(garbage))),  # fmt: skip
        "a branch into another function": any(f.sure and f.start == crossing.places["pointed"]
                                              for f in list_functions(_program(crossing))),  # fmt: skip
    }
    return faults, controls


def _far_case(at, va: int) -> list[int]:
    return switch(9, at["table"] + 8, va)  # its last addresses are those of the data behind the table


def _makers() -> Results:
    def made(layout: Layout, name: str) -> str:
        program = _program(layout)
        return all_makers(program, list_functions(program))["main", layout.places[name]].compiler

    good = Layout(main_pieces(), BASE)
    both = _with("other", lambda at, va: framed(31, imm(63, S0 + 1, SP, 8), move(S0, A0), call(at["long"]), NOP))
    signs = {}
    for op in (8, 9):
        layout = Layout(main_pieces(op), BASE)
        program = _program(layout)
        functions = list_functions(program)
        makers = all_makers(program, functions)
        signs[op] = dating(lowest_cases(functions, makers), copies(program, functions, makers))[0]
    controls = {
        "a function that saves with sq is Metrowerks'": made(good, "entry") == METROWERKS,
        "one between two of Metrowerks' is Metrowerks'": made(good, "chooser") == METROWERKS,
        "one that saves with sd is GCC's": made(good, "gcc") == GCC,
        "one that starts at 8 of 16 is GCC's": made(good, "gcc2") == GCC,
        "addi is from before the change": signs[8].startswith("before"),
        "addiu is from after the change": signs[9].startswith("after"),
    }
    faults = {
        "signs of both compilers in one function": made(both, "other") != UNKNOWN,
        "a function between two compilers": made(good, "pointed") != UNKNOWN,
        "a switch of GCC as a sign of Metrowerks' version": "tell the version"
        not in dating(Counter({(GCC, "addiu"): 5}), Counter())[0],
    }
    return faults, controls


class _Build:
    """A build with symbols, made from a layout at another address."""

    def __init__(self, layout: Layout, names: dict[str, str] | None = None) -> None:
        self.layout, self.names = layout, names or {}

    def functions(self) -> list[Known]:
        layout, found = self.layout, []
        at_place = {va: name for name, va in layout.places.items()}
        for name in FUNCTIONS:
            start, count = layout.places[name], layout.sizes[name] // 4
            first = (start - layout.base) // 4
            words = tuple(word & 0xFFFFFFFF for word in layout.words[first : first + count])
            linked = {4 * at: JUMP for at, word in enumerate(words) if word >> 26 == 3}
            for at, word in enumerate(words):
                if word >> 26 == 15:
                    linked.update({4 * at: "high", 4 * at + 4: "low"})
            calls = {at: frozenset((self._name(at_place[target]),)) for at in linked if linked[at] == JUMP
                     if (target := (words[at // 4] & 0x03FFFFFF) << 2) in at_place}  # fmt: skip
            found.append(Known(frozenset((self._name(name),)), start, words, linked, calls, "made up"))
        return found

    def _name(self, name: str) -> str:
        return self.names.get(name, name)


def _naming() -> Results:
    good, elsewhere = Layout(main_pieces(), BASE), Layout(main_pieces(), 0x240000)
    program = _program(good)
    functions = list_functions(program)

    def names(*builds: _Build) -> dict[str, object]:
        found = name_functions(program, functions, Library(builds))
        return {name: found["main", good.places[name]] for name in FUNCTIONS}

    build = _Build(elsewhere)
    right = names(build)
    twice = names(build, _Build(elsewhere, {"long": "another", "other": "caller"}))
    known = {name: function for function in build.functions() for name in function.names}
    long, other, chooser = (known[name] for name in ("long", "other", "chooser"))

    def differs(function: Known, at: int, word: int) -> bool:
        """Whether a changed word in the program's copy goes unseen."""
        start = good.places[min(function.names)]
        words = program.main.words(start, start + 4 * len(function.words))
        words[at] = word
        return not difference(function, tuple(words), start)

    changed = Layout([Piece("long", lambda at, va: [lw(V0, 0, A0), *leaf(3, 25)]) if p.name == "long" else p
                      for p in main_pieces()], 0x240000)  # fmt: skip
    unsupported = names(_Build(changed))
    words = program.main.words(good.places["other"], good.places["other"] + good.sizes["other"])
    calls = [at for at, word in enumerate(words) if word >> 26 == 3]
    controls = {
        "the same functions at another address": not any(
            difference(function, tuple(program.main.words(good.places[name], good.places[name] + good.sizes[name])),
                       good.places[name]) for name, function in known.items() if name != "entry"),  # fmt: skip
        "a long function gets its name": right["long"].name == "long",
        "a short one gets its name from a caller": right["small"].name == "small",
        "every name that is given is right": all(m.name in ("", name) for name, m in right.items()),
    }
    faults = {
        "another constant": differs(long, 5, long.words[5] ^ 1),
        "another register": differs(chooser, 3, chooser.words[3] ^ 1 << 16),
        "one address where the known one has two": differs(other, calls[1], words[calls[0]]),
        "a jump into the function where the known one leaves it": differs(
            other, calls[0], call(good.places["other"] + 8)),  # fmt: skip
        "one name for code that two have": twice["long"].is_named or twice["long"].how != AMBIGUOUS,
        "a name by code alone for a short function": names(_Build(elsewhere, {"other": "x"}))["small"].how == "code",
        "a name for a function that calls other code": unsupported["other"].how == "code",
    }
    return faults, controls


def run_plants() -> Results:
    faults: dict[str, bool] = {}
    controls: dict[str, bool] = {}
    for title, run in (("read", _reading), ("list", _listing), ("split", _makers), ("name", _naming), ("archive", run_archives)):
        bad, good = run()
        faults.update({f"{title}: {name}": accepted for name, accepted in bad.items()})
        controls.update({f"{title}: {name}": accepted for name, accepted in good.items()})
    return faults, controls
