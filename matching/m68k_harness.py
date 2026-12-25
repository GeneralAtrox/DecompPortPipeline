"""Compiles candidates and runs them, many at once, for vectors that are set once.

Everything happens in one folder that the caller deletes. The program that runs there holds the
harness and the candidates only. The cartridge goes to it as data over a pipe, and on no disk.

A candidate and its mutants are compiled together, linked together and run together, which takes one
compiler, one linker and one program for a verdict. Between the compiler and the linker every object
is read: what needs a function of the host, or keeps a variable, is never linked and so never runs.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from array import array
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Hashable, Iterable, Mapping, Sequence

from formats import ObjectUnit, load_object
from matching.m68k_bus import MMIO_READ, MMIO_WRITE, ROM_LIMIT
from matching.m68k_cpu import CALL, OBSERVE
from matching.m68k_header import HEADER
from matching.m68k_msvc import FLAGS, STRICT, WORKERS, Toolset, run_compiler, run_linker
from matching.m68k_object import Promise, object_problems
from matching.m68k_reach import REACH
from matching.m68k_runner import RUNNER
from matching.m68k_trace import Moment, Run
from matching.m68k_vectors import JUNK_RAM, OTHER_SP, ZERO_RAM, Start
from modes.lint_text import blanked, functions, joined, views
from modes.mode_c_oracle import CandidateError, OracleError

RUN_LIMIT_S = 60.0
_HUNG = 3  # the program's exit code when one run took too long
_HEAD, _REACHED, _FIRST_EVENT = 6, 25, 33
_READERS = 8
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
}
_KINDS = {1: OBSERVE, 2: CALL, 3: MMIO_READ, 4: MMIO_WRITE}
_runner_object: dict[str, bytes] = {}  # by the compiler's stamp
_CANDIDATE, _MUTANT = "candidate.c", "mutant.c"  # what the compiler calls them in its messages
_TOLD = re.compile(rf"{re.escape(_CANDIDATE)}(?:\(\d+(?:,\d+)?\))?\s*:.*\b(?:error|warning) ")
# Mutants are made by a machine, and a warning about one says nothing. Those of the code generator
# (4700 and up) do not go by the level that `push` sets.
_NO_WARNINGS = f"#pragma warning(push, 0)\n#pragma warning(disable: {' '.join(map(str, range(4700, 4800)))})"


def _padded(data: bytes) -> bytes:
    return data + bytes(-len(data) % 4)


def _words(*numbers: int) -> bytes:
    return array("I", numbers).tobytes()


def _record(start: Start, entry: int) -> bytes:
    """One run, as `prepare` of the C program reads it."""
    parts = [
        _words(entry, int(start.fill == "junk"), start.sr, OTHER_SP, *start.registers, len(start.ram)),
        *(_words(at, len(data)) + _padded(data) for at, data in start.ram),
        _words(len(start.scripts)),
        *(_words(at, len(first), after, *first) for at, (first, after) in start.scripts.items()),
        _words(len(start.effects)),
    ]
    for target, effect in start.effects.items():
        one = _words(target, effect.clocks, len(effect.registers), len(effect.memory))
        one += b"".join(_words(*change) for change in effect.registers)
        one += b"".join(_words(at & 0xFFFF, len(data)) + _padded(data) for at, data in effect.memory)
        parts.append(_words(1 + len(one) // 4) + one)
    whole = b"".join(parts)
    return _words(1 + len(whole) // 4) + whole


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
        if kind in (OBSERVE, CALL):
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


class Results:
    """The runs of one candidate, in the order of the harness's. Each is read when it is asked for."""

    def __init__(self, answer: memoryview, places: Sequence[int], count: int) -> None:
        self._answer, self._places, self._count = answer, places, count
        self._known: dict[int, Run] = {}

    def __len__(self) -> int:
        return self._count

    def __getitem__(self, number: int) -> Run:
        if not 0 <= number < self._count:
            raise IndexError(number)
        if number not in self._known:
            found = Run(fault=_NEVER_ENDS)
            if number < len(self._places):
                at = self._places[number]
                found = _run_of(self._answer[at : at + self._answer[at]])
            self._known[number] = found
        return self._known[number]

    def reached(self) -> int:
        """A bit for each place that any of the runs came to. Only a probe notes them."""
        found = 0
        for at in self._places:
            found |= int.from_bytes(self._answer[at + _REACHED : at + _FIRST_EVENT], "little")
        return found


@dataclass
class Harness:
    """`starts` are the runs, with the entry of each. `defines` come before every candidate."""

    folder: Path
    tools: Toolset
    rom: bytes
    starts: Sequence[tuple[int, Start]]
    symbol: str
    defines: Mapping[str, int] = field(default_factory=dict)
    visible: Sequence[tuple[int, int]] = ((0, 0x10000),)  # (offset in RAM, size)
    max_events: int = 1024
    promises: Sequence[Promise] = ()  # what the candidate has to reach, and its mutants need not
    probes: Sequence[str] = ()  # copies of the candidate that note where they come to, built with it
    _input: tuple[bytes, bytes] = field(init=False, repr=False)
    _known: dict[str, Results | CandidateError] = field(default_factory=dict, repr=False)
    _units: dict[str, tuple[str, ObjectUnit]] = field(default_factory=dict, repr=False)  # name and object
    _batches: int = 0

    def __post_init__(self) -> None:
        ranges = [number for one in self.visible for number in one]
        self.rom = self.rom[:ROM_LIMIT]  # what is behind it has no place in the console's memory
        body = _words(*ranges) + b"".join(_record(start, entry) for entry, start in self.starts)
        self._input = body, _padded(ZERO_RAM + JUNK_RAM) + _padded(self.rom)
        (self.folder / "gen_native.h").write_text(HEADER, encoding="ascii")
        (self.folder / "native_c.h").write_text('#include "gen_native.h"\n', encoding="ascii")

    def __contains__(self, source: str) -> bool:
        return source in self._known

    def __getitem__(self, source: str) -> Results:
        """Raises CandidateError for one that does not compile, or whose object holds what it must not."""
        if source not in self._known:
            self.load(source)
        found = self._known[source]
        if isinstance(found, CandidateError):
            raise found
        return found

    def load(self, candidate: str | None, mutants: Iterable[str] = ()) -> None:
        """Compile, audit, link and run what is not known yet, as one program. The compiler's warnings
        refuse a candidate. If that one is refused or never ends, nothing is said of the mutants."""
        beside = (*mutants, *self.probes) if candidate is not None else mutants
        named = [(source, source == candidate) for source in dict.fromkeys([candidate, *beside]) if source is not None]
        new = [(source, is_own) for source, is_own in named if source not in self._known]
        if not new:
            return
        self._batches += 1
        names = [f"v{self._batches}_{number}" for number in range(len(new))]
        for name, (source, is_own) in zip(names, new):
            text = self._text(source, name, is_own=is_own)
            (self.folder / f"{name}.c").write_text(text, encoding="utf-8", newline="\n")
        table = f"t{self._batches}"
        self._table(table, names)
        log = self._compile([table, *names])
        self._read(dict(zip(names, (source for source, _ in new))))
        whole = []
        for name, (source, is_own) in zip(names, new):
            if problem := self._audited(name, source, log, is_own=is_own):
                self._known[source] = CandidateError(problem)
                if is_own:
                    return
            else:
                whole.append((name, source))
        if not whole:
            return
        if len(whole) < len(new):  # the table names some that must not be there
            self._table(table, [name for name, _ in whole])
            self._must(run_compiler(self.tools, self.folder, [*FLAGS, "/c", f"{table}.c"]))
        objects = [f"{name}.obj" for name in ("runner", table, *(name for name, _ in whole))]
        self._must(run_linker(self.tools, self.folder, f"{table}.exe", objects))
        self._execute(self.folder / f"{table}.exe", [source for _, source in whole], candidate)

    @staticmethod
    def _renamed(function: str, name: str) -> str:
        return f"{function}_{name}"

    def _text(self, source: str, name: str, *, is_own: bool) -> str:
        """The source with its notes before it, and with names of its own for its functions."""
        own = {one.name for view in views(blanked(joined(source))) for one in functions(view)}
        lines = [] if is_own else [_NO_WARNINGS]
        lines += [f"#define {key} {value}" for key, value in self.defines.items()]
        lines += [f"#define {one} {self._renamed(one, name)}" for one in sorted(own | {self.symbol})]
        return "\n".join([*lines, f'#line 1 "{_CANDIDATE if is_own else _MUTANT}"', source, ""])

    def _table(self, table: str, names: Sequence[str]) -> None:
        symbols = [self._renamed(self.symbol, name) for name in names]
        lines = [f"void {symbol}(void);" for symbol in symbols]
        lines.append(f"extern void (*const variants[])(void);\nvoid (*const variants[])(void) = {{{', '.join(symbols)}}};")
        lines.append(f"extern const unsigned variant_count;\nconst unsigned variant_count = {len(symbols)};\n")
        (self.folder / f"{table}.c").write_text("\n".join(lines), encoding="ascii")

    def _compile(self, names: Sequence[str]) -> str:
        """Only objects are made. One that is missing did not compile; the answer has the reasons."""
        runner = self.folder / "runner.obj"
        if not runner.is_file():
            if known := _runner_object.get(self.tools.stamp):
                runner.write_bytes(known)
            else:
                (self.folder / "dp_m68k_runner.c").write_text(RUNNER, encoding="ascii")
                self._must(run_compiler(
                    self.tools, self.folder, [*FLAGS, *STRICT, "/c", "/Forunner.obj", "dp_m68k_runner.c"]
                ))  # fmt: skip
                _runner_object[self.tools.stamp] = runner.read_bytes()
        many = (f"/MP{WORKERS}",) if len(names) > WORKERS else ()
        sources = [f"{name}.c" for name in names]
        code, log = run_compiler(self.tools, self.folder, [*FLAGS, *STRICT, *many, "/c", *sources])
        if code and all((self.folder / f"{name}.obj").is_file() for name in names):
            raise OracleError(f"the harness does not compile: {log[-400:]}")
        return log

    def _audited(self, name: str, source: str, log: str, *, is_own: bool) -> str | None:
        """Why this one must not be linked. It has not run, and will not."""
        if source not in self._units:
            return self._messages(name, log)
        promises = self.promises if is_own else ()
        known = frozenset({REACH}) if source in self.probes else frozenset()
        unit, routine = self._units[source][1], self._renamed(self.symbol, name)
        problems = object_problems(unit, routine, f"_{name}", source, promises, known)
        return "; ".join(problems) or None

    def _read(self, sources: Mapping[str, str]) -> None:
        """The objects that were made. The first look at a new file waits for the virus scanner, which
        takes many at once."""
        paths = {name: self.folder / f"{name}.obj" for name in sources}
        made = [name for name, path in paths.items() if path.is_file()]
        with ThreadPoolExecutor(_READERS) as pool:
            for name, unit in zip(made, pool.map(lambda name: load_object(paths[name]), made)):
                self._units[sources[name]] = name, unit

    def _messages(self, name: str, log: str) -> str:
        """The compiler's words on the candidate, with its own names in them."""
        text = ("\n".join(filter(_TOLD.search, log.splitlines())) or log).replace(f"{self.folder}\\", "")
        return re.sub(rf"_{name}\b", "", text)[:600]

    @staticmethod
    def _must(done: tuple[int, str]) -> None:
        if done[0]:
            raise OracleError(f"the harness does not build: {done[1][-600:]}")

    def _execute(self, program: Path, sources: Sequence[str], candidate: str | None) -> None:
        first, count = 0, len(self.starts)
        while first < len(sources):
            code, answer = self._answer(program, first)
            words = memoryview(answer).cast("I")
            places, at = [], 0
            while at < len(words):
                places.append(at)
                at += words[at]
            done, rest = divmod(len(places), count)
            if code not in (0, _HUNG) or code == 0 and (rest or first + done != len(sources)):
                raise OracleError(f"the harness ended with code {code:#x} after {len(places)} runs")
            for number in range(done + (code == _HUNG)):
                own = places[number * count : (number + 1) * count]
                self._known[sources[first + number]] = Results(words, own, count)
            first += done + (code == _HUNG)
            if code == _HUNG and sources[first - 1] == candidate:
                return  # it is wrong already, and its mutants would take as long

    def _answer(self, program: Path, first: int) -> tuple[int, bytes]:
        body, end = self._input
        size = 4 * _HEAD + len(body) + len(end)
        head = _words(len(_padded(self.rom)), len(self.starts), self.max_events, first, len(self.visible), size)
        try:
            done = subprocess.run(
                [str(program)], cwd=self.folder, input=head + body + end, capture_output=True,
                timeout=RUN_LIMIT_S, shell=False,
            )  # fmt: skip
        except subprocess.TimeoutExpired as error:
            raise OracleError(f"the harness gave no result after {RUN_LIMIT_S:g} s") from error
        return done.returncode, done.stdout

    def identity(self, source: str) -> Hashable | None:
        """The machine code of a candidate: what it is made of beside the names."""
        name, unit = self._units[source]
        digest = hashlib.sha256()
        for section in unit.sections:
            if section.name.startswith((".debug", ".drectve", ".chks64", ".llvm")):
                continue
            digest.update(f"|{section.name}|{section.size}|".encode() + section.data)
            for site in unit.relocs_by_section.get(section.index, ()):
                digest.update(re.sub(rf"_{name}\b", "", repr(site)).encode())
        return digest.hexdigest()
