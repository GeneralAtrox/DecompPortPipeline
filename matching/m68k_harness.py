"""Compiles candidates and runs them, many at once, for vectors that are set once.

Everything happens in one folder that the caller deletes. The program that runs there holds the
harness and the candidates only. The cartridge goes to it as data over a pipe, and on no disk.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from array import array
from dataclasses import dataclass, field
from pathlib import Path
from typing import Hashable, Iterable, Mapping, Sequence

from formats import load_object
from matching.m68k_bus import MMIO_READ, MMIO_WRITE
from matching.m68k_cpu import CALL, OBSERVE
from matching.m68k_msvc import FLAGS, STRICT, WORKERS, Toolset, link_arguments, run_compiler
from matching.m68k_runner import HEADER, RUNNER
from matching.m68k_trace import Moment, Run
from matching.m68k_vectors import JUNK_RAM, OTHER_SP, ZERO_RAM, Start
from modes.lint_text import blanked, functions, joined, views
from modes.mode_c_oracle import CandidateError, OracleError

RUN_LIMIT_S = 60.0
_HUNG = 3  # the program's exit code when one run took too long
_HEAD, _FIRST_EVENT = 6, 25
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
        if number not in self._known:
            found = Run(fault=_NEVER_ENDS)
            if number < len(self._places):
                at = self._places[number]
                found = _run_of(self._answer[at : at + self._answer[at]])
            self._known[number] = found
        return self._known[number]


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
    _input: tuple[bytes, bytes] = field(init=False, repr=False)
    _known: dict[str, Results | CandidateError] = field(default_factory=dict, repr=False)
    _objects: dict[str, Path] = field(default_factory=dict, repr=False)
    _batches: int = 0

    def __post_init__(self) -> None:
        ranges = [number for one in self.visible for number in one]
        body = _words(*ranges) + b"".join(_record(start, entry) for entry, start in self.starts)
        self._input = body, _padded(ZERO_RAM + JUNK_RAM) + _padded(self.rom)
        (self.folder / "gen_native.h").write_text(HEADER, encoding="ascii")
        (self.folder / "native_c.h").write_text('#include "gen_native.h"\n', encoding="ascii")

    def __getitem__(self, source: str) -> Results:
        """Raises CandidateError for one that does not compile."""
        if source not in self._known:
            self.load([source])
        found = self._known[source]
        if isinstance(found, CandidateError):
            raise found
        return found

    def load(self, sources: Iterable[str], *, strict: bool = True) -> None:
        """Compile and run what is not known yet, as one program. Mutants are not `strict`: they are
        made by a machine, and a warning about one says nothing."""
        new = [source for source in dict.fromkeys(sources) if source not in self._known]
        if not new:
            return
        self._batches += 1
        names = [f"v{self._batches}_{number}" for number in range(len(new))]
        for name, source in zip(names, new):
            (self.folder / f"{name}.c").write_text(self._text(source, name), encoding="utf-8", newline="\n")
        table = f"t{self._batches}"
        symbols = [self._renamed(self.symbol, name) for name in names]
        built = self._compile(names, table, symbols, strict=strict)
        whole = [(name, source) for name, source in zip(names, new) if name in built]
        for name, source in zip(names, new):
            if name not in built:
                self._known[source] = CandidateError(self._messages(name))
        if not whole:
            return
        if len(whole) < len(new):  # the table names some that do not exist, so there is no program
            table += "b"
            self._table(table, [self._renamed(self.symbol, name) for name, _ in whole])
            parts = [*FLAGS, f"{table}.c", *(f"{name}.obj" for name, _ in whole)]
            self._must(run_compiler(self.tools, self.folder, [*parts, *self._linked(table)]))
        program = f"{table}.exe"
        self._objects |= {source: self.folder / f"{name}.obj" for name, source in whole}
        self._execute(self.folder / program, [source for _, source in whole])

    @staticmethod
    def _renamed(function: str, name: str) -> str:
        return f"{function}_{name}"

    def _text(self, source: str, name: str) -> str:
        """The candidate with its notes before it, and with names of its own for its functions."""
        own = {one.name for view in views(blanked(joined(source))) for one in functions(view)}
        lines = [f"#define {key} {value}" for key, value in self.defines.items()]
        lines += [f"#define {one} {self._renamed(one, name)}" for one in sorted(own | {self.symbol})]
        return "\n".join([*lines, '#line 1 "candidate.c"', source, ""])

    def _table(self, table: str, symbols: Sequence[str]) -> None:
        lines = [f"void {symbol}(void);" for symbol in symbols]
        lines.append(f"extern void (*const variants[])(void);\nvoid (*const variants[])(void) = {{{', '.join(symbols)}}};")
        lines.append(f"extern const unsigned variant_count;\nconst unsigned variant_count = {len(symbols)};\n")
        (self.folder / f"{table}.c").write_text("\n".join(lines), encoding="ascii")

    def _compile(self, names: Sequence[str], table: str, symbols: Sequence[str], *, strict: bool) -> set[str]:
        """Which of the candidates became objects. The program is there if all did."""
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
        self._table(table, symbols)
        level = STRICT if strict else ("/w",)
        many = (f"/MP{WORKERS}",) if len(names) > WORKERS else ()
        sources = f"{table}.c", *(f"{name}.c" for name in names)
        command = [*FLAGS, *level, *many, *sources, *self._linked(table)]
        code, self._log = run_compiler(self.tools, self.folder, command)
        built = {name for name in names if (self.folder / f"{name}.obj").is_file()}
        if code and len(built) == len(names):
            raise OracleError(f"the harness does not compile: {self._log[-400:]}")
        return built

    def _linked(self, table: str) -> list[str]:
        return link_arguments(self.tools, f"{table}.exe", ["runner.obj"])

    def _messages(self, name: str) -> str:
        """The compiler's words, with the candidate's own names in them."""
        lines = [line for line in self._log.splitlines() if ": error " in line or ": warning " in line]
        text = ("\n".join(lines) or self._log).replace(f"{self.folder}\\", "")
        return re.sub(rf"_{name}\b", "", text)[:600]

    @staticmethod
    def _must(done: tuple[int, str]) -> None:
        if done[0]:
            raise OracleError(f"the harness does not build: {done[1][-600:]}")

    def _execute(self, program: Path, sources: Sequence[str]) -> None:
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
        unit = load_object(self._objects[source])
        name = self._objects[source].stem
        digest = hashlib.sha256()
        for section in unit.sections:
            if section.name.startswith((".debug", ".drectve", ".chks64", ".llvm")):
                continue
            digest.update(f"|{section.name}|{section.size}|".encode() + section.data)
            for site in unit.relocs_by_section.get(section.index, ()):
                digest.update(re.sub(rf"_{name}\b", "", repr(site)).encode())
        return digest.hexdigest()
