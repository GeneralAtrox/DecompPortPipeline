"""Faults that only show over several waves of one workspace: a build without an answer that costs the
best source, a near miss that locks the worker out, a strict wave that replaces what a loose one had,
and headers that are read again for every function."""
from __future__ import annotations

import dataclasses
import hashlib
import json
import os
from collections.abc import Callable, Sequence
from pathlib import Path
from unittest.mock import patch

from core.wave import headers as wave_headers
from core.wave.attempt_fixture import BEST, GONE, OTHER, RATIOS, STARTER, WORSE, Checks, link, wave
from core.wave.orch import Orchestrator
from core.wave.orch_attempts import AttemptLedger
from core.wave.orch_types import FunctionTask, Hooks, Prepared
from core.ram_brake import RamBrake
from core.worker.sandbox import CheckResult, SessionLimits, WorkerTurn
from core.schema import SliceRecord
from core.stamp import hash_file, hash_tree
from core.wave.check import Build, Program
from core.wave.project import FunctionSpec, wave_hooks
from core.worker.policy import SourcePolicy
from matching.multi_ver import CompileJob, Toolchain

DEFAULT = SessionLimits()
EXACT, BETTER, BROKEN = (f"int f() {{ return {n}; }}\n" for n in (7, 8, 9))  # BROKEN: no compile
ASM = "int f() { __asm nop\n return 2; }\n"
LOOSE = SourcePolicy(allow_asm=True)


def _empty(folder: Path, name: str) -> Path:
    (folder / name).mkdir()
    return folder / name


def _kept(home: Path) -> set[str]:
    """Every best source of the workspace."""
    return {path.read_text("utf-8") for path in AttemptLedger(home).folder.glob("*.cpp")}


def half_plants(folder: Path) -> tuple[Checks, Checks]:
    """Two builds, of which the second gives no answer for a while."""
    faults, controls = {}, {}
    now = {STARTER: (0.5, 0.5), BEST: (0.75, 0.75), WORSE: (0.6, 0.6)}
    home = _empty(folder, "best")
    first = wave(home, [BEST], now, keys="a")
    wave(home, [OTHER], {**now, BEST: (0.75, GONE), OTHER: (0.6, 0.6)}, keys="a")
    faults["a build without an answer costs the best source"] = _kept(home) != {BEST}
    after = wave(home, ratios={**now, BEST: (1.0, 1.0)}, keys="a")
    controls["it was the best source"] = first.entry.match_ratio == 0.75
    controls["the wave after it goes on from there"] = after.is_free_match

    home = _empty(folder, "closer")
    wave(home, [BEST], now, keys="a")
    wave(home, [OTHER], {**now, BEST: (0.75, GONE), OTHER: (0.8, 0.8)}, keys="a")
    controls["a source that is closer than it ever was replaces it"] = _kept(home) == {OTHER}

    for name, asked in (("a worker", [WORSE, BEST]), ("the starter", [BEST])):
        home, bad = _empty(folder, name), WORSE if len(asked) > 1 else STARTER
        wave(home, asked, {**now, bad: (0.75, GONE)}, keys="a")
        after = wave(home, [bad], {**now, bad: (1.0, 1.0)}, keys="a")
        faults[f"{name}'s source is a failure without a second build"] = not after.entry.is_match
        tried = {one for record in AttemptLedger(home).history("f") for one in record.tried_sha256s}
        faults[f"{name}'s is in the log as one"] = hashlib.sha256(bad.encode()).hexdigest() in tried

    for name, ratio, is_kept in (("refuted", (0.75, GONE), False), ("open", (1.0, GONE), True)):
        home = _empty(folder, name)
        won = wave(home, [EXACT], {**now, EXACT: (1.0, 1.0)})
        then = wave(home, ratios={**now, EXACT: ratio}, headers="new")
        controls[f"a match is {name} by {ratio}"] = won.entry.outcome == "MATCHED_6C" and (
            then.kept.is_match == is_kept and (then.entry.outcome == "RETRY") == is_kept
        )
    return faults, controls


def near_plants(folder: Path) -> tuple[Checks, Checks]:
    """With the settings that a wave has if nobody says otherwise."""
    faults, controls = {}, {}

    def two(name: str, ratio: float, script: Sequence[str], **options: object):
        """A wave that leaves BEST with this ratio and a full record, and one more."""
        home = _empty(folder, name)
        ratios = {STARTER: 0.3, BEST: ratio, BETTER: ratio + 0.02, EXACT: 1.0}
        known = {"limits": DEFAULT, "same_cfg": True, "keys": "a"}
        first = wave(home, [BEST], ratios, **known)
        return first, wave(home, script, ratios, **known | options)

    first, after = two("track", 0.93, [EXACT])
    faults["6D had the source, and the worker is passed over again"] = not after.entry.is_match
    controls["6D had it"] = first.in_6d == [BEST] and first.entry.outcome == "UNMATCHED"
    _, after = two("track error", 0.93, [BROKEN, EXACT])
    faults["the same after an error in the first turn"] = not after.entry.is_match
    for number, (name, new) in enumerate({
        "headers": {"headers": "new"}, "compilers": {"keys": "b"}, "rules": {"policy": LOOSE},
    }.items()):  # fmt: skip
        _, after = two(f"new {number}", 0.93, [EXACT], **new)
        controls[f"with new {name} 6D is first again"] = after.in_6d == [BEST] and not after.told

    for name, turn in (("an error", BROKEN), ("a gain", BETTER)):
        first, after = two(name, 0.88, [turn, EXACT])
        faults[f"a session that begins with a near miss ends at {name}"] = not after.entry.is_match
        controls[f"{name} was its first turn of two"] = after.entry.attempts == 2
    controls["a session that gets to a near miss ends there"] = first.entry.attempts == 1
    _, after = two("then", 0.88, [BETTER, BROKEN, EXACT])
    controls["a gain and then a stall go on to 6D"] = (
        after.entry.attempts == 2 and after.in_6d == [BETTER]
    )
    _, after = two("never", 0.88, [BROKEN, BROKEN, EXACT])
    controls["two stalls are still the end"] = after.entry.attempts == 2 and after.in_6d == [BEST]
    return faults, controls


def policy_plants(folder: Path) -> tuple[Checks, Checks]:
    ratios = {**RATIOS, ASM: 0.9}
    home = _empty(folder, "both")
    wave(home, [ASM], ratios, policy=LOOSE)
    strict = wave(home, [OTHER], {**ratios, OTHER: 0.5})
    again = wave(home, [WORSE], {**ratios, OTHER: 0.5})
    last = wave(home, ratios={**ratios, ASM: 1.0}, policy=LOOSE)
    faults = {
        "a strict wave compiles what only the loose one allowed": ASM in strict.compiled,
        "a strict wave replaces the loose one's source": not last.is_free_match,
    }
    controls = {"the strict wave goes on from its own": again.found[0] == OTHER}

    home = _empty(folder, "from strict")
    wave(home, [BEST], ratios)
    loose = wave(home, [ASM], {**ratios, ASM: 0.95}, policy=LOOSE)
    controls["a loose wave begins with the strict one's"] = loose.found[0] == BEST
    controls["and the strict one's stays"] = _kept(home) == {BEST, ASM}
    home = _empty(folder, "from loose")
    wave(home, [BEST], ratios, policy=LOOSE)
    controls["a strict wave takes a loose one's that it would allow"] = (
        wave(home, ratios={**ratios, BEST: 1.0}).is_free_match
    )
    return faults, controls


def refuted_plants(folder: Path) -> tuple[Checks, Checks]:
    """The function was open at BEST, then matched, and new headers undid the match."""
    after = {}
    for left in (0.0, 0.95):
        home = _empty(folder, str(left))
        ratios = {**RATIOS, BEST: 0.88, EXACT: 1.0}
        wave(home, [BEST], ratios)
        won = wave(home, [EXACT], ratios)
        after[left] = wave(home, [WORSE], {**ratios, EXACT: left}, headers="new")
    faults = {
        "a match that is worth nothing now hides the best source": after[0.0].found[0] != BEST,
        "the wave ends below it": after[0.0].entry.match_ratio < 0.88,
    }
    controls = {
        "it had matched": won.entry.outcome == "MATCHED_6C",
        "the match is gone": not after[0.0].kept.is_match,
        "one that is still closer is gone on from": after[0.95].found[0] == EXACT,
    }
    return faults, controls


def link_plants(folder: Path) -> tuple[Checks, Checks]:
    """A link in the place of `state` itself, and of the log."""

    def files(place: Path) -> dict[str, bytes]:
        """What is the attempts' own there: the wave's ledger is another matter."""
        found = [*place.glob("attempts*"), *place.glob("best/*")]
        return {path.name: path.read_bytes() for path in found if path.is_file()}

    faults, controls = {}, {}
    closer = {**RATIOS, OTHER: 0.95}
    home, outside = _empty(folder, "state"), folder / "outside"
    wave(home, [BEST])
    (home / "state").rename(outside)
    link(home / "state", outside)
    before = files(outside)
    after = wave(home, [OTHER], closer)
    faults["`state` is a link, and is read through"] = BEST in after.compiled
    faults["`state` is a link, and is written through"] = files(outside) != before
    controls["there was something to read"] = len(before) >= 2
    controls["the wave runs all the same"] = after.entry.match_ratio == 0.95

    home, outside = _empty(folder, "log"), _empty(folder, "logs")
    wave(home, [BEST])
    log = AttemptLedger(home).log
    log.unlink()
    link(log, outside)
    after = wave(home, [OTHER], closer)
    faults["the log is a link, and a source that it can't name is written"] = _kept(home) != {BEST}
    faults["the log is a link, and something is written there"] = any(outside.iterdir())
    controls["that wave runs too"] = after.entry.match_ratio == 0.95

    real = _empty(folder, "real")
    link(folder / "alias", real)
    wave(folder / "alias", [BEST])
    controls["a workspace that is itself behind a link is none of this"] = (
        wave(folder / "alias", ratios={BEST: 1.0}).is_free_match and _kept(real) == {BEST}
    )
    return faults, controls


class HeaderBench:
    """Open functions that are compiled against one live folder of headers, with the real hooks but for
    the compiler. `digests` counts how often a whole folder was read since the last wave began."""

    def __init__(self, home: Path, functions: int, headers: int) -> None:
        home.mkdir()
        self.home, self.headers, self.digests = home, home / "include", 0
        for number in range(headers):
            path = self.headers / f"d{number % 50}" / f"h{number}.h"
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"enum {{ N{number} = 1 }};\n" + "// text\n" * 300, encoding="utf-8")
        self.header, compiler = self.headers / "d0" / "h0.h", home / "cl.exe"
        compiler.write_bytes(b"never started")
        roots = ((self.headers, hash_tree(self.headers)),)
        self.specs = {}
        for name in (f"f{number}" for number in range(functions)):
            target = SliceRecord("V1", "game", "x86_32", name, 0x1000, 1, ".text", "ww==")
            job = CompileJob(Toolchain((compiler,)), ("/c",), roots[0][1], target)
            self.specs[name] = FunctionSpec(
                FunctionTask(name, header_wave_id="old"),
                (Build(job, Program(home / "game", "pe_coff", {}, "V1"), 0x1000, 1),),
                STARTER, "", "", "x86_32", "msvc6.5", header_roots=roots,
            )  # fmt: skip
        self.hooks = wave_hooks(self.specs)

    def wave(self, turn: Callable[[str], None] | None = None, writes: str = WORSE) -> dict[str, list[str]]:
        """What was compiled for each function. `turn` is what a worker does beside writing."""
        compiled: dict[str, list[str]] = {name: [] for name in self.specs}
        self.digests, digest_of = 0, wave_headers.digest_of

        def check(task: FunctionTask, source: bytes) -> CheckResult:
            compiled[task.fn_id].append(source.decode())
            return CheckResult({BEST: 0.9, STARTER: 0.3}.get(source.decode(), 0.1))

        def worker(task: FunctionTask, request) -> WorkerTurn:
            request.sandbox.write_work(BEST if request.attempt == 2 else writes)
            turn(task.fn_id)
            return WorkerTurn(1)

        def counted(path: Path) -> str:
            self.digests += path == self.headers
            return digest_of(path)

        hooks: Hooks = dataclasses.replace(
            self.hooks, check=check, worker=worker if turn else None, subtier_6d=None, doctor=None,
            prepare=lambda task: Prepared(STARTER, "", "", "pass\n"),
        )  # fmt: skip
        with patch.object(wave_headers, "digest_of", counted):
            orchestrator = Orchestrator(hooks, self.home, ram_brake=RamBrake(sampler=lambda: 10.0))
            orchestrator.run_wave([spec.task for spec in self.specs.values()], skip_calibrate=True)
        return compiled

    def edit(self, *, is_hidden: bool) -> None:
        """A header with another number in it; if hidden, of the same length and time."""
        before = self.header.stat()
        self.header.write_bytes(self.header.read_bytes().replace(b"= 1 ", b"= 2 "))
        if is_hidden:
            os.utime(self.header, ns=(before.st_atime_ns, before.st_mtime_ns))

    def failures(self) -> int:
        """How many functions have a failure noted that would be believed."""
        lines = AttemptLedger(self.home).log.read_text("ascii").splitlines()
        rows = [json.loads(line) for line in lines]
        return len({row["fn_id"] for row in rows if row["check_scope"] and row["tried_sha256s"]})


def header_plants(folder: Path) -> tuple[Checks, Checks]:
    faults, controls = {}, {}
    counts = {}
    for functions in (3, 9):
        bench = HeaderBench(folder / f"n{functions}", functions, 20)
        first, starts = bench.wave(lambda name: None), bench.digests
        again, goes_on = bench.wave(lambda name: None), bench.digests
        bench.wave()
        counts[functions] = starts, goes_on, bench.digests
        controls[f"{functions}: each failure is noted"] = bench.failures() == functions
        controls[f"{functions}: and believed"] = all(WORSE in one for one in first.values()) and not any(
            WORSE in one for one in again.values()
        )
        controls[f"{functions}: the headers are read at the start and the end"] = starts >= 2
    faults["more functions read the headers more often"] = counts[3] != counts[9]
    faults["a wave reads them more than twice"] = max(counts[9]) > 2

    for is_hidden in (False, True):
        name = f"a {'hidden' if is_hidden else 'plain'} edit"
        bench = HeaderBench(folder / f"during {is_hidden}", 3, 20)

        def turn(fn_id: str) -> None:
            if fn_id == "f1":
                bench.edit(is_hidden=is_hidden)

        before = hash_file(bench.header)
        bench.wave(turn)
        faults[f"{name} during the wave leaves failures that are believed"] = bench.failures() > 0
        controls[f"{name}: it was one"] = hash_file(bench.header) != before
        controls[f"{name}: the best sources stay"] = len(_paths(bench.home)) == 3

        bench = HeaderBench(folder / f"between {is_hidden}", 3, 20)
        bench.wave(lambda name: None)
        bench.edit(is_hidden=is_hidden)
        again = bench.wave(lambda name: None)
        faults[f"{name} between two waves, and old failures count"] = not all(
            WORSE in one for one in again.values()
        )
    return faults, controls


def _paths(home: Path) -> list[Path]:
    return list(AttemptLedger(home).folder.glob("*.cpp"))


WAVE_GROUPS: dict[str, Callable[[Path], tuple[Checks, Checks]]] = {
    "best half": half_plants, "best near": near_plants, "best policy": policy_plants,
    "best refuted": refuted_plants, "best link": link_plants, "best headers": header_plants,
}  # fmt: skip
