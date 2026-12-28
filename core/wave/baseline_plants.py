"""Faults of what is remembered of a unit from before: asked for twice at once, a failure kept for
others, or the answer to another question. The compiler is a stand-in that counts."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from core.worker import expansion as worker_expansion
from matching.multi_ver import CompileError

_BEFORE = b"int a;\nint f() { return 0; }\nint b;\n"
_AFTER = b"int a;\nint f()\n{\n    return 1;\n}\nint b;\n"
_ASKERS = 8


@dataclass
class _Job:
    name: str

    def key(self, text: bytes) -> str:
        return f"{self.name} {text!r}"


@dataclass
class _Places:
    roots: list[Path] = field(default_factory=list)


@dataclass
class _Compiler:
    """Takes a moment, so that all ask before it answers, and fails the first `failures` times."""

    failures: int = 0
    runs: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def __call__(self, job, source: bytes, folder: Path, places, plain: bytes = b"") -> tuple:
        with self.lock:
            self.runs += 1
            fails = self.runs <= self.failures
        time.sleep(0.05)
        if fails:
            raise CompileError("no answer this time")
        return ((True, job.key(source).encode()), (False, repr(places.roots).encode()))


@contextmanager
def _standing_in(compiler: _Compiler) -> Iterator[None]:
    real, kept = worker_expansion._expanded, dict(worker_expansion._baselines)
    worker_expansion._expanded = compiler
    worker_expansion._baselines.clear()
    try:
        yield
    finally:
        worker_expansion._expanded = real
        worker_expansion._baselines.clear()
        worker_expansion._baselines.update(kept)


def _ask(job: _Job, before: bytes = _BEFORE, roots: tuple[str, ...] = ()) -> object:
    """The answer, or the error."""
    places = _Places([Path(root) for root in roots])
    try:
        return worker_expansion._baseline(job, before, _AFTER, Path(), places)
    except Exception as error:  # a race may raise anything
        return error


def _together(asks: list[Callable[[], object]]) -> list[object]:
    start = threading.Barrier(_ASKERS)

    def one(ask: Callable[[], object]) -> object:
        start.wait(timeout=10)
        return ask()

    with ThreadPoolExecutor(_ASKERS) as pool:
        return list(pool.map(one, asks))


def baseline_plants(folder: Path) -> tuple[dict[str, bool], dict[str, bool]]:
    faults, controls = {}, {}
    with _standing_in(compiler := _Compiler()):
        found = _together([lambda: _ask(_Job("V1"))] * _ASKERS)
        faults["one question compiled more than once"] = compiler.runs != 1
        controls["all who ask at once get the same answer"] = (
            len(set(map(repr, found))) == 1 and isinstance(found[0], tuple)
        )
        others = [
            _ask(_Job("V2")), _ask(_Job("V1"), _BEFORE + b"int c;\n"), _ask(_Job("V1"), roots=("C:/a",)),
        ]  # fmt: skip
        faults["another build, text or folder gets a known answer"] = (
            compiler.runs != 4 or len({repr(one) for one in (found[0], *others)}) != 4
        )
        controls["the first answer is still known"] = _ask(_Job("V1")) == found[0] and compiler.runs == 4
    with _standing_in(compiler := _Compiler(failures=1)):
        found = _together([lambda: _ask(_Job("V1"))] * _ASKERS)
        faults["a failure that is handed to others"] = sum(isinstance(one, Exception) for one in found) != 1
        controls["after a failure one more compile is enough"] = compiler.runs == 2
    with _standing_in(compiler := _Compiler(failures=1)):
        failed, again = _ask(_Job("V1")), _ask(_Job("V1"))
        faults["a failure that is remembered"] = isinstance(again, Exception)
        controls["a failure is told"] = isinstance(failed, CompileError)
    with _standing_in(_Compiler()):
        jobs = [_Job(f"V{number}") for number in range(5 * _ASKERS)]
        found = [one for at in range(0, len(jobs), _ASKERS)
                 for one in _together([lambda job=job: _ask(job) for job in jobs[at : at + _ASKERS]])]  # fmt: skip
        faults["more answers kept than there is room for"] = (
            len(worker_expansion._baselines) > worker_expansion._BASELINES
        )
        controls["each of many gets its own answer"] = all(
            isinstance(one, tuple) and one[0][1].startswith(f"{job.name} ".encode())
            for one, job in zip(found, jobs)
        )
    return faults, controls
