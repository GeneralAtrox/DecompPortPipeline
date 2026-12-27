"""Find the compiler and the flags of an SH-2 game: compile a few known functions with everything
that is installed, in every sensible combination of flags, and compare them with the game.

A compiler is only called found when functions of five different kinds all come out exactly. Flags
that make no difference to them are reported as open, never chosen in silence.
"""
from __future__ import annotations

import itertools
import re
from collections import defaultdict
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from typing import Literal, Mapping, NamedTuple, Sequence

from arch import ArchError
from compilers.sh2_drivers import TARGETS, Sh2Compiler, Stage, full_flags, staged
from formats import BinaryImage, FormatError
from matching.multi_ver import CompileError, CompilerUnavailable
from matching.sh_function import FunctionMatch, compare_function

Status = Literal["locked", "narrowed", "blocked_missing_toolchain"]
Flags = tuple[str, ...]
MIN_CATEGORIES = 5
CATEGORIES = ("leaf_pool", "loop_branch", "switch", "divide", "multiply")
_WORKERS = 8
_MAX_RUNNERS_UP = 5
_TRIAL = "int trial(int a)\n{\n  return a + 1;\n}\n"
_NAME = re.compile(r"[A-Za-z_]\w*")


@dataclass(frozen=True)
class Axis:
    """Choices of which one applies. The first is the default, and wins where none does better."""

    name: str
    options: tuple[Flags, ...]


def _axis(name: str, *flags: str) -> Axis:
    return Axis(name, ((), *((flag,) for flag in flags)))


def _cpu(family: str) -> Axis:
    return Axis("cpu", tuple((flag,) for flag in TARGETS[family][0]))


AXES: dict[str, tuple[Axis, ...]] = {
    "shc": (
        Axis("optimize", (("-optimize=1",), ("-optimize=0",))),
        _axis("goal", "-speed", "-size"),
        _axis("macsave", "-macsave=0"),
        _axis("loop", "-loop", "-noloop"),
        _axis("inline", "-inline", "-noinline"),
        _axis("pic", "-pic=1"),
        _cpu("shc"),
    ),
    "gnu_sh": (
        Axis("optimize", (("-O2",), ("-O1",), ("-O0",), ("-Os",))),
        _axis("frame_pointer", "-fomit-frame-pointer"),
        _axis("defer_pop", "-fno-defer-pop"),
        _axis("bsr", "-mbsr"),
        _axis("space", "-mspace"),
        _axis("strength_reduce", "-fstrength-reduce", "-fno-strength-reduce"),
        _cpu("gnu_sh"),
    ),
}


@dataclass(frozen=True)
class Anchor:
    """A function of the game whose C is believed to be right. `category` is one of CATEGORIES or
    a further kind of code; only different ones add to the evidence."""

    name: str
    va: int
    category: str
    source: str

    def __post_init__(self) -> None:
        if not _NAME.fullmatch(self.name) or not _NAME.fullmatch(self.category):
            raise ValueError(f"anchor {self.name!r} of {self.category!r} is not named properly")


class Vector(NamedTuple):
    """One choice on every axis, by its number there."""

    compiler_id: str
    choice: tuple[int, ...]

    @property
    def changes(self) -> int:
        return sum(bool(i) for i in self.choice)

    def neighbour(self, other: Vector) -> bool:
        return sum(a != b for a, b in zip(self.choice, other.choice)) == 1


@dataclass
class Trial:
    vector: Vector
    flags: Flags
    matches: dict[str, FunctionMatch] = field(default_factory=dict)
    fixed: Flags | None = None

    @property
    def exact(self) -> int:
        return sum(match.exact for match in self.matches.values())

    @property
    def mean(self) -> float:
        return sum(match.score for match in self.matches.values()) / max(len(self.matches), 1)

    def rank(self) -> tuple:
        """Best first; among equals the one with the fewest flags that are not the default."""
        return (-self.exact, -round(self.mean, 6), self.vector.changes, self.vector)


@dataclass(frozen=True)
class MatrixResult:
    status: Status
    reason: str
    anchors: tuple[Anchor, ...]
    trials: tuple[Trial, ...]  # best first
    axes: Mapping[str, tuple[Axis, ...]]  # by compiler, without the flags that it refuses
    undistinguished: tuple[dict, ...] = ()
    refused_flags: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    missing_compilers: Mapping[str, str] = field(default_factory=dict)

    @property
    def best(self) -> Trial | None:
        return self.trials[0] if self.trials else None

    def as_json(self) -> dict:
        best = self.best
        rest = [trial for trial in _best_per_compiler(self.trials) if trial is not best]
        return {
            "status": self.status,
            "status_reason": self.reason,
            "anchors": [
                {"name": a.name, "va": f"0x{a.va:08x}", "category": a.category} for a in self.anchors
            ],
            "winning_profile": best and self._profile(best),
            "undistinguished_flags": list(self.undistinguished),
            "runner_up_diffs": [
                {**self._profile(trial), "differences": _shown(trial)}
                for trial in ([best] if best and best.exact < len(self.anchors) else [])
                + rest[:_MAX_RUNNERS_UP]
            ],
            "refused_flags": {name: list(flags) for name, flags in self.refused_flags.items()},
            "missing_compilers": dict(self.missing_compilers),
        }

    def _profile(self, trial: Trial) -> dict:
        family = "shc" if trial.vector.compiler_id.startswith("shc") else "gnu_sh"
        return {
            "compiler_id": trial.vector.compiler_id,
            "base_flags": list(full_flags(family, trial.flags, trial.fixed)),
            "exact_anchors": trial.exact,
            "total_anchors": len(self.anchors),
            "mean_masked_byte_score": round(trial.mean, 6),
        }


def _shown(trial: Trial) -> dict[str, list[str]]:
    return {name: list(m.differences) for name, m in trial.matches.items() if not m.exact}


def _best_per_compiler(trials: Sequence[Trial]) -> list[Trial]:
    found: dict[str, Trial] = {}
    for trial in trials:
        found.setdefault(trial.vector.compiler_id, trial)
    return list(found.values())


def _accepted_axes(stage: Stage, axes: Sequence[Axis]) -> tuple[tuple[Axis, ...], tuple[str, ...]]:
    """`axes` without the flags that this version of the compiler does not know."""
    kept, refused = [], []
    for axis in axes:
        options = []
        for option in axis.options:
            try:
                stage.compile(_TRIAL, option)
            except CompileError:
                refused += option
            else:
                options.append(option)
        # An empty CPU axis gives an empty product. Dropping it would select the driver default.
        if options or axis.name == "cpu":
            kept.append(Axis(axis.name, tuple(options)))
    return tuple(kept), tuple(refused)


def _flags_of(axes: Sequence[Axis], choice: Sequence[int]) -> Flags:
    return tuple(flag for axis, at in zip(axes, choice) for flag in axis.options[at])


def _try(
    stage: Stage, vector: Vector, flags: Flags, anchors: Sequence[Anchor], image: BinaryImage,
    symbols: Mapping[str, int], headers: Mapping[str, str],
) -> Trial:  # fmt: skip
    fixed = stage.compiler.dreamcast_flags() if image.arch == "sh4_le" else None
    trial = Trial(vector, flags, fixed=fixed)
    for anchor in anchors:
        try:
            unit = stage.compile(anchor.source, flags, headers, fixed=fixed).unit()
            match = compare_function(unit, anchor.name, image, anchor.va, symbols)
        except (CompileError, CompilerUnavailable, FormatError, ArchError) as error:
            match = FunctionMatch(False, 0.0, 0, (str(error)[-400:],))
        trial.matches[anchor.name] = replace(match, bindings=None)
    return trial


def run_matrix(
    image: BinaryImage,
    anchors: Sequence[Anchor],
    compilers: Sequence[Sh2Compiler],
    symbols: Mapping[str, int] | None = None,
    headers: Mapping[str, str] | None = None,
    *,
    axes: Mapping[str, Sequence[Axis]] = AXES,
    missing: Mapping[str, str] | None = None,
    workers: int = _WORKERS,
) -> MatrixResult:
    """Try each compiler on every anchor. For default SHC probes, skip combinations that cannot
    affect the winner, its open flags or the best profile of another compiler."""
    if len({anchor.name for anchor in anchors}) != len(anchors):
        raise ValueError("two anchors have the same name")
    if image.arch == "sh4_le":
        # The Dreamcast profile already fixes the CPU, endianness and optimization choices.
        compilers = [cc for cc in compilers if cc.family == "shc"]
        missing = {name: why for name, why in (missing or {}).items() if name.startswith("shc")}
        axes = {"shc": ()}
    own_axes: dict[str, tuple[Axis, ...]] = {}
    refused: dict[str, tuple[str, ...]] = {}
    trials: list[Trial] = []
    lanes = max(1, workers // max(len(compilers), 1))
    with ExitStack() as cleanup:
        pool = cleanup.enter_context(ThreadPoolExecutor(max_workers=max(1, workers)))
        stages = {
            compiler.compiler_id: [cleanup.enter_context(staged(compiler)) for _ in range(lanes)]
            for compiler in compilers
        }
        checks = {
            compiler.compiler_id: pool.submit(
                _accepted_axes, stages[compiler.compiler_id][0], axes[compiler.family]
            )
            for compiler in compilers
        }

        def submit(name: str, vectors: list[Vector]) -> list[Future[list[Trial]]]:
            return [
                pool.submit(_lane, stage, vectors[lane::lanes], own_axes[name], anchors,
                            image, symbols or {}, headers or {})
                for lane, stage in enumerate(stages[name]) if lane < len(vectors)
            ]

        jobs, deferred = {}, {}
        for compiler in compilers:
            name = compiler.compiler_id
            own_axes[name], refused[name] = checks[name].result()
            choices = itertools.product(*(range(len(axis.options)) for axis in own_axes[name]))
            vectors = [Vector(name, choice) for choice in choices]
            if axes is AXES and compiler.family == "shc":
                # First try the defaults and every single change, including SH-1.
                deferred[name] = [v for v in vectors if v.changes > 1]
                vectors = [v for v in vectors if v.changes <= 1]
            jobs[name] = submit(name, vectors)
        remaining = []
        for name, batch in jobs.items():
            tried = [trial for job in batch for trial in job.result()]
            trials.extend(tried)
            if later := deferred.get(name):
                best = min(tried, key=Trial.rank)
                if best.exact == len(anchors):
                    # No choice with two changes can outrank this one. Its single-axis
                    # neighbours still matter for _open_flags, including CPU ties.
                    later = [v for v in later if v.neighbour(best.vector)]
                remaining.extend(submit(name, later))
        for job in remaining:
            trials.extend(job.result())
    trials.sort(key=Trial.rank)
    status, reason = _judge(anchors, trials)
    return MatrixResult(
        status, reason, tuple(anchors), tuple(trials), own_axes,
        tuple(_open_flags(trials, own_axes)), {k: v for k, v in refused.items() if v}, missing or {},
    )  # fmt: skip


def _lane(
    stage: Stage, vectors: Sequence[Vector], axes: Sequence[Axis], anchors: Sequence[Anchor],
    image: BinaryImage, symbols: Mapping[str, int], headers: Mapping[str, str],
) -> list[Trial]:  # fmt: skip
    return [
        _try(stage, vector, _flags_of(axes, vector.choice), anchors, image, symbols, headers)
        for vector in vectors
    ]


def _judge(anchors: Sequence[Anchor], trials: Sequence[Trial]) -> tuple[Status, str]:
    if not trials or not anchors:
        return "narrowed", "no compiler was tried on any function"
    best = trials[0]
    if best.exact < len(anchors):
        return "blocked_missing_toolchain", (
            f"the best, {best.vector.compiler_id}, gives {best.exact} of {len(anchors)} functions"
        )
    winners = sorted({t.vector.compiler_id for t in trials if t.exact == len(anchors)})
    if len(winners) > 1:
        return "narrowed", f"{', '.join(winners)} all give every function"
    kinds = {anchor.category for anchor in anchors}
    if len(kinds) < MIN_CATEGORIES:
        return "narrowed", f"functions of only {len(kinds)} kinds, not {MIN_CATEGORIES}"
    return "locked", f"only {winners[0]} gives all {len(anchors)} functions"


def _open_flags(trials: Sequence[Trial], axes: Mapping[str, Sequence[Axis]]) -> list[dict]:
    """Per axis, the choices that do as well as the best one with all other flags the same."""
    if not trials:
        return []
    best = trials[0]
    level = (best.exact, round(best.mean, 6))
    same = {t.vector for t in trials if (t.exact, round(t.mean, 6)) == level}
    own, found = axes[best.vector.compiler_id], []
    ties: dict[str, list[str]] = defaultdict(list)
    for at, axis in enumerate(own):
        for number, option in enumerate(axis.options):
            choice = (*best.vector.choice[:at], number, *best.vector.choice[at + 1 :])
            if Vector(best.vector.compiler_id, choice) in same:
                ties[axis.name].append(" ".join(option) or f"<no-{axis.name.replace('_', '-')}-flag>")
        if len(ties[axis.name]) > 1:
            found.append({
                "axis": axis.name, "flags": ties[axis.name],
                "reason": f"no difference in any of {len(best.matches)} functions; add one that tells",
            })  # fmt: skip
    return found
