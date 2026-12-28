"""A proving wave before the real Mode A judge, in rounds.

`judge_mode_a` accepts a wave or refuses it as a whole. Whatever it refuses is taken out with its
reason, and the rest is judged again, until a wave is accepted or nothing is left. So a function
counts as Mode A only if it stood in a wave that the judge accepted, link and all.
"""
from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path, PurePosixPath

from core.worker.sandbox_exec import SandboxExec
from core.schema import FastVerifyResult
from formats import FormatError, load_binary
from modes.mode_a.linked import LinkedWave, Matched, ModeAVerdict, Runner, judge_mode_a
from projects.holdout import definition

_MOST_ROUNDS = 6


@dataclass(frozen=True)
class Claim:
    """One function that matched in its object: the file it stands in, and a verdict per build."""

    symbol: str
    path: str
    objects: Mapping[str, FastVerifyResult]

    @property
    def unit(self) -> str:
        """As the judge names it in its reasons."""
        name = PurePosixPath(self.path.replace("\\", "/").casefold()).with_suffix("").as_posix()
        return name.removeprefix("src/")


@dataclass(frozen=True)
class WaveOutcome:
    """`refused` gives the judge's reason for each function that it did not accept."""

    accepted: tuple[Claim, ...]
    refused: Mapping[str, str]
    rounds: tuple[ModeAVerdict, ...] = field(repr=False, default=())


type Texts = Mapping[str, str]
type MakeWave = Callable[[Sequence[Claim]], LinkedWave]


def execute(
    command: Sequence[str | Path], folder: Path, timeout_s: float
) -> tuple[int, str]:  # fmt: skip
    """(exit code, output). Nothing of Python's or git's own is written beside the inputs."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "GIT_OPTIONAL_LOCKS": "0"}
    try:
        done = SandboxExec.run(
            [str(word) for word in command], cwd=folder, env=env,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_s,
        )  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as error:
        return -1, str(error)
    return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace").strip()


def without_bodies(source: str, symbols: Iterable[str]) -> str:
    """The source as it was before these functions were written, for the lint: what a wave is
    judged for is then the whole of each function, and not nothing."""
    for symbol in symbols:
        if (found := definition(source, symbol)) is not None:
            # Cut as text: a body may hold preprocessor lines, which `with_edits` will not touch.
            start, end, empty = found.edit(found.body_at, found.end_at, "{\n}")
            source = source[:start] + empty + source[end:]
    return source


def claimed(claims: Sequence[Claim], versions: Sequence[str]) -> Matched:
    return {v: frozenset(c.symbol for c in claims if v in c.objects) for v in versions}


def objects_of(claims: Sequence[Claim]) -> dict[tuple[str, str], FastVerifyResult]:
    return {(build, c.symbol): report for c in claims for build, report in c.objects.items()}


def same_functions(
    original, places: Mapping[str, tuple[int, int]], path: Path
) -> frozenset[str]:  # fmt: skip
    """The functions, of {name: (address, size)}, whose bytes are the same in a linked program."""
    if not path.is_file():
        return frozenset()
    linked, same = load_binary(path), set()
    for name, (va, size) in places.items():
        try:
            if linked.read_va(va, size) == original.read_va(va, size):
                same.add(name)
        except FormatError:
            continue
    return frozenset(same)


def mutated(data: bytes, code: bytes) -> bytes:
    """An object file with one bit of one function's first byte changed."""
    at = data.find(code)
    if at < 0 or not code:
        raise ValueError("the object does not hold this code")
    return data[:at] + bytes([data[at] ^ 1]) + data[at + 1 :]


def _line(source: str, offset_text: str) -> int:
    return source.count("\n", 0, source.index(offset_text)) + 1 if offset_text in source else 0


def _of_ban(claims: Sequence[Claim], source: str, line: int) -> list[Claim]:
    """The functions that a banned line stands in; all of the file if it is outside of them."""
    found = []
    for claim in claims:
        if (body := definition(source, claim.symbol)) is not None:
            text = body.span(body.first, body.end_at)
            start = _line(source, text)
            if start and start <= line <= start + text.count("\n"):
                found.append(claim)
    return found or list(claims)


def blamed(verdict: ModeAVerdict, claims: Sequence[Claim], texts: Texts) -> dict[str, str]:
    """{function: reason} for the reasons that name a function, a unit or a line."""
    found: dict[str, str] = {}
    for path, report in verdict.lint.items():
        mine = [claim for claim in claims if claim.path == path]
        for ban in report.bans:
            for claim in _of_ban(mine, texts[path], ban.line):
                found.setdefault(claim.symbol, f"{path}:{ban.line}: {ban.rule}: {ban.text}")
    banned = {path for path, report in verdict.lint.items() if report.bans}
    for reason in verdict.reasons:
        for claim in claims:
            at_file = reason.startswith(f"{claim.path}: ")
            at_unit = re.search(rf": {re.escape(claim.unit)} is (?:not )?linked", reason)
            if claim.path not in banned and (at_file or at_unit) or f": {claim.symbol} " in reason:
                found.setdefault(claim.symbol, reason)
    return found


def judge_in_rounds(
    claims: Sequence[Claim], texts: Texts, make: MakeWave, matched_after: Callable[[], Matched],
    run: Runner, isolate: Callable[[Sequence[Claim]], Mapping[str, str]],
    items_after: Callable[[Sequence[Claim]], Matched] | None = None,
) -> WaveOutcome:  # fmt: skip
    """`isolate` finds which units a failed link is owed to: {function: reason}. `items_after` is
    what matches now in the objects of the claims' units, see `LinkedWave.items_before`."""
    left, refused, rounds = list(claims), {}, []
    while left and len(rounds) < _MOST_ROUNDS:
        items = partial(items_after, tuple(left)) if items_after is not None else None
        verdict = judge_mode_a(make(left), matched_after, run=run, items_after=items)
        rounds.append(verdict)
        if verdict.accepted:
            return WaveOutcome(tuple(left), refused, tuple(rounds))
        out = blamed(verdict, left, texts) or (isolate(left) if verdict.linked else {})
        if not out:
            break
        refused |= out
        left = [claim for claim in left if claim.symbol not in out]
    last = "; ".join(rounds[-1].reasons[:3]) if rounds else ""
    return WaveOutcome((), refused | {claim.symbol: last for claim in left}, tuple(rounds))
