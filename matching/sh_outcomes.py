"""How a plant for SuperH says what a checker made of its fault, shared by all of the plants."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, replace
from typing import Iterable, Mapping

from matching.sh_fixtures import TEXT_VA, Fixture, patched
from matching.sh_verify import ShReport
from projects.sh2_lint import INTRINSICS_HEADER, lint_sources

ACTOR = b"typedef struct Actor { int x; int y; } Actor;\n"
STATE = b"enum State { OFF, ON };\n"
SOURCE = b'#include "game.h"\nint leaf(Actor *a)\n{\n  return a->x;\n}\n'


@dataclass(frozen=True)
class Outcome:
    """One variant of a fault. `missing` names what was expected and did not come."""

    variant: str
    codes: tuple[str, ...]
    missing: tuple[str, ...] = ()

    @property
    def refused(self) -> bool:
        return bool(self.codes) and not self.missing


def judged(
    variant: str, report: ShReport, *codes: str, at: int | None = None, users: Iterable[str] = ()
) -> Outcome:
    """`at` is the offset where the first of `codes` must be, `users` who must be named there."""
    missing = [code for code in codes if code not in report.codes]
    if at is not None:
        there = [i for i in report.issues if i.code == codes[0] and i.va == TEXT_VA + at]
        if not there:
            missing.append(f"{codes[0]} at {TEXT_VA + at:#x}")
        named = {name for issue in there for name in issue.functions}
        missing += [f"{codes[0]} for {name}" for name in users if name not in named]
        missing += [f"{name} is still verified" for name in users if report.function_verified(name)]
    if report.verified:
        missing.append("the file is still verified")
    return Outcome(variant, tuple(sorted(report.codes)), tuple(missing))


def changed(fixture: Fixture, changes: Mapping[int, bytes]) -> ShReport:
    """The verdict on the object with other bytes at some offsets of its code."""
    content = replace(fixture.content, code=patched(fixture.content.code, changes))
    return replace(fixture, content=content).verify()


def with_content(fixture: Fixture, **changes: object) -> ShReport:
    return replace(fixture, content=replace(fixture.content, **changes)).verify()


def lint(headers: dict[str, bytes], source: bytes = SOURCE, pin: bytes | None = None) -> set[str]:
    headers = {"game.h": ACTOR + STATE, **headers}
    pins = {} if pin is None else {INTRINSICS_HEADER: hashlib.sha256(pin).hexdigest()}
    return {finding.code for finding in lint_sources(headers, {"src/tu.c": source}, pins)}


def linted(variant: str, codes: set[str], *wanted: str) -> Outcome:
    return Outcome(variant, tuple(sorted(codes)), tuple(code for code in wanted if code not in codes))
