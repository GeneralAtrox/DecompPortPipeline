"""Why a function is still open, in one line of the wave's ledger: the first thing that the last check
said against its source. A source that does not compile, one that compiles to another symbol and one
that differs all have a ratio, and only this line tells them apart.
"""
from __future__ import annotations

import re

from core.worker.sandbox import CheckResult

LAST_CHECK = "last check: "  # what follows is no blocker: it says nothing of why a match can't be had
MAX_REASON = 240  # characters of all of it
NO_BUILD = "no build of it has a compiler on this machine"  # the check compiled nothing
_LEAST_SAID = 60  # characters that a list of absent compilers leaves to the last check
_FOLDERS = re.compile(r"(?<!\w)[A-Za-z]:[\\/](?:[^\\/:*?\"'<>|()\s]+[\\/])*|(?<![\w.])/(?:[\w.+-]+/)+")
_EXIT = re.compile(r"(?:(?P<build>[^\s:]+)(?: \(same error in [^)]*\))?: )?.*?exit code -?\w+:\s*(?P<rest>.*)")
_RATIO = re.compile(r"(?P<build>[^\s:]+)(?: \(same diff in [^)]*\))?: (?P<ratio>\d+\.\d+% match)")
# `work.cpp(2) : error C2065: ...`, `work.c:3:5: error: ...`; CodeWarrior has the text a line below
_DIAGNOSTIC = re.compile(r"\berror\b(?:\s+[A-Z]+\d+)?\s*:", re.IGNORECASE)
_BELOW = re.compile(r"#\s*Error:[\s^]*$")
_REFUSED = re.compile(
    r"(?:(?P<build>[^\s:]+)(?: \(same error in [^)]*\))?: |compile failed: )?(?P<text>"
    r"(?:FormatError: )?no symbol\b.*|not (?:accepted|compiled): .*|\S+ was not compiled, .*"
    r"|the source also defines .*|no result after .*|it (?:crashed|ran too long).*|cannot start .*)"
)


def _one_line(text: str) -> str:
    text = text.encode("ascii", "replace").decode()
    return " ".join("".join(one if one.isprintable() else " " for one in text).split())


def _plain(line: str) -> str:
    """One printable line, with the names of files but not of the folders that they were in."""
    return _one_line(_FOLDERS.sub("", line))


def clipped(text: str, limit: int = MAX_REASON) -> str:
    """One printable line of ASCII, cut to what a reason may have."""
    text = _one_line(text)
    return text if len(text) <= limit else f"{text[: limit - 3]}..."


def tool_failure(error: Exception) -> str:
    """The reason of a function whose tool failed, with whatever such an error says."""
    return clipped(_plain(f"{type(error).__name__}: {error}"))


def _of_compiler(lines: list[str]) -> str:
    """The first error of the first build that did not compile, or empty."""
    build, first = None, ""
    for at, line in enumerate(lines):
        if found := _EXIT.fullmatch(line):
            if build is not None:
                break
            build, line = found["build"] or "", found["rest"]
        elif build is None:
            continue
        elif _RATIO.fullmatch(line):
            break
        if _BELOW.match(line) and at + 1 < len(lines):
            first = lines[at + 1].lstrip("# ")
            break
        if _DIAGNOSTIC.search(line):
            first = line
            break
        first = first or line
    if build is None:
        return ""
    label = f"{build}: " if build else ""
    return f"{label}compile error: {first or 'the compiler said nothing'}"


def _of_check(check: CheckResult) -> str:
    lines = [text for line in check.detail.splitlines() if (text := _plain(line))]
    if found := _of_compiler(lines):
        return found
    for line in lines:
        if refused := _REFUSED.fullmatch(line):
            text = refused["text"]
            text = f"FormatError: {text}" if text.startswith("no symbol") else text
            return f"{refused['build']}: {text}" if refused["build"] else text
    if lines and (found := _RATIO.fullmatch(lines[0])):
        return f"{found['build']}: mismatch, {'; '.join([found['ratio'], *lines[1:2]])}"
    said = f": {lines[0]}" if lines else ""
    return f"mismatch, {check.match_ratio:.2%} match{said}" if check.match_ratio else (
        f"no match{said or ', and the check did not say why'}"
    )  # fmt: skip


def failure_summary(check: CheckResult, limit: int = MAX_REASON) -> str:
    """What the check says against a source, as one short line. The same answer gives the same line."""
    return clipped(f"{LAST_CHECK}{_of_check(check)}", limit)


def open_reason(absent: str, check: CheckResult) -> str:
    """The reason of an open function. `absent` says which compilers are missing: that is why it can't
    match here, so it stands first, and only a source that gave no object at all is told as well. Where
    nothing was compiled for want of a compiler, that is said already; a source that was refused has no
    builds either, but the refusal is news."""
    if not absent:
        return failure_summary(check)
    if check.match_ratio > 0.0 or check.detail in ("", NO_BUILD):
        return clipped(absent)
    absent = clipped(absent, MAX_REASON - _LEAST_SAID)
    return f"{absent}; {failure_summary(check, MAX_REASON - len(absent) - 2)}"


def blocker_of(reason: str) -> str:
    """What a reason says of why there can be no match. That the last source was wrong is not that."""
    return reason.partition(LAST_CHECK)[0].strip().rstrip(";")
