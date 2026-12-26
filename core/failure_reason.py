"""Why a function is still open, in one line of the wave's ledger: the first thing that the last check
said against its source. A source that does not compile, one that compiles to another symbol and one
that differs all have a ratio, and only this line tells them apart.
"""
from __future__ import annotations

import re

from core.sandbox import CheckResult

LAST_CHECK = "last check: "  # what follows is no blocker: it says nothing of why a match can't be had
MAX_REASON = 240  # characters of the summary with its mark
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


def _plain(line: str) -> str:
    """One printable line, with the names of files but not of the folders that they were in."""
    line = _FOLDERS.sub("", line.encode("ascii", "replace").decode())
    return " ".join("".join(one if one.isprintable() else " " for one in line).split())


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


def failure_summary(check: CheckResult) -> str:
    """What the check says against a source, as one short line. The same answer gives the same line."""
    text = f"{LAST_CHECK}{_of_check(check)}"
    return text if len(text) <= MAX_REASON else f"{text[: MAX_REASON - 3]}..."


def open_reason(absent: str, check: CheckResult) -> str:
    """The reason of an open function. `absent` says which compilers are missing: that is why it can't
    match here, so it stays as it is, and only a source that gave no object at all is told as well."""
    if not absent:
        return failure_summary(check)
    has_object = check.match_ratio > 0.0 or not check.detail or not check.builds
    return absent if has_object else f"{absent}; {failure_summary(check)}"


def blocker_of(reason: str) -> str:
    """What a reason says of why there can be no match. That the last source was wrong is not that."""
    return reason.partition(LAST_CHECK)[0].strip().rstrip(";")
