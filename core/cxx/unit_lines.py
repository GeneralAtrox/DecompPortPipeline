"""Line numbers of a whole unit from before one of its functions was filled in.

A body that is longer or shorter than what stood there moves all that follows it, and with that every
`__LINE__`: the names that `static_assert` makes, and the numbers that an `assert` hands over. So do
blank lines and comments elsewhere. The unit from before is therefore read with the numbers that the
same text has in the new one. Nothing else of it changes, so whatever then still differs was written
by somebody.

Compilers don't agree on how to count lines that a `\\` joins. `/E` of MSVC 6 leaves out those of a
statement, but not those of a `#define`, of a string or of a file with carriage returns, and `/c`
counts them all. GC 1.2.5 leaves out those of a `//`. So where there are any, the preprocessor whose
text is compared is asked: it puts a number for every `__LINE__`. The source that it reads is a
worker's, so an answer only counts behind a name that nobody could know, outside of every literal,
and once.
"""
from __future__ import annotations

import re
import secrets
import threading
from collections.abc import Callable, Iterable, Iterator
from difflib import SequenceMatcher
from functools import lru_cache
from itertools import accumulate
from pathlib import Path
from typing import NamedTuple

from core.headers.opened import PREPROCESS, preprocessed
from matching.multi_ver import CompileError

_SPLICE = rb"(?:\\|\?\?/)\r?\n"
_LINE_COMMENT = rb"//(?:%b|[^\n])*" % _SPLICE
_COMMENT = rb"/\*.*?(?:\*/|\Z)"
_QUOTED = rb'"(?:%b|\\.|[^"\\\n])*"|' % _SPLICE + rb"'(?:%b|\\.|[^'\\\n])*'" % _SPLICE
_TOKEN = re.compile(
    rb"(?P<blank>[\0-\x20]+)|(?P<skipped>%b|%b|%b)|(?P<sharp>#|%%:|\?\?=)|(?P<word>%b|\w+|.)"
    % (_SPLICE, _LINE_COMMENT, _COMMENT, _QUOTED),
    re.DOTALL,
)
_DIRECTIVE = re.compile(
    b"(?:%b|%b|%b|%b|[^\n])*" % (_SPLICE, _LINE_COMMENT, _COMMENT, _QUOTED), re.DOTALL
)
_IDLE = re.compile(b"|".join((_SPLICE, _LINE_COMMENT, _COMMENT, rb"[\0-\x20]+")), re.DOTALL)
_JOINED = re.compile(_SPLICE)
_KIND = re.compile(rb"(?:#|%:|\?\?=) ?(\w*)")
_GROUPS = frozenset((b"if", b"ifdef", b"ifndef", b"elif", b"else", b"endif"))
_PROBE = b" dp_line_%b_%d_ __LINE__ "  # with a word that is another one each time
_ANSWER = rb"%b|\bdp_line_%%b_(\d+)_\s+(\d+)\b" % _QUOTED  # a literal is none
_KEPT = 64  # answers of compilers, only in memory
Numbers = dict[int, int]  # of tokens, by their index


class _Text(NamedTuple):
    """The tokens of a text, a directive as one. `is_free` tells of each whether a directive may
    stand before it: in the parentheses of a macro's call none may."""

    keys: tuple[bytes, ...]
    places: tuple[int, ...]
    lines: tuple[int, ...]
    is_free: tuple[bool, ...]
    is_group: tuple[bool, ...]  # an `#if` or what belongs to one
    branches: tuple[int, ...]  # of an `#if`, which are read or skipped as a whole; 0 is in none
    is_joined: bool  # outside of a `#define`


@lru_cache(maxsize=32)
def _read(text: bytes) -> _Text:
    rows: list[tuple[bytes, int, int, bool, bool, int]] = []
    at = depth = nested = branch = 0
    line, starts_line, is_joined = 1, True, False
    while found := _TOKEN.match(text, at):
        place, whole, kind = at, found[0], found.lastgroup
        if kind == "sharp" and starts_line:
            whole = _DIRECTIVE.match(text, at)[0]
            key = _IDLE.sub(b" ", whole).strip()
            word = _KIND.match(key)[1]
            nested = max(0, nested + word.startswith(b"if") - (word == b"endif"))
            branch += word in _GROUPS
            rows.append((key, place, line, False, word in _GROUPS, branch if nested else 0))
            is_joined |= word != b"define" and bool(_JOINED.search(whole))
        elif kind in ("sharp", "word"):
            if whole in b"{}":  # what an `#if` leaves open ends here at the latest
                depth = 0
            is_free = not depth and whole != b"("
            key = _JOINED.sub(b"", whole)
            rows.append((key, place, line, is_free, False, branch if nested else 0))
            depth = max(0, depth + (whole == b"(") - (whole == b")"))
            starts_line = False
        if kind != "blank":
            is_joined |= kind != "sharp" and bool(_JOINED.search(whole))
        else:
            starts_line |= b"\n" in whole
        line += whole.count(b"\n")
        at = place + len(whole)
    columns = map(tuple, zip(*rows)) if rows else ((),) * 6
    return _Text(*columns, is_joined)


def _rows(text: _Text, start: int, end: int) -> list[tuple[bytes, ...]]:
    """The tokens between two places by the lines that they stand in."""
    rows: list[list[bytes]] = []
    for at in range(start, end):
        if at == start or text.lines[at] != text.lines[at - 1]:
            rows.append([])
        rows[-1].append(text.keys[at])
    return list(map(tuple, rows))


class _Part(NamedTuple):
    """The tokens of both texts between two places each."""

    old: range
    new: range


def _at_ends(old: _Text, new: _Text, part: _Part) -> tuple[int, int]:
    """How many tokens are the same at the start of a part, and at its end."""
    a, b = (keys[one.start : one.stop] for keys, one in zip((old.keys, new.keys), part))
    least = min(len(a), len(b))
    first = next((at for at in range(least) if a[at] != b[at]), least)
    return first, next(
        (at for at in range(least - first) if a[-1 - at] != b[-1 - at]), least - first
    )


def _between(old: _Text, new: _Text, part: _Part) -> Iterator[_Part]:
    """What lies between the lines that a part has in both texts, and those lines."""
    rows = [_rows(text, one.start, one.stop) for text, one in zip((old, new), part)]
    starts = [[*accumulate(map(len, r), initial=one.start)] for r, one in zip(rows, part)]
    done = 0, 0
    for block in SequenceMatcher(None, *rows).get_matching_blocks():
        for ends in ((block.a, block.b), (block.a + block.size, block.b + block.size)):
            yield _Part(*(range(s[low], s[high]) for s, low, high in zip(starts, done, ends)))
            done = ends


def _pairs(old: _Text, new: _Text) -> Iterator[tuple[int, int]]:
    """The tokens of the old text that stand in the new one too, in order: all but the function and
    what else was written, however the blanks and comments between them have changed."""
    whole = _Part(range(len(old.keys)), range(len(new.keys)))
    first, last = _at_ends(old, new, whole)
    middle = _Part(*(one[first : len(one) - last] for one in whole))
    ends = [_Part(*(one[:first] for one in whole)), _Part(*(one[len(one) - last :] for one in whole))]
    for part in (ends[0], *_between(old, new, middle), ends[1]):
        first, last = _at_ends(old, new, part)
        yield from zip(part.old[:first], part.new[:first])
        yield from zip(part.old[len(part.old) - last :], part.new[len(part.new) - last :])


def _moves(old: _Text, new: _Text) -> list[tuple[int, int]]:
    """The pairs at which the line of the one text may move against that of the other."""
    found, before = [], (0, 0, 0)
    for one, other in _pairs(old, new):
        if old.is_free[one] and new.is_free[other]:
            here = old.lines[one], new.lines[other], one - other
            if here != before:
                found.append((one, other))
            before = here
    return found


def _aligned(
    before: bytes, old: _Text, moves: list[tuple[int, int]], was: Numbers, now: Numbers
) -> bytes:  # fmt: skip
    """A compiler skips a `#line` in an `#if` that is false, so behind each directive of such a group
    there is another."""
    kept, last = [], 0
    groups = [at for at, is_group in enumerate(old.is_group) if is_group][::-1]
    shift: int | None = 0
    for one, other in moves:
        while groups and groups[-1] < one:
            groups.pop()
            shift = None if kept else shift
        if one in was and other in now and now[other] - was[one] != shift:
            shift = now[other] - was[one]
            kept += [before[last : old.places[one]], b"\n#line %d\n" % now[other]]
            last = old.places[one]
    return b"".join(kept) + before[last:]


_asked: dict[tuple[str, tuple[int, ...]], Numbers] = {}
_asked_lock = threading.Lock()  # the builds of a unit are asked at once


def _answers(written: bytes, word: bytes, read: _Text, wanted: tuple[int, ...]) -> Numbers | None:
    """The numbers in what the compiler wrote, or None if they can't be trusted: one that is there
    twice or out of order, or is missing where no `#if` can have skipped it."""
    written = written.replace(b"\r\r\n", b"\r\n")  # MSVC's behind a `\\` that it keeps
    hits = [hit for hit in re.finditer(_ANSWER % word, written, re.DOTALL) if hit[1]]
    numbers = {int(hit[1]): int(hit[2]) for hit in hits}
    if [int(hit[1]) for hit in hits] != [at for at in wanted if at in numbers]:
        return None
    seen = {0, *(read.branches[at] for at in numbers)}
    is_whole = seen.isdisjoint(read.branches[at] for at in wanted if at not in numbers)
    return numbers if is_whole else None


def _told(job, folder: Path, text: bytes, read: _Text, wanted: Iterable[int]) -> Numbers:
    """The numbers that the job's compiler gives the lines of some tokens. Those that it skips have
    none. `CompileError` if it does not tell them, or something else may have."""
    wanted = tuple(wanted)
    key = job.key(text), wanted
    with _asked_lock:
        numbers = _asked.get(key)
    if numbers is None:
        word = secrets.token_hex(16).encode()
        kept, last = [], 0
        for at in wanted:
            kept += [text[last : read.places[at]], _PROBE % (word, at)]
            last = read.places[at]
        for sealed in job.sealed_files:
            sealed.write(folder)
        option = PREPROCESS[Path(job.toolchain.command[-1]).name.lower()]
        written, error = preprocessed(job, b"".join(kept) + text[last:], folder, option)
        numbers = _answers(written, word, read, wanted)
        if numbers is None:
            raise CompileError(f"the numbers of its lines can't be told: {error or 'macros hide them'}")
        with _asked_lock:
            while len(_asked) >= _KEPT:
                del _asked[next(iter(_asked))]
            _asked[key] = numbers
    return numbers


def aligned(before: bytes, source: bytes, job=None, folder: Path | None = None) -> bytes:
    """The unit `before`, with a `#line` wherever its text has another number in `source`. It gives
    no file, so that `__FILE__` stays. The numbers are those of the files' lines or, with a `job`,
    as its preprocessor counts them in the `folder` of a compile."""
    if before == source:
        return before
    if (is_dos := b"\r\n" in source) != (b"\r\n" in before):  # `/E` counts by that too
        before = before.replace(b"\n", b"\r\n") if is_dos else before.replace(b"\r\n", b"\n")
    old, new = _read(before), _read(source)
    moves = _moves(old, new)
    was, now = dict(enumerate(old.lines)), dict(enumerate(new.lines))
    if moves and job is not None and (old.is_joined or new.is_joined):
        was = _told(job, folder, before, old, (one for one, _ in moves))
        now = _told(job, folder, source, new, (other for _, other in moves))
    return _aligned(before, old, moves, was, now)


def aligned_to_compile(before: bytes, source: bytes, job, folder: Path) -> bytes:
    """The same with the numbers that end up in the object. MSVC compiles with those of the file's
    lines, whatever its `/E` says; CodeWarrior counts in the same way for both."""
    is_mwcc = Path(job.toolchain.command[-1]).name.lower() in ("mwcceppc.exe", "mwccps2.exe", "mwccmips.exe")
    return aligned(before, source, *((job, folder) if is_mwcc else ()))
