"""What stream 4 compares: the facts of each program, and which programs of two builds belong
together. A pair of large programs takes seconds, so several processes share the work."""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence

from arch import ArchError
from core.onboard.onboard import Binary
from core.process_share import share
from formats.base import BinaryImage, FormatError
from symbols.cross_build import BuildAlignment, align_builds
from symbols.function_facts import ProgramFacts, gather
from symbols.function_ranges import function_ranges

_LARGE = 20_000  # functions in all pairs, below which it is done before a process has started
_LARGE_BYTES = 4 << 20  # the same for the programs that facts are read from

Pair = tuple[ProgramFacts, ProgramFacts]
Subject = tuple[BinaryImage, dict[int, int], "Mapping[int, int] | None"]


def facts_of(
    image: BinaryImage, sizes: dict[int, int], registers: Mapping[int, int] | None
) -> ProgramFacts | str:
    """What each function refers to, or why that cannot be read."""
    try:
        return gather(image, function_ranges(image, sizes), registers=registers)
    except (FormatError, ArchError) as error:
        return str(error)


def gather_all(subjects: Sequence[Subject]) -> Iterator[ProgramFacts | str]:
    size = sum(section.size for image, _, _ in subjects for section in image.sections)
    return share(facts_of, subjects, is_long=size >= _LARGE_BYTES)


def align_pairs(pairs: Sequence[Pair]) -> Iterator[BuildAlignment]:
    count = sum(len(left.functions) + len(right.functions) for left, right in pairs)
    return share(align_builds, pairs, is_long=count >= _LARGE)


def counterparts(target: Binary, siblings: list[Binary], rivals: list[Binary]) -> list[Binary]:
    """The programs of another build that may hold the same code as `target`, one of `siblings`.

    The one with its name, whose case Windows does not keep. Without one, a build of a single
    program is compared with all. Of several programs only the main one can be the other build's
    main one under another name, and a library only a library that no sibling is called like.
    """
    name = target.spec.name.casefold()
    if same := [b for b in rivals if b.spec.name.casefold() == name]:
        return same
    if len(siblings) == 1:
        return rivals
    taken = {b.spec.name.casefold() for b in siblings}
    return [
        b for b in rivals
        if b.primary == target.primary and b.spec.name.casefold() not in taken
    ]  # fmt: skip
