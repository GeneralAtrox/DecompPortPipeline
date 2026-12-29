"""Where each function of a linked program begins and ends, without the bytes that only align."""
from __future__ import annotations

from bisect import bisect_left
from collections.abc import Collection

from arch import get_adapter
from formats.base import BinaryImage, FormatError
from formats.win64_pdata import Win64PeImage
from formats.xenon_pe import XenonImage
from symbols.function_facts import function_bounds
from symbols.function_starts import find_starts, ppc_gaps, win64_gaps


class LostFunctionsError(FormatError):
    """Functions of a program are known, and none of them lies in its code."""


def check_known(
    image: BinaryImage, sizes: dict[int, int], unsized: Collection[int] = ()
) -> None:
    """LostFunctionsError if functions are known and all would be left out: the program's sections
    were read wrongly then, or the debug information is another program's.

    Those that debug information gives a size count first, then those that it only names (`unsized`,
    or with a size of 0), then the program's own symbols. It needs no search of the code."""
    known: Collection[int] = [va for va, size in sizes.items() if size] or {*sizes, *unsized}
    known = known or _own_functions(image).keys()
    code = [section for section in image.sections if section.executable]
    if known and not any(s.va <= va < s.va + s.size for s in code for va in known):
        names = ", ".join(section.name for section in code) or "none"
        raise LostFunctionsError(
            f"none of its {len(known)} known functions lies in an executable section ({names})"
        )


def function_ranges(
    image: BinaryImage, sizes: dict[int, int], unsized: Collection[int] = ()
) -> list[tuple[int, int]]:
    """(address, size) of each function: those that the program's symbols or `sizes` from debug
    information bound, and those that are only found by the look of the code.

    `unsized` are functions of which debug information gives only the address. A label in the middle
    of a function is often one, so they bound nothing and only count for `check_known`."""
    known = _own_functions(image) | sizes
    guessed = find_starts(image)
    check_known(image, sizes, unsized)
    if isinstance(image, (XenonImage, Win64PeImage)) and image.pdata:
        # Preserve even trailing nops inside a recorded function. Debug labels may only
        # bound leaves, and a leaf must stop before the next exception header.
        ranges = [(entry.begin_va, entry.function_bytes) for entry in image.pdata if entry.function_bytes]
        starts = sorted(set(known) | guessed)
        gaps = win64_gaps(image) if isinstance(image, Win64PeImage) else ppc_gaps(image)
        for _, start, end in gaps:
            leaves = []
            covered = start
            for va in starts[bisect_left(starts, start):bisect_left(starts, end)]:
                if va >= covered or va in known:
                    leaves.append(va)
                    covered = max(covered, va + known.get(va, 0))
            for va, after in zip(leaves, [*leaves[1:], end]):
                size = min(after - va, known.get(va) or after - va)
                ranges.append((va, _unpadded(image, va, size)))
        return sorted(ranges)
    inside = _covered(known, guessed)
    bounds = function_bounds(image, sorted(set(known) | guessed - inside))
    return [(va, _unpadded(image, va, min(size, known.get(va) or size))) for va, size in bounds]


def _own_functions(image: BinaryImage) -> dict[int, int]:
    """The size of each function that the program's own symbols name."""
    return {s.va: s.size for s in image.symbols if s.is_function and s.section is not None}


def _unpadded(image: BinaryImage, va: int, size: int) -> int:
    """The size without the alignment bytes behind the function.

    A size from debug information leaves them out and a guessed one takes them in. Both builds
    have to be read the same way, or equal functions get different digests.
    """
    if image.arch.startswith("x86"):
        code = image.read_va(va, size)
        if code[-1:] in (b"\xcc", b"\x90"):
            for insn in reversed(list(get_adapter(image.arch).disasm(code))):
                if insn.offset + insn.size != size or insn.mnemonic not in ("int3", "nop"):
                    break
                size = insn.offset
    elif image.arch.startswith("ppc"):
        code = image.read_va(va, size)
        while size >= 4 and code[size - 4 : size] in (bytes(4), b"\x60\0\0\0"):
            size -= 4
    return max(size, 1)


def _covered(known: dict[int, int], guessed: set[int]) -> set[int]:
    """Guessed starts that lie inside a function whose size is known."""
    inside, end = set(), 0
    for va in sorted(set(known) | guessed):
        if va < end and va not in known:
            inside.add(va)
        end = max(end, va + known.get(va, 0))
    return inside
