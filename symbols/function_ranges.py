"""Where each function of a linked program begins and ends, without the bytes that only align."""
from __future__ import annotations

from arch import get_adapter
from formats.base import BinaryImage, FormatError
from symbols.function_facts import function_bounds
from symbols.function_starts import find_starts


class LostFunctionsError(FormatError):
    """Debug information bounds functions of a program, and none of them lies in its code."""


def function_ranges(image: BinaryImage, sizes: dict[int, int]) -> list[tuple[int, int]]:
    """(address, size) of each function: those that the program's symbols or `sizes` from debug
    information bound, and those that are only found by the look of the code.

    LostFunctionsError if `sizes` names functions and all would be left out: the program's sections
    were read wrongly then, or the debug information is another program's."""
    known = {s.va: s.size for s in image.symbols if s.is_function and s.section is not None}
    known |= sizes
    guessed = find_starts(image)
    inside = _covered(known, guessed)
    bounds = function_bounds(image, sorted(set(known) | guessed - inside))
    if sizes and sizes.keys().isdisjoint(va for va, _ in bounds):
        code = ", ".join(s.name for s in image.sections if s.executable) or "none"
        raise LostFunctionsError(
            f"none of its {len(sizes)} known functions lies in an executable section ({code})"
        )
    return [(va, _unpadded(image, va, min(size, known.get(va) or size))) for va, size in bounds]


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
