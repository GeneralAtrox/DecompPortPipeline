"""Programs without any header: the bytes of a console's memory from one address on.

Nothing in such a file says what it is, so whoever loads it gives the address, the byte order and
the gaps: ranges that the file fills only so that the part behind them is at the right place.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Iterable

from core.cleanroom import assert_clean_room_path
from formats.base import BinaryImage, FormatError, SectionView

_ARCHES = {"sh2_be": "big", "sh4_le": "little"}
_ADDRESS_LIMIT = 1 << 32


@dataclass(frozen=True)
class FlatSpec:
    """`gaps` are (first, end) addresses. A gap may end where the image does, or start with it."""

    base_va: int
    gaps: tuple[tuple[int, int], ...] = ()
    arch: str = "sh2_be"


def parse_range(text: str) -> tuple[int, int]:
    """`06000000-06004000`, in hexadecimal and without the end address."""
    try:
        first, end = (int(part, 16) for part in text.strip().split("-"))
    except ValueError as error:
        raise FormatError(f"not an address range: {text!r}") from error
    if not 0 <= first < end <= _ADDRESS_LIMIT:
        raise FormatError(f"address range {text!r} has no length or is no 32-bit range")
    return first, end


def parse_ranges(text: str) -> tuple[tuple[int, int], ...]:
    return tuple(parse_range(part) for part in text.split(",") if part.strip())


def segments(spec: FlatSpec, size: int) -> list[tuple[int, int]]:
    """The (first, end) addresses that the file really describes."""
    at, end, found = spec.base_va, spec.base_va + size, []
    if not size or at < 0 or end > _ADDRESS_LIMIT:
        raise FormatError(f"a flat image of {size} bytes at {at:#x} is not possible")
    for first, stop in sorted(spec.gaps):
        if not at <= first < stop <= end:
            raise FormatError(f"gap {first:#x}-{stop:#x} overlaps another or leaves the image")
        if first > at:
            found.append((at, first))
        at = stop
    if at < end:
        found.append((at, end))
    if not found:
        raise FormatError("the gaps cover the whole image")
    return found


def parse_flat_image(
    data: bytes, spec: FlatSpec, binary_id: str = "", build_id: str = ""
) -> BinaryImage:
    if spec.arch not in _ARCHES:
        raise FormatError(f"flat images are not supported for {spec.arch}")
    sections = []
    for index, (first, end) in enumerate(segments(spec, len(data)), 1):
        offset = first - spec.base_va
        if first % 2:
            raise FormatError(f"code cannot start at the odd address {first:#x}")
        sections.append(
            SectionView(
                index, f"RAM{index}", first, end - first, offset, data[offset : offset + end - first],
                executable=True, access_known=False,
            )
        )  # fmt: skip
    return BinaryImage(
        format_name=f"flat_{spec.arch}", arch=spec.arch, endianness=_ARCHES[spec.arch],
        sections=tuple(sections), build_id=build_id, binary_id=binary_id,
    )  # fmt: skip


def load_flat_image(
    path: str | os.PathLike[str],
    base_va: int,
    gaps: Iterable[tuple[int, int]] = (),
    arch: str = "sh2_be",
    build_id: str = "",
) -> BinaryImage:
    source = assert_clean_room_path(path)
    try:
        spec = FlatSpec(base_va, tuple(gaps), arch)
        return parse_flat_image(source.read_bytes(), spec, source.name, build_id)
    except FormatError as error:
        raise FormatError(f"{source}: {error}") from error
