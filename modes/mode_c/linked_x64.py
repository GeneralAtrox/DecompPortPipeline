"""The code of an x86-64 object that nobody linked, as it reads once it lies in an image."""
from __future__ import annotations

import re
from collections.abc import Sequence

from core.schema import RelocSite
from modes.mode_c.jump_tables import Read

_POOL_STEP = 0x100000


def _put(data: bytearray, at: int, size: int, value: int) -> None:
    data[at : at + size] = (value & (1 << 8 * size) - 1).to_bytes(size, "little")


def linked_x64(code: bytes, va: int, relocs: Sequence[RelocSite]) -> tuple[bytes, Read]:
    """The code of a COFF object's function as it reads once it lies at `va` in an image at 0, and
    what is then in memory: the function itself, and the constants that belong to it."""
    pools: list[tuple[int, bytearray]] = []

    def patched(data: bytes, base: int, sites: Sequence[RelocSite]) -> bytearray:
        made = bytearray(data)
        pools.append((base, made))
        for site in sites:
            if (place := target_of(site)) is None:
                continue
            kind, field = site.kind.removeprefix("IMAGE_REL_AMD64_"), base + site.offset
            if kind == "ADDR64":
                _put(made, site.offset, 8, place)
            elif kind in ("ADDR32", "ADDR32NB"):
                _put(made, site.offset, 4, place)
            elif found := re.fullmatch(r"REL32(?:_([1-5]))?", kind):
                _put(made, site.offset, 4, place - field - 4 - int(found[1] or 0))
        return made

    def target_of(site: RelocSite) -> int | None:
        if site.target_name == "__ImageBase":
            return site.addend
        if site.target_kind == "self":
            return va + site.addend
        if site.target_kind in ("const", "data") and (data := site.target_const_bytes) is not None:
            base = va + _POOL_STEP * len(pools)
            patched(data, base, site.target_relocs)
            return base + site.addend
        return None

    text = bytes(patched(code, va, relocs))

    def read(place: int, size: int) -> bytes | None:
        for base, data in pools:
            if base <= place and place + size <= base + len(data):
                return bytes(data[place - base : place - base + size])
        return None

    return text, read
