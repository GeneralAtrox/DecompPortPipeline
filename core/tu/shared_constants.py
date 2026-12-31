"""Cross-TU detection of recurring TU-local constants and `.CRT$XCU` dynamic initializers.

A TU-local `static`/`const` object or dynamic initializer whose bytes/shape recur across multiple
translation units is evidence of a shared header and original `#include` order, not a per-TU
definition to copy-paste into `.cpp` files.
"""
from __future__ import annotations

import re
import struct
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from formats import BinaryImage, FormatError

from .model import ProvenTu, TuDataItem

_DYNAMIC_INIT_SECTIONS = frozenset({".CRT$XCU", ".crt$xcu", ".init_array", ".ctors"})
_CONST_SECTIONS = frozenset({".rdata", ".rodata", ".data", ".sdata", ".sdata2", ".bss", ".sbss", ".sbss2"})
_DYNAMIC_INIT_NAME = re.compile(r"^(?:\?\?__E|_GLOBAL__sub_I_|__sti__)")
_TRIVIAL_4B = frozenset({
    *(struct.pack(e + "i", v) for e in ("<", ">") for v in (-2, -1, 0, 1, 2)),
    *(struct.pack(e + "f", v) for e in ("<", ">") for v in (-2.0, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0)),
})
_TRIVIAL_8B = frozenset({
    *(struct.pack(e + "q", v) for e in ("<", ">") for v in (-2, -1, 0, 1, 2)),
    *(struct.pack(e + "d", v) for e in ("<", ">") for v in (-2.0, -1.0, -0.5, 0.0, 0.5, 1.0, 2.0)),
})


@dataclass(frozen=True)
class RecurringConstant:
    """A TU-local constant or dynamic initializer recurring across `>= 2` translation units."""

    section: str
    size: int
    raw_bytes: bytes
    is_dynamic_init: bool
    tus: tuple[str, ...]
    symbols: tuple[str, ...]
    vas: tuple[int, ...]


def _is_dynamic_init(item: TuDataItem) -> bool:
    return (
        item.section in _DYNAMIC_INIT_SECTIONS
        or item.section.lower().startswith(".crt$xc")
        or bool(_DYNAMIC_INIT_NAME.match(item.name))
    )


def _norm_symbol_stem(name: str) -> str:
    """Strip MSVC/Itanium TU-local dynamic-init prefixes and trailing numeric suffixes."""
    stem = re.sub(r"^\?\?__[EF]", "", name)
    stem = re.sub(r"@.*$", "", stem)
    stem = re.sub(r"^(?:_GLOBAL__sub_I_|__sti__)", "", stem)
    return stem.lstrip("_")


def _is_trivial_bytes(raw: bytes) -> bool:
    if not raw or all(b == 0 for b in raw):
        return True
    if len(raw) == 4 and raw in _TRIVIAL_4B:
        return True
    if len(raw) == 8 and raw in _TRIVIAL_8B:
        return True
    return False


def _read_item_bytes(item: TuDataItem, image: BinaryImage) -> bytes | None:
    if item.bss or item.section in {".bss", ".sbss", ".sbss2"} or item.size <= 0:
        return b""
    try:
        raw = image.read_va(item.va, item.size)
    except (FormatError, ValueError, OSError):
        return None
    return raw if len(raw) == item.size else None


def detect_recurring_tu_constants(
    tus: Sequence[ProvenTu], image: BinaryImage, *, min_tus: int = 2
) -> tuple[RecurringConstant, ...]:
    """Find TU-local constants and `.CRT$XCU` initializers recurring across `>= min_tus` TUs.

    - Non-trivial `.rdata`/`.rodata`/`.data` objects with identical size and exact bytes across
      `>= min_tus` distinct TUs are flagged as shared-header constants.
    - `.CRT$XCU` / dynamic-initializer entries recurring across `>= min_tus` distinct TUs (matched
      by normalized symbol stem or identical initializer-section size+name pattern) are flagged
      along with any matching `.bss`/`.data` object of the same normalized stem in those TUs.
    """
    if min_tus < 2 or len(tus) < min_tus:
        return ()

    # Group 1: exact non-trivial constant bytes across distinct TUs.
    by_bytes: dict[tuple[str, int, bytes], list[tuple[str, TuDataItem]]] = defaultdict(list)
    # Group 2: dynamic initializers (.CRT$XCU / ??__E...) by normalized stem.
    by_dyn: dict[tuple[str, int], list[tuple[str, TuDataItem, bytes]]] = defaultdict(list)
    # Auxiliary lookup of static/TU-local data items by (tu_id, normalized_stem) to pair .bss with .CRT$XCU.
    tu_stems: dict[tuple[str, str], list[TuDataItem]] = defaultdict(list)

    for tu in tus:
        for item in tu.data_items:
            stem = _norm_symbol_stem(item.name)
            if item.is_static or item.readonly or item.section in _CONST_SECTIONS:
                if stem:
                    tu_stems[(tu.unit_id, stem)].append(item)
            if _is_dynamic_init(item):
                raw = _read_item_bytes(item, image) or b""
                if stem:
                    by_dyn[(stem, item.size)].append((tu.unit_id, item, raw))
                continue
            if not (item.is_static or item.readonly or item.section in {".rdata", ".rodata", ".sdata2"}):
                continue
            if item.size < 4:
                continue
            raw = _read_item_bytes(item, image)
            if raw is None or _is_trivial_bytes(raw):
                continue
            sec_kind = ".rdata" if (item.readonly or item.section in {".rdata", ".rodata", ".sdata2"}) else ".data"
            by_bytes[(sec_kind, item.size, raw)].append((tu.unit_id, item))

    found: list[RecurringConstant] = []
    seen_dyn_stems: set[str] = set()

    for (sec_kind, size, raw), entries in sorted(by_bytes.items()):
        distinct_tus = tuple(dict.fromkeys(tu_id for tu_id, _ in entries))
        if len(distinct_tus) < min_tus:
            continue
        found.append(RecurringConstant(
            section=sec_kind,
            size=size,
            raw_bytes=raw,
            is_dynamic_init=False,
            tus=distinct_tus,
            symbols=tuple(item.name for _, item in entries),
            vas=tuple(item.va for _, item in entries),
        ))

    for (stem, size), entries in sorted(by_dyn.items()):
        distinct_tus = tuple(dict.fromkeys(tu_id for tu_id, _, _ in entries))
        if len(distinct_tus) < min_tus:
            continue
        seen_dyn_stems.add(stem)
        paired_symbols = [item.name for _, item, _ in entries]
        paired_vas = [item.va for _, item, _ in entries]
        for tu_id in distinct_tus:
            for obj in tu_stems.get((tu_id, stem), ()):
                if obj.name not in paired_symbols:
                    paired_symbols.append(obj.name)
                    paired_vas.append(obj.va)
        found.append(RecurringConstant(
            section=".CRT$XCU",
            size=size,
            raw_bytes=entries[0][2],
            is_dynamic_init=True,
            tus=distinct_tus,
            symbols=tuple(paired_symbols),
            vas=tuple(paired_vas),
        ))

    return tuple(found)


def recurring_item_names(recurring: Iterable[RecurringConstant]) -> frozenset[str]:
    """Return all symbol names belonging to cross-TU recurring constants/initializers."""
    return frozenset(name for one in recurring for name in one.symbols)
