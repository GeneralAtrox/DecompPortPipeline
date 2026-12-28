"""Static destinations of PS2 direct calls across mutually exclusive overlays.

The result identifies an executable image, not runtime residency or the
original spelling of the callee. Keep the byte verifier's verdict intact.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

from arch.mips_r5900 import jump_target
from formats.object_unit import ObjectUnit
from formats.ps2 import Ps2Program
from matching.ps2_verify import JUMP, Verdict


@dataclass(frozen=True)
class OverlayCall:
    address: int
    sites: tuple[int, ...]
    candidates: tuple[int, ...]
    owner: int | None


def executable_owners(program: Ps2Program, address: int) -> tuple[int, ...]:
    """Unknown text bounds cannot eliminate an image from consideration."""
    return tuple(sorted(
        part.number for part in program.overlays
        if address in part and (part.text is None or part.text[0] <= address < part.text[1])
    ))


def _complete(program: Ps2Program) -> bool:
    parts = sorted(program.overlays, key=lambda p: p.number)
    return len(parts) == len(program.slots) and all(
        part.number == i and (part.va, part.size) == slot
        for i, (part, slot) in enumerate(zip(parts, program.slots), 1)
    )


def overlay_calls(
    unit: ObjectUnit, program: Ps2Program, verdict: Verdict,
    verified_entries: set[tuple[int, int]],
) -> dict[str, OverlayCall]:
    """Require unique executable coverage followed by an independent entry check.

    Missing verified entries must never prune the candidate set. Require all
    uses of the external name in this function to be direct zero-addend calls.
    """
    if not verdict.accepted or verdict.part != program.main.name:
        return {}
    symbol = unit.symbol(verdict.name)
    if not symbol.is_function or symbol.size != verdict.size or symbol.section_index is None:
        return {}
    data = next(s.data for s in unit.sections if s.index == symbol.section_index)
    first, end = symbol.offset, symbol.offset + symbol.size
    relocs = unit.relocs_by_section.get(symbol.section_index, ())
    complete = _complete(program)
    results = {}
    for name, target in verdict.unproven.items():
        if target in program.main or target % 4 or unit.symbol(name).section_index is not None:
            continue
        sites = []
        for site in relocs:
            if not first <= site.offset < end or site.target_name != name:
                continue
            if site.kind != JUMP or site.addend or site.offset % 4 or site.offset + 4 > end:
                break
            pc = verdict.va + site.offset - first
            raw = struct.unpack_from("<I", data, site.offset)[0]
            word, = program.main.words(pc, pc + 4)
            if raw != 3 << 26 or word >> 26 != 3 or jump_target(word, pc) != target:
                break
            sites.append(pc)
        else:
            if not sites or len(sites) != len(set(sites)):
                continue
            candidates = executable_owners(program, target)
            owner = None
            if complete and len(candidates) == 1:
                part = program.part(str(candidates[0]))
                if (part.text and target + 4 <= min(part.text[1], part.stored_end)
                        and (part.number, target) in verified_entries):
                    owner = part.number
            results[name] = OverlayCall(target, tuple(sorted(sites)), candidates, owner)
    return results
