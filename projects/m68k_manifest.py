"""What a Mega Drive project's manifest says of its C routines, held against a routine's spec.

The kit makes the hooks from the manifest alone. So a length or a budget there that is not the one the
routine was judged with would put code in the game that nobody has checked.
"""
from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from typing import Any, Mapping

from core.codec import SchemaError, load_json_file, require
from matching.m68k_cpu import ADDRESS
from matching.m68k_spec import FIELD_CLOCKS, FIRST_CODE, RETURN_CLOCKS, M68kRoutineSpec

_NOTES = ("BYTES", "CYCLES", "CYCLES_MIN", "CYCLES_MAX", "DEFER_VINT", "DEVICE")
_NOTE = re.compile(rf"(\w+?)_({'|'.join(sorted(_NOTES, key=len, reverse=True))})")


@dataclass(frozen=True)
class Row:
    """One routine of the manifest. `notes` are its defines, without its name before them."""

    symbol: str
    address: int
    notes: Mapping[str, int]

    @property
    def end(self) -> int:
        return self.address + self.notes.get("BYTES", 0)

    def problems(self) -> list[str]:
        notes, found = self.notes, []
        size = notes.get("BYTES", 0)
        if self.address < FIRST_CODE or self.address & 1:
            found.append(f"{self.address:#x} is no address of code")
        if size < 2 or size & 1:
            found.append(f"BYTES {size} is not a routine's length")
        ranged = "CYCLES_MIN" in notes and "CYCLES_MAX" in notes
        if ranged == ("CYCLES" in notes) or ("CYCLES_MIN" in notes) != ("CYCLES_MAX" in notes):
            return [*found, "it needs either CYCLES, or CYCLES_MIN and CYCLES_MAX"]
        clocks = [notes["CYCLES_MIN"], notes["CYCLES_MAX"]] if ranged else [notes["CYCLES"]]
        if any(one & 1 or not RETURN_CLOCKS <= one <= FIELD_CLOCKS for one in clocks):
            found.append(f"cycles {clocks} are odd or outside of {RETURN_CLOCKS}..{FIELD_CLOCKS}")
        if ranged and clocks[0] >= clocks[1]:
            found.append("CYCLES_MIN is not below CYCLES_MAX")
        return found


def _number(value: Any, what: str) -> int:
    if isinstance(value, str) and re.fullmatch(r"0[xX][0-9a-fA-F]+|\d+", value):
        return int(value, 0)
    require(isinstance(value, int) and not isinstance(value, bool), f"{what} is no number")
    return value


def read_rows(document: Any) -> list[Row]:
    """Raises SchemaError for a file that is no manifest."""
    require(isinstance(document, dict) and isinstance(document.get("functions"), dict), "the manifest has no functions")
    defines = document.get("defines", {})
    require(isinstance(defines, dict), "the manifest's defines are no table")
    addresses: dict[str, int] = {}
    for key, symbol in document["functions"].items():
        require(isinstance(symbol, str), f"{key} has no name")
        require(symbol not in addresses, f"{symbol} is the name of two addresses")
        addresses[symbol] = _number(key, "an address")
    notes: dict[str, dict[str, int]] = {symbol: {} for symbol in addresses}
    for key, value in defines.items():
        owner = max((name for name in addresses if key.startswith(f"{name}_")), key=len, default=None)
        if owner is None:
            require(not _NOTE.fullmatch(key), f"{key} belongs to no function")
            continue
        note = key[len(owner) + 1 :]
        require(note in _NOTES, f"{key} is no note that the kit knows")
        notes[owner][note] = _number(value, key)
    return [Row(symbol, address, notes[symbol]) for symbol, address in addresses.items()]


def check_manifest(
    path: str | os.PathLike[str], rom: bytes, spec: M68kRoutineSpec
) -> tuple[list[tuple[str, int, int]], list[str]]:
    """The other routines, as `verify_m68k_routine` wants them, and what is wrong in the manifest."""
    document = load_json_file(path)
    rows = read_rows(document)
    problems = [f"{row.symbol}: {text}" for row in rows for text in row.problems()]
    wanted = document.get("sha256")
    require(isinstance(wanted, str), "the manifest does not say which cartridge it is for (sha256)")
    if wanted.lower() != hashlib.sha256(rom).hexdigest():
        problems.append("the manifest is for another cartridge")
    own = next((row for row in rows if row.symbol == spec.symbol), None)
    if own is None:
        raise SchemaError(f"the manifest has no function {spec.symbol}")
    if own.address & ADDRESS != spec.span_va:
        problems.append(f"{spec.symbol} is at {own.address:#x} in the manifest, and at {spec.span_va:#x} in the spec")
    ours = {key.removeprefix(f"{spec.symbol}_"): value for key, value in spec.defines.items()}
    for name in _NOTES:
        if own.notes.get(name, 0) != ours.get(name, 0):
            shown = own.notes.get(name, "not given")
            problems.append(f"{spec.symbol}_{name} is {shown} in the manifest, and {ours.get(name, 'not given')} in the spec")
    return [(row.symbol, row.address, row.end) for row in rows if row is not own], problems
