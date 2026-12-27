"""Small Xenon switches with direct addresses or unsigned byte and halfword offsets."""
from __future__ import annotations

import struct

from matching.x360_code_map import CODE, TABLE, CodeMap, map_code

BASE = 0x82010000
CASES = (BASE + 0x50, BASE + 0x54, BASE + 0x58)
BRANCHES = {"bgt": 0x41810058, "bge": 0x40800058, "ble": 0x4081000C, "blt": 0x4180000C}
WIDTHS = {1: "lbzx", 2: "lhzx", 4: "lwzx"}
_NOP, _BLR = 0x60000000, 0x4E800020


def switch(width: int, branch: str, fault: str = "") -> CodeMap:
    compare = 0x28030000 | (2 if branch in ("ble", "bgt") else 3)
    guard = BRANCHES[branch]
    if fault == "no compare":
        compare = _NOP
    if fault == "different CR":
        guard ^= 1 << 18
    if fault == "wrong edge":
        guard ^= 8 << 21
    if fault == "excessive count":
        compare |= 0xFFFF
    words = [compare, guard]
    if branch in ("ble", "blt"):
        # The default arm destroys r3. Its branch, too, must be skipped.
        words += [0x38600000, 0x48000050]
    words += [0x3D608201, 0x396B0040]  # r11 = BASE + 0x40
    if fault == "index overwritten":
        words.append(0x38600000)
    if width == 1:
        words.append(0x7C0B18AE)  # lbzx r0,r11,r3
    elif width == 2:
        words += [0x5460083C, 0x7C0B022E]  # slwi r0,r3,1; lhzx
    else:
        words += [0x5460103A, 0x7C0B002E]  # slwi r0,r3,2; lwzx
    targets = list(CASES)
    if fault == "outside":
        targets[2] = BASE + 0x60
    if fault == "misaligned":
        targets[2] += 1
    if fault == "inside table":
        targets[2] = BASE + 0x40
    if width < 4:
        shift = 0 if fault == "misaligned" else 2
        if shift:
            words.append(0x5400103A)  # slwi r0,r0,2
        words += [0x3D408201, 0x7C0A0214]  # lis r10; add r0,r10,r0
        targets = [(target - BASE) >> shift for target in targets]
    words += [0x7C0903A6, 0x4E800420]  # mtctr r0; bctr
    data = struct.pack(f">{len(words)}I", *words).ljust(0x40, b"\0")
    data += b"".join(target.to_bytes(width, "big") for target in targets)
    data = data.ljust(0x50, b"\0") + struct.pack(">4I", *([_BLR] * 4))
    return map_code(lambda va, n: data[va - BASE : va - BASE + n], BASE, len(data))


FAULTS = ("no compare", "different CR", "wrong edge", "excessive count", "index overwritten",
          "outside", "misaligned", "inside table")


def switch_plants():
    """The exact case count matters, including a bad last entry beyond an exclusive bound."""
    errors, rows = [], []
    for width, name in WIDTHS.items():
        for branch in BRANCHES:
            label = f"{branch} {name}"
            found = switch(width, branch)
            if not (len(found.tables) == 1 and found.tables[0].targets == CASES
                    and found.tables[0].entry_size == width and found.tables[0].is_bounded
                    and found.offsets(TABLE) == list(range(0x40, 0x40 + 3 * width, 4))
                    and all(target - BASE in found.offsets(CODE) for target in CASES)):
                errors.append(label)
            for fault in FAULTS:
                found = switch(width, branch, fault)
                refused = found.unresolved and not found.tables and TABLE not in found.marks
                rows.append(("F68", f"{label} {fault}", {"unresolved"}, {"unresolved"} if refused else set()))
    return rows, errors
