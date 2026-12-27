"""Small Xenon switches with direct addresses or unsigned byte and halfword offsets."""
from __future__ import annotations

import struct

from matching.x360_code_map import CODE, TABLE, CodeMap, map_code

BASE = 0x82010000
CASES = (BASE + 0x50, BASE + 0x54, BASE + 0x58)
BRANCHES = {"bgt": 0x41810058, "bge": 0x40800058, "ble": 0x4081000C, "blt": 0x4180000C}
WIDTHS = {1: "lbzx", 2: "lhzx", 4: "lwzx"}
_NOP, _BLR = 0x60000000, 0x4E800020


# Field used by the guard and the instruction inserted before the branch.
CR_WRITES = {
    "mtcrf 0x80,r4": (0, 0x7C880120), "mtocrf 0x01,r4": (7, 0x7C901120),
    "mtcrf 0x24,r4": (5, 0x7C824120), "mcrf": (0, 0x4C040000),
    "mcrxr": (0, 0x7C000400), "mcrfs": (0, 0xFC000080),
    "cmp": (0, 0x7C042800), "cmpl": (0, 0x7C042840),
    "cmpi": (0, 0x2C040002), "cmpli": (0, 0x28040002),
    "stwcx.": (0, 0x7C04292D), "stdcx.": (0, 0x7C0429AD),
    "add.": (0, 0x7CC42A15), "andi.": (0, 0x70860001),
    "fcmpu": (0, 0xFC042800), "fcmpo": (0, 0xFC042840),
    "fadd.": (1, 0xFC04282B), "fadds.": (1, 0xEC04282B),
    "vcmpequb.": (6, 0x10000406), "vcmpeqfp128.": (6, 0x18000040),
    **{f"CR logical XO {xo}": (0, 0x4C042800 | xo << 1)
       for xo in (33, 129, 193, 225, 257, 289, 417, 449)},
}


_PRESERVED = {"write other field": (0, 0x7C901120), "nonrecording vector": (6, 0x18000000)}
_CASE_EDGES = {
    "case bypasses guard": "b", "case calls dispatch": "bl", "case branches to bctr": "bne",
}
HELPERS = {"overlapping helper": 0x40, "separate helper": 0x60, "fall-through into table": 0x3C}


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
    words = [compare]
    if fault in CR_WRITES or fault in _PRESERVED:
        field, write = CR_WRITES[fault] if fault in CR_WRITES else _PRESERVED[fault]
        words[0] |= field << 23
        guard |= field << 18
        words.append(write)
    if branch in ("ble", "blt"):
        # The default arm destroys r3. Its branch, too, must be skipped.
        words += [guard, 0x38600000, 0x4800005C - 4 * (len(words) + 2)]
    else:
        words.append(guard - 4 * (len(words) - 1))
    dispatch = 4 * len(words)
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
    if fault == "case targets dispatch":
        targets[2] = BASE + dispatch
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
    if fault in HELPERS:
        # Each lwzx entry also decodes as lwz r16,offset(r1). Case 0 sets r3 out of
        # range and enters those loads, or a separate copy, before looping past the guard.
        assert width == 4
        helper = HELPERS[fault]
        code = bytearray(data)
        struct.pack_into(">II", code, 0x50, 0x38600003, 0x48000000 | ((helper - 0x54) & 0x03FFFFFC))
        if helper == 0x3C:
            # No back-edge here. The overlap alone must invalidate the table.
            struct.pack_into(">I", code, helper, _NOP)
            struct.pack_into(">I", code, 0x4C, _BLR)
        else:
            jump = 0x48000000 | ((dispatch - (helper + 12)) & 0x03FFFFFC)
            code[helper:helper + 16] = data[0x40:0x4C] + struct.pack(">I", jump)
        data = bytes(code)
    if fault in _CASE_EDGES or fault == "case repeats guard":
        # Case 0 jumps to +0x60, sets r3 out of range and loops back.
        data = data[:0x50] + struct.pack(">I", 0x48000010) + data[0x54:]
        edge = _CASE_EDGES.get(fault)
        if edge == "bne":
            jump = 0x40820000 | ((4 * (len(words) - 1) - 0x64) & 0xFFFC)
        else:
            target = dispatch if edge else 0
            jump = 0x48000000 | ((target - 0x64) & 0x03FFFFFC) | int(edge == "bl")
        data += struct.pack(">III", 0x38600003, jump, _BLR)
    return map_code(lambda va, n: data[va - BASE : va - BASE + n], BASE, len(data))


FAULTS = ("no compare", "different CR", "wrong edge", "excessive count", "index overwritten",
          "outside", "misaligned", "inside table", "case targets dispatch",
          *_CASE_EDGES, *CR_WRITES)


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
            faults = (*FAULTS, *HELPERS) if width == 4 else FAULTS
            for fault in faults:
                found = switch(width, branch, fault)
                refused = found.unresolved and not found.tables and TABLE not in found.marks
                if fault in HELPERS:
                    refused = refused and HELPERS[fault] in found.offsets(CODE)
                rows.append(("F68", f"{label} {fault}", {"unresolved"}, {"unresolved"} if refused else set()))
    return rows, errors
