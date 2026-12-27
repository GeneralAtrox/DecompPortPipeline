"""Metrowerks CodeWarrior for PowerPC: GameCube and Wii, and Mac OS.

Version 2.3 stores the link register in the caller's frame and then makes its own frame; 2.4 makes
the frame first. The end of a function mirrors this. The version within 2.4 shows only in the
`.comment` section of an object file, which a linked program lacks.
"""
from __future__ import annotations

import io
import re
import struct
from collections import Counter
from collections.abc import Iterable

from elftools.elf.elffile import ELFFile

from compilers.clues import Clue
from formats.apple_traceback import traceback_functions
from formats.base import BinaryImage
from formats.object_unit import ObjectUnit

OLD, NEW = "mwcc_2.3.x", "mwcc_2.4.x"
MAC = "mwcc_mac_ppc"
_MFLR_R0, _BLR, _MTLR_R0 = 0x7C0802A6, 0x4E800020, 0x7C0803A6
_STWU_R1, _STW_R0_R1, _ADDI_R1_R1, _LWZ_R2 = 0x9421, 0x9001, 0x3821, 0x8002
_MIN_FRAMES = 3
_MIN_SHARE = 0.8
_SAVE_HELPER = re.compile(r"_{1,3}(?:save|rest)_?(?:gpr|fpr)_?\d*$")
_SMALL_DATA = frozenset({"R_PPC_EMB_SDA21", "R_PPC_EMB_SDA2REL", "R_PPC_SDAREL16"})
# `.comment` holds the compiler's version. The names are those of the GameCube and Wii releases.
RELEASES = {
    (2, 3, 3): "GC/1.0 to 1.2.5", (2, 4, 1): "GC/1.3", (2, 4, 2): "GC/1.3 to 1.3.2",
    (2, 4, 7): "GC/2.0 to 2.7", (4, 1, 0): "GC/3.0 and Wii/0x4201",
    (4, 3, 0): "Wii/1.0",
}  # fmt: skip


def _words(code: bytes) -> tuple[int, ...]:
    whole = len(code) // 4
    return struct.unpack(f">{whole}I", code[: 4 * whole])


def frame_styles(code: bytes) -> Counter[str]:
    """How functions keep the link register: `old` and `new` for CodeWarrior on the GameCube,
    `mac` for the caller's frame at offset 8."""
    words, found = _words(code), Counter()
    for at, word in enumerate(words):
        if word != _MFLR_R0:
            continue
        before = any(w >> 16 == _STWU_R1 for w in words[max(at - 4, 0) : at])
        rest = words[at + 1 : at + 14]
        store = next((i for i, w in enumerate(rest) if w >> 16 == _STW_R0_R1), None)
        frame = next((i for i, w in enumerate(rest) if w >> 16 == _STWU_R1), None)
        if store is None:
            continue
        offset = rest[store] & 0xFFFF
        if before and offset > 4:
            found["new"] += 1
        elif not before and frame is not None and store < frame and offset in (4, 8):
            found["old" if offset == 4 else "mac"] += 1
    return found


def epilogue_styles(code: bytes) -> Counter[str]:
    """`old` frees the frame and then restores the link register; `new` does the reverse."""
    words, found = _words(code), Counter()
    for at in range(2, len(words)):
        if words[at] == _BLR:
            pair = words[at - 2] >> 16 == _ADDI_R1_R1, words[at - 1] == _MTLR_R0
            if all(pair):
                found["old"] += 1
            elif words[at - 2] == _MTLR_R0 and words[at - 1] >> 16 == _ADDI_R1_R1:
                found["new"] += 1
    return found


def code_clues(code: bytes, smallest: int = _MIN_FRAMES) -> list[Clue]:
    """The version that most of the code shows. `smallest` frames are needed for a verdict."""
    return section_clues((code,), smallest)


def section_clues(sections: Iterable[bytes], smallest: int = _MIN_FRAMES) -> list[Clue]:
    """Keep instruction windows local, then apply the minimum count and share across all code."""
    prologues, epilogues = Counter(), Counter()
    for code in sections:
        prologues.update(frame_styles(code))
        epilogues.update(epilogue_styles(code))
    clues = []
    for what, styles, weight in (
        ("prologues", prologues, 0.8),
        ("epilogues", epilogues, 0.6),
    ):
        total = sum(styles.values())
        if total < smallest:
            continue
        style, count = styles.most_common(1)[0]
        if count < _MIN_SHARE * total or style == "mac":
            continue
        order = "link register first" if style == "old" else "frame first"
        text = f"{count} of {total} {what} are of the {style} kind ({order})"
        clues.append(Clue(OLD if style == "old" else NEW, "mwcc", weight, text))
    return clues


def comment_clues(data: bytes) -> list[Clue]:
    """The version in the `.comment` section of an ELF file, which is no part of the program."""
    if not data.startswith(b"\x7fELF"):
        return []
    section = ELFFile(io.BytesIO(data)).get_section_by_name(".comment")
    content = section.data() if section else b""
    if content.startswith((b"CodeWarrior\n", b"CodeWarrior\0")) and len(content) >= 15:
        major, minor, patch = content[12:15]
        if not 1 <= major <= 9 or minor > 9 or patch > 9:
            return []
        weight = 0.99
    elif match := re.fullmatch(rb"CodeWarrior ([1-9])\.([0-9])\.([0-9])\0*", content):
        major, minor, patch = map(int, match.groups())
        weight = 0.8  # A plain text label is weaker evidence than the binary header.
    else:
        return []
    release = RELEASES.get((major, minor, patch), "an unlisted release")
    text = f".comment says CodeWarrior {major}.{minor}.{patch} ({release})"
    return [Clue(f"mwcc_{major}.{minor}.{patch}", "mwcc", weight, text)]


def object_clues(unit: ObjectUnit) -> list[Clue]:
    """What the code shows, helped by names that only this toolchain uses."""
    clues = []
    for section in unit.sections:
        if section.executable:
            clues += code_clues(section.data, 1)
    if not clues:
        return []
    sites = [site for sites in unit.relocs_by_section.values() for site in sites]
    helpers = {s.target_name for s in sites if _SAVE_HELPER.match(s.target_name)}
    small = sum(site.kind in _SMALL_DATA for site in sites)
    best = max(clues, key=lambda clue: clue.weight)
    if helpers:
        text = f"calls {', '.join(sorted(helpers)[:3])}"
        clues.append(Clue(best.compiler_id, "mwcc", 0.3, text))
    if small:
        text = f"{small} references through r2 or r13 (SDA21)"
        clues.append(Clue(best.compiler_id, "mwcc", 0.3, text))
    return clues


def image_clues(image: BinaryImage) -> list[Clue]:
    """A .dol, or a Mac program in a PEF container."""
    sections = tuple(section.data for section in image.sections if section.executable)
    if image.format_name == "apple_pef":
        return _mac_clues(sections)
    clues = section_clues(sections)
    if clues and any(b"Metrowerks" in section.data for section in image.sections):
        best = max(clues, key=lambda clue: clue.weight)
        text = "holds a library that names Metrowerks"
        clues.append(Clue(best.compiler_id, "mwcc", 0.5, text))
    return clues


def _mac_clues(sections: tuple[bytes, ...]) -> list[Clue]:
    styles = Counter()
    for code in sections:
        styles.update(frame_styles(code))
    if styles["mac"] < _MIN_FRAMES or styles["mac"] < _MIN_SHARE * sum(styles.values()):
        return []
    count = styles["mac"]
    text = f"{count} prologues keep the link register at 8(r1), the Mac OS convention"
    clues = [Clue(MAC, "mac_mwcc", 0.6, text)]
    loads = sum(word >> 26 == 32 and word >> 16 & 31 == 2 for code in sections for word in _words(code))
    if loads:
        clues.append(Clue(MAC, "mac_mwcc", 0.4, f"{loads} loads through the r2 table of contents"))
    names = [table.name for code in sections for table in traceback_functions(code) if table.name]
    mangled = sum(bool(re.search(r"__(?:Q\d|\d+)\w+F", name)) for name in names)
    if mangled:
        text = f"{mangled} of {len(names)} traceback tables hold CodeWarrior C++ names"
        clues.append(Clue(MAC, "mac_mwcc", 0.8, text))
    if any(b"Metrowerks" in code for code in sections):
        clues.append(Clue(MAC, "mac_mwcc", 0.7, "holds names from the Metrowerks C++ library"))
    return clues
