"""Delay slots of MIPS and SuperH: the instruction after a branch runs before the jump is made.

A store there reads like code that is never reached, and a draft that leaves it out does not match.
On SuperH some instructions may not stand there at all, and no compiler puts them there.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from typing import Literal

from arch.sh_insns import branch_of, pool_load

DELAY_SLOT_STYLE = (
    "MIPS/SH-4 delay slot: the instruction after a branch executes before the jump takes effect."
)
MAX_PLACES = 4
_MIPS_COMPILER = re.compile(r"ido|ee-?gcc|psyq|mwccps|.*mips", re.IGNORECASE)
_SH_COMPILER = re.compile(r"shc|.*\bsh-?[1-4]", re.IGNORECASE)
_LINE = re.compile(r"\s*(?:([0-9A-Fa-f]{8,16}):?\s+)?([A-Za-z.][\w./]*)(?:\s+([^;]*))?(?:;.*)?")
_MIPS_BRANCH = re.compile(
    r"(?:j|jal|jr|jalr)(?:\.hb)?"
    r"|(?:b|bal|beq|bne|beqz|bnez|blez|bgtz|bltz|bgez|bltzal|bgezal|bc[0-2][tf]|bv[tf])(l?)"
)
_MIPS_STORE = re.compile(r"s[bhwdq]|s[wd][lr]|s[wd]c[12]|sqc2|scd?|s\.[sd]|sv\.[sq]|sv[lr]\.q")
# `bt` and `bf` without the `/s` have no delay slot.
_SH_BRANCH = re.compile(r"b[tf][/.]s|bra|bsr|braf|bsrf|jmp|jsr|rts|rte")
_SH_WRITER = re.compile(r"f?mov(?:\.\w+)?|movca\.l|st[sc]\.l|(?:and|or|xor)\.b")
_SH_TO_MEMORY = re.compile(r".*,\s*@(?:\([^()]*\)|[^,()]+)")


def delay_slot_family(compiler: str, arch: str = "") -> str:
    """`mips`, `sh`, or nothing for a machine without delay slots. The compiler is only asked
    where the architecture is not known."""
    if arch:
        name = arch.casefold()
        return "mips" if name.startswith("mips") else "sh" if re.match(r"sh-?\d", name) else ""
    return "mips" if _MIPS_COMPILER.match(compiler) else "sh" if _SH_COMPILER.match(compiler) else ""


def _is_store(family: str, mnemonic: str, operands: str) -> bool:
    if family == "mips":
        return bool(_MIPS_STORE.fullmatch(mnemonic))
    if mnemonic == "tas.b":
        return True
    return bool(_SH_WRITER.fullmatch(mnemonic) and _SH_TO_MEMORY.fullmatch(operands))


def delay_slot_warning(family: str, disassembly: Sequence[str]) -> list[str]:
    """One line that names the stores of a listing that stand in a delay slot, or none."""
    if not family:
        return []
    branch = _MIPS_BRANCH if family == "mips" else _SH_BRANCH
    places, before, is_any_likely = [], None, False
    for line in disassembly:
        if not (found := _LINE.fullmatch(line)):
            continue  # a label, or the note that a listing was cut
        mnemonic, operands = found[2].lower(), (found[3] or "").strip()
        if before and _is_store(family, mnemonic, operands):
            places.append(found[1] or f"`{mnemonic} {operands}`")
            is_any_likely |= family == "mips" and bool(before[1])
        before = branch.fullmatch(mnemonic)
    if not places:
        return []
    listed = ", ".join(places[:MAX_PLACES])
    if len(places) > MAX_PLACES:
        listed += f" and {len(places) - MAX_PLACES} more"
    likely = " (after a branch-likely, `...l`, only if it is taken)" if is_any_likely else ""
    return [f"delay-slot stores run before the jump just above them{likely}, so they are live: {listed}"]


SlotUse = Literal["delayed", "undelayed", "none"]


def sh_slot_use(word: int) -> SlotUse:
    """Whether the SuperH instruction `word` jumps, and if so whether the next one runs first.
    `bt`, `bf` and `trapa` have no delay slot."""
    if word >> 8 == 0xC3:
        return "undelayed"
    branch = branch_of(word, 0)
    return "none" if branch is None else "delayed" if branch.delayed else "undelayed"


def sh_illegal_in_slot(word: int) -> str | None:
    """Why the SuperH instruction `word` may not be in a delay slot, or None. A jump there raises
    an exception, and a PC-relative address counts from where the branch goes."""
    if word >> 8 == 0xC3:
        return "trapa"
    if branch := branch_of(word, 0):
        return f"the branch {branch.kind}"
    load = pool_load(word, 0)
    return f"the PC-relative {load.kind}" if load else None


def sh_illegal_slots(
    code: Iterable[int], word_at: Callable[[int], int]
) -> list[tuple[int, str]]:
    """The delay slots among the instruction addresses `code` that have something illegal in them,
    or that are missing because the code ends."""
    addresses, found = set(code), []
    for address in sorted(addresses):
        if sh_slot_use(word_at(address)) != "delayed":
            continue
        if address + 2 not in addresses:
            found.append((address + 2, "nothing, because the code ends"))
        elif reason := sh_illegal_in_slot(word_at(address + 2)):
            found.append((address + 2, reason))
    return found
