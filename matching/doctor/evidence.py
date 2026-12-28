"""What a failed comparison shows, taken apart so that the rules can ask about it."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from functools import cached_property

from core.schema import FastVerifyResult
from matching.mismatch import MismatchClass

_INSN = re.compile(r"\s*([0-9a-f]+) (\S+) ?(.*?)\s*$")
_REFERENCE = re.compile(r"<([^>]*)>")
X86_REGISTER = re.compile(
    r"\b(?:e?(?:ax|bx|cx|dx|si|di|bp)|[abcd][lh])\b"
)
PPC_REGISTER = re.compile(r"\b[rf]\d{1,2}\b")


@dataclass(frozen=True)
class AsmLine:
    mnemonic: str
    operands: str
    references: tuple[str, ...] = ()

    @property
    def is_store(self) -> bool:
        if self.mnemonic.startswith("st") and "(" in self.operands:  # PowerPC
            return True
        place = self.operands.partition(",")[0]
        return "[" in place and self.mnemonic in ("mov", "fstp", "fst", "and", "or", "add")

    @property
    def is_load(self) -> bool:
        if self.mnemonic.startswith("l") and "(" in self.operands:
            return True
        _, _, source = self.operands.partition(",")
        return "[" in source and self.mnemonic in ("mov", "movsx", "movzx")


@dataclass(frozen=True)
class DiffRow:
    target: AsmLine | None
    compiled: AsmLine | None
    shape: str


def _asm(text: str) -> AsmLine | None:
    found = _INSN.match(text)
    if not found:
        return None
    operands = _REFERENCE.sub("", found[3]).strip()
    return AsmLine(found[2], operands, tuple(_REFERENCE.findall(found[3])))


@dataclass(frozen=True)
class Evidence:
    """The rows that differ. A result without a listing has none, and says only its shapes."""

    result: FastVerifyResult

    @property
    def mismatch_class(self) -> MismatchClass | None:
        """Older reports have only the text listing."""
        return getattr(self.result, "mismatch_class", None)

    @cached_property
    def rows(self) -> tuple[DiffRow, ...]:
        rows = []
        for line in getattr(self.result, "diff_lines", ()):
            if not line.startswith("! ") or " | " not in line:
                continue
            left, _, right = line[2:].partition(" | ")
            right, _, shape = right.rpartition("  ")
            rows.append(DiffRow(_asm(left), _asm(right), shape.strip()))
        return tuple(rows)

    @cached_property
    def target(self) -> tuple[AsmLine, ...]:
        return tuple(row.target for row in self.rows if row.target)

    @cached_property
    def compiled(self) -> tuple[AsmLine, ...]:
        return tuple(row.compiled for row in self.rows if row.compiled)

    @cached_property
    def mnemonics(self) -> frozenset[str]:
        return frozenset(line.mnemonic for line in (*self.target, *self.compiled))

    @cached_property
    def references(self) -> str:
        """Names referred to in the rows that differ, and in what is wrong with a reference."""
        lines = (*self.target, *self.compiled)
        names = [name for line in lines for name in line.references]
        return " ".join([*names, *self.result.reloc_mismatches])

    def has(self, pattern: str) -> bool:
        return any(re.fullmatch(pattern, name) for name in self.mnemonics)

    @property
    def same_size(self) -> bool:
        return self.result.compiled_size == self.result.target_size

    @cached_property
    def is_permuted(self) -> bool:
        """The same instructions in another order."""
        if self.mismatch_class is not None:
            return self.mismatch_class.schedule_perm
        ours, theirs = (
            Counter((line.mnemonic, line.operands) for line in side)
            for side in (self.target, self.compiled)
        )
        return bool(ours) and ours == theirs

    @cached_property
    def same_opcodes(self) -> bool:
        """The same instructions if registers and order are left aside."""
        ours, theirs = (Counter(line.mnemonic for line in s) for s in (self.target, self.compiled))
        return bool(ours) and ours == theirs

    @cached_property
    def only_registers(self) -> bool:
        """Rows that differ in nothing but the registers they name."""
        if self.mismatch_class is not None:
            return self.mismatch_class.regalloc_only

        def blank(line: AsmLine) -> str:
            text = X86_REGISTER.sub("R", line.operands)
            return line.mnemonic + " " + PPC_REGISTER.sub("R", text)

        return bool(self.rows) and all(
            row.target and row.compiled and blank(row.target) == blank(row.compiled)
            for row in self.rows
        )

    @cached_property
    def swapped_compare(self) -> bool:
        """A compare with its operands exchanged."""
        def operands(side: tuple[AsmLine, ...]) -> list[list[str]]:
            return [l.operands.split(", ") for l in side if l.mnemonic.startswith(("cmp", "fcmp"))]

        return any(
            one[-2:] == other[-2:][::-1]
            for one in operands(self.target)
            for other in operands(self.compiled)
        )

    def count(self, what: str) -> tuple[int, int]:
        """How many loads or stores differ, in the target and in the compiled code."""
        return tuple(
            sum(getattr(line, what) for line in side) for side in (self.target, self.compiled)
        )

    @property
    def stores_moved(self) -> bool:
        ours, theirs = (
            Counter(line.operands.partition(",")[0] for line in side if line.is_store)
            for side in (self.target, self.compiled)
        )
        return bool(ours & theirs)
