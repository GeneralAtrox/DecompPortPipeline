"""How near one compiled SuperH function is to the game's, for choosing a compiler and its flags.

This is a measure and no proof. The game's addresses are mostly unknown when a compiler is chosen,
so a name may stand for any address, if it is always the same one. The constants behind a function
may be elsewhere, because the other functions of its file are missing. `sh_verify` allows neither.
"""
from __future__ import annotations

from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Mapping, NamedTuple

from arch import get_adapter
from arch.sh_code import CodeText, Reach, follow
from arch.sh_insns import branch_of, pool_load
from core.schema import RelocSite
from formats import BinaryImage, ObjectUnit
from formats.sh_unit import owns_literal
from matching.sh_link import link

_MAX_DIFFERENCES = 12
_NEARLY = 0.999


class Place(NamedTuple):
    """An address that the object names: `name` and a distance from it."""

    name: str
    addend: int


class Step(NamedTuple):
    """One instruction or table without what depends on where it is: `shape` must be the same, and
    `value` is the constant or the address that it uses."""

    shape: tuple
    value: int | Place | None


@dataclass(frozen=True)
class FunctionMatch:
    exact: bool
    score: float
    instructions: int
    differences: tuple[str, ...] = ()
    bindings: Mapping[str, int] | None = None


class _Side:
    def __init__(
        self, code: bytes, base: int, endian: str, entry: int,
        sites: Mapping[int, RelocSite] | None = None, names: Mapping[int, str] | None = None,
    ) -> None:  # fmt: skip
        self.text, self.sites, self.names = CodeText(code, base, endian), sites or {}, names
        self.reach: Reach = follow(self.text, entry)
        self.steps: dict[int, Step] = {}
        for at in self.reach.code:
            self.steps[at - entry] = self._step(at, entry)
        for table in self.reach.tables:
            cases = tuple(target - entry for target in table.targets)
            self.steps[table.address - entry] = Step(("table", table.width, cases), None)

    def _step(self, at: int, entry: int) -> Step:
        word = self.text.words[(at - self.text.base) // 2]
        if load := pool_load(word, at):
            if load.width == 0:
                return Step(("mova", load.address - entry), None)
            value = self.text.read(load.address, load.width)
            if value is not None and (site := self.sites.get(load.address)):
                return Step(("load", word >> 8), Place(site.target_name, site.addend))
            return Step(("load", word >> 8), value)
        branch = branch_of(word, at)
        if branch is None or branch.target is None:
            return Step((word,), None)
        if site := self.sites.get(at):
            return Step((branch.kind,), Place(site.target_name, site.addend))
        if branch.kind != "bsr" and branch.target in self.reach.code:
            return Step((branch.kind, branch.target - entry), None)
        if self.names is None:
            return Step((branch.kind,), branch.target)
        name = self.names.get(branch.target, f"code+{branch.target:#x}")  # SHC names no statics
        return Step((branch.kind,), Place(name, 0))


def compare_function(
    unit: ObjectUnit,
    name: str,
    image: BinaryImage,
    va: int,
    symbols: Mapping[str, int] | None = None,
) -> FunctionMatch:
    """The function `name` of `unit` against the game's function at `va`. Known addresses in
    `symbols` must be right; other names must stand for one address each."""
    if unit.arch != image.arch:
        return FunctionMatch(False, 0.0, 0, (f"the object is {unit.arch}, the game {image.arch}",))
    symbol = next((s for s in unit.symbols if s.name == name and s.section is not None), None)
    if symbol is None:
        return FunctionMatch(False, 0.0, 0, (f"the object has no function {name}",))
    linked = link(unit, {symbol.section or "": 0}, symbols or {})
    text = linked.sections[symbol.section or ""]
    names = {s.offset: s.name for s in unit.symbols if s.section == symbol.section and s.is_function}
    sites = {f.address: f.site for f in text.fields}
    ours = _Side(text.data, 0, linked.endian, symbol.offset, sites, names)
    for ref in ours.reach.refs:
        if ref.width and not owns_literal(unit, text.section, ref.address, ref.width):
            return FunctionMatch(False, 0.0, len(ours.steps), (f"missing literal at {ref.address:#x}",))
    section = image.section_at(va, 2)
    theirs = _Side(section.data, section.va, linked.endian, va)
    wrong, bindings = _differences(ours.steps, theirs.steps, dict(symbols or {}))
    count = len(ours.steps)
    if not wrong:
        return FunctionMatch(True, 1.0, count, (), bindings)
    left, right = ([side.steps[at].shape for at in sorted(side.steps)] for side in (ours, theirs))
    ratio = SequenceMatcher(None, left, right, autojunk=False).ratio()
    shown = _describe(unit.arch, ours, theirs, symbol.offset, va, wrong)
    return FunctionMatch(False, min(ratio, _NEARLY), count, shown, bindings)


def _differences(
    ours: Mapping[int, Step], theirs: Mapping[int, Step], bindings: dict[str, int]
) -> tuple[list[int], dict[str, int]]:
    wrong = []
    for at in sorted(set(ours) | set(theirs)):
        left, right = ours.get(at), theirs.get(at)
        if left is None or right is None or left.shape != right.shape:
            wrong.append(at)
        elif left.shape[0] == "load" and (left.value is None or right.value is None):
            wrong.append(at)
        elif isinstance(left.value, Place):
            if not isinstance(right.value, int):
                wrong.append(at)
                continue
            base = right.value - left.value.addend
            if bindings.setdefault(left.value.name, base) != base:
                wrong.append(at)
        elif left.value != right.value:
            wrong.append(at)
    return wrong, bindings


def _describe(
    arch: str, ours: _Side, theirs: _Side, entry: int, va: int, wrong: list[int]
) -> tuple[str, ...]:
    """The first differing places as `+offset: compiled | game`."""

    def text(side: _Side, at: int) -> str:
        if at not in side.steps:
            return "-"
        step = side.steps[at]
        if step.shape[0] == "table":
            return f"table of {len(step.shape[2])}"
        start = (entry if side is ours else va) + at
        word = side.text.words[(start - side.text.base) // 2]
        rows = get_adapter(arch).disasm(word.to_bytes(2, "big" if side.text.endian == ">" else "little"), start)
        value = step.value
        if step.shape[0] == "load" and value is None:
            return "missing literal"
        note = f" ={value.name}+{value.addend:#x}" if isinstance(value, Place) else ""
        note = f" ={value:#x}" if isinstance(value, int) else note
        return f"{rows[0].mnemonic} {rows[0].op_str}".strip() + note

    found = [f"+{at:#x}: {text(ours, at)} | {text(theirs, at)}" for at in wrong[:_MAX_DIFFERENCES]]
    if len(wrong) > _MAX_DIFFERENCES:
        found.append(f"and {len(wrong) - _MAX_DIFFERENCES} more places")
    return tuple(found)
