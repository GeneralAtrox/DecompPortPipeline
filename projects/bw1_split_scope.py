"""Whether a change of bw1-decomp that works on some units edits the symbols of others.

`dtk` writes all that it finds into symbols.txt, so a commit easily takes in rows of units that it has nothing to do with.
A change claims the units whose source, line in configure.py or ranges in splits.txt it edits. One that claims none, as a
pure pass over the symbols does, is not judged. Of a row that lies in the range of a unit that is not claimed, an edit
belongs to the change all the same if

- it only marks a copy that the linker folds or aligns (`comdat`, `align`), or gives it one more name (`alias`), which a
  unit needs to be linked;
- it names a string or a constant by its value, since such copies are shared too;
- it names something that the sources of the change speak of, by its class and its own name, or it writes the signature
  of a function anew, with such a class in it;
- it moves a name that a claimed unit takes or gives up, as dtk keeps a name only once;
- or it overlaps such an edit directly, where a change of size makes room for it.

What is left is stray: labels that dtk made up, and names that nothing of the change uses.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from projects.base import GateCheck
from projects.bw1_change import Change
from projects.bw1_project_copy import git_bytes
from projects.waves import files_of_unit

_ROW = re.compile(r"(.+?) = ([^:\s]+):0x([0-9A-Fa-f]+); //(.*)")
_RANGE = re.compile(r"\s+\S+\s+start:0x([0-9A-Fa-f]+)\s+end:0x([0-9A-Fa-f]+)")
_SIZE = re.compile(r"\bsize:0x([0-9A-Fa-f]+)")
_MARK = re.compile(r"comdat|align:\S+")
_LITERAL = re.compile(r"\?\?_C@|__(?:real|xmm)@")
_MADE_UP = re.compile(r"(?:lbl|fn|data|jumptable|gap)_|_?\$|_\?")  # by an address or by a compiler's count
_OPERATOR = re.compile(r"\?\?(?:_[0-9A-Z]|[0-9A-Z])|\?")
_WORD = re.compile(r"[A-Za-z_]\w*")
_TYPE = re.compile(r"[TUV]([A-Za-z_]\w+)@")  # a union, struct or class in a mangled name
_SHOWN = 4  # units, and symbols of each


@dataclass(frozen=True)
class Row:
    name: str
    flags: frozenset[str]
    size: int

    @property
    def is_alias(self) -> bool:
        return "alias" in self.flags

    @property
    def words(self) -> tuple[str, ...]:
        """What a source would call it: its own name and its class. Empty for a label that nobody wrote."""
        if _MADE_UP.match(self.name) or _LITERAL.match(self.name):
            return ()
        if not self.name.startswith("?"):
            return (self.name.lstrip("_").partition("@")[0],)
        found = _WORD.findall(_OPERATOR.sub("", self.name, count=1).partition("@@")[0])[:2]
        return tuple(re.sub(r"^P[AB][TUV](?=\w)", "", word) for word in found)  # `PAVTown`: a pointer to the class


@dataclass
class Edit:
    """The rows at one address before and after. `units` are those that have the address, on either side."""

    va: int
    old: list[Row] = field(default_factory=list)
    new: list[Row] = field(default_factory=list)
    units: frozenset[str] = frozenset()

    @property
    def names(self) -> set[str]:
        """The names that came or went."""
        return {row.name for row in self.old} ^ {row.name for row in self.new}

    @property
    def end(self) -> int:
        return self.va + max((row.size for row in (*self.old, *self.new)), default=0)

    def touches(self, other: Edit) -> bool:
        # Half-open ranges must share at least one byte. Empty labels rely on exact ownership.
        return max(self.va, other.va) < min(self.end, other.end)

    @property
    def changed(self) -> list[Row]:
        return [row for row in (*self.old, *self.new) if row not in self.old or row not in self.new]

    def only_marks(self) -> bool:
        """The same names and sizes, with other marks. A new `comdat` may bring the scope along."""
        if all(row.is_alias for row in self.changed):
            return True
        if self.names or not self.old:
            return False
        for old, new in zip(sorted(self.old, key=str), sorted(self.new, key=str)):
            other = {flag for flag in old.flags ^ new.flags if not _MARK.fullmatch(flag)}
            if "comdat" in new.flags - old.flags:
                other = {flag for flag in other if not flag.startswith("scope:")}
            if old.name != new.name or other:
                return False
        return True

    def names_a_literal(self) -> bool:
        gone = [row for row in self.old if row not in self.new]
        return any(_LITERAL.match(row.name) for row in self.new) and all(
            _MADE_UP.match(row.name) or _LITERAL.match(row.name) for row in gone)

    def is_named_in(self, words: frozenset[str]) -> bool:
        rows = [row for row in self.changed if row.words]
        if any(words.issuperset(row.words) for row in rows):
            return True
        if len(rows) != 2 or rows[0].words != rows[1].words or not self.names:
            return False
        return not words.isdisjoint(name for row in rows for name in _TYPE.findall(row.name))

    def __str__(self) -> str:
        old, new = ("/".join(row.name for row in rows) for rows in (self.old, self.new))
        if not self.old or not self.new:
            return f"{'+' if self.new else '-'}{new or old}"
        return f"~{old}" if old == new else f"{old} -> {new}"


def edits_of_diff(diff: str) -> dict[str, dict[int, Edit]]:
    """{symbols.txt: {address: edit}} of a `git diff -U0`. A row that only moved within its file is no edit."""
    found: dict[str, dict[int, Edit]] = {}
    here: dict[int, Edit] = {}
    for line in diff.split("\n"):
        if line.startswith("diff --git "):
            here = found.setdefault(line.rpartition(" b/")[2].strip(), {})
        elif line[:1] in ("+", "-") and (m := _ROW.fullmatch(line[1:].rstrip())):
            size = _SIZE.search(m[4])
            row = Row(m[1], frozenset(m[4].split()), int(size[1], 16) if size else 0)
            edit = here.setdefault(int(m[3], 16), Edit(int(m[3], 16)))
            (edit.new if line[0] == "+" else edit.old).append(row)
    return {
        name: {va: edit for va, edit in edits.items() if sorted(map(str, edit.old)) != sorted(map(str, edit.new))}
        for name, edits in found.items()
    }  # fmt: skip


def unit_ranges(splits: str) -> dict[str, tuple[tuple[int, int], ...]]:
    """{unit: its address ranges} of a splits.txt."""
    found: dict[str, list[tuple[int, int]]] = {}
    unit = ""
    for line in splits.splitlines():
        if line[:1].strip() and line.rstrip().endswith(":"):
            unit = line.rstrip()[:-1]
        elif unit and unit != "Sections" and (m := _RANGE.match(line)):
            found.setdefault(unit, []).append((int(m[1], 16), int(m[2], 16)))
    return {name: tuple(ranges) for name, ranges in found.items()}


def _owners(ranges: Mapping[str, tuple[tuple[int, int], ...]]) -> list[tuple[int, int, str]]:
    return sorted((start, end, unit) for unit, own in ranges.items() for start, end in own)


def _owner(owners: list[tuple[int, int, str]], va: int) -> set[str]:
    at = bisect_right(owners, (va, float("inf"), "")) - 1
    return {owners[at][2]} if at >= 0 and owners[at][0] <= va < owners[at][1] else set()


def stray_edits(edits: Iterable[Edit], claimed: frozenset[str], words: frozenset[str]) -> list[Edit]:
    """The edits in units that are not claimed, and that none of the reasons above explains. A place that no unit has
    belongs to nobody."""
    edits = sorted((edit for edit in edits if edit.units), key=lambda edit: edit.va)
    fine = [edit for edit in edits if edit.units & claimed]
    taken = {name for edit in fine for name in edit.names}
    left = []
    for edit in (edit for edit in edits if not edit.units & claimed):
        moved = {name for name in edit.names if not _MADE_UP.match(name)}
        is_fine = edit.only_marks() or edit.names_a_literal() or edit.is_named_in(words) or bool(moved) and moved <= taken
        (fine if is_fine else left).append(edit)
    # A row admitted by overlap cannot justify another row in turn.
    return [edit for edit in left if not any(edit.touches(one) for one in fine)]


def _is_unit(name: str, unit: str) -> bool:
    """Whether a unit of splits.txt is that of configure.py. A library object is `lib/libcmt/undname.obj` in the one, and
    `libcmt/build/intel/mt_obj/undname.obj` in the other."""
    plain, own = PurePosixPath(name), PurePosixPath(unit)
    return own == plain or own.parts[:1] == ("lib",) and own.parts[1:2] == plain.parts[:1] and own.name == plain.name


def _claims(change: Change, sources: Iterable[str]) -> frozenset[str]:
    """The units, by the name that configure.py has for them, whose source or whose line there the change edits."""
    files = {name.removeprefix("src/") for name in sources if PurePosixPath(name).suffix.lower() in (".c", ".cpp")}
    return frozenset(files | change.reclassified)


def scope_checks(change: Change, builds: Iterable[str]) -> list[GateCheck]:
    """A check for each of the builds whose symbols the change edits. None if it claims no unit."""
    sources = change.names("src", "include")
    claims = _claims(change, sources)
    names = [name for name in change.names(*(f"config/{build}" for build in builds)) if name.endswith("/symbols.txt")]
    if not claims or not names:
        return []
    texts = [*change.before(sources).values(), *change.after(sources).values()]
    texts += change.after(path for unit in claims for path in files_of_unit(unit)).values()
    words = frozenset(word for text in texts for word in _WORD.findall(text))
    diff = git_bytes(
        change.root, "diff", "-U0", "--no-renames", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/",
        "--end-of-options", *change.refs, "--", *names).decode("utf-8", "replace")
    edits = edits_of_diff(diff)
    splits = {name: name.removesuffix("symbols.txt") + "splits.txt" for name in names}
    old, new = change.before(splits.values()), change.after(splits.values())
    checks: dict[str, list[Edit]] = {}
    for name in names:
        before, after = (unit_ranges(texts.get(splits[name], "")) for texts in (old, new))
        units = {unit for unit in before.keys() | after.keys()
                 if before.get(unit) != after.get(unit) or any(_is_unit(one, unit) for one in claims)}
        owners = _owners(before), _owners(after)
        for edit in edits.get(name, {}).values():
            edit.units = frozenset().union(*(_owner(own, edit.va) for own in owners))
        checks.setdefault(name.split("/")[1], []).extend(stray_edits(edits.get(name, {}).values(), frozenset(units), words))
    return [GateCheck(f"unit scope {build}", not stray, _told(stray, claims)) for build, stray in checks.items()]


def _told(stray: list[Edit], claims: frozenset[str]) -> str:
    claimed = ", ".join(sorted(claims)[:_SHOWN]) + (f" and {len(claims) - _SHOWN} more" if len(claims) > _SHOWN else "")
    if not stray:
        return f"every edit of symbols.txt belongs to {claimed}"
    by_unit: dict[str, list[Edit]] = {}
    for edit in stray:
        by_unit.setdefault(min(edit.units), []).append(edit)
    ordered = sorted(by_unit.items(), key=lambda one: (-len(one[1]), one[0]))
    told = [
        f"{unit} ({len(own)}): {', '.join(map(str, own[:_SHOWN]))}{', ...' if len(own) > _SHOWN else ''}" for unit, own in ordered
    ]
    return f"{len(stray)} symbols of {len(by_unit)} units that the change does not claim ({claimed}): {'; '.join(told)}"
