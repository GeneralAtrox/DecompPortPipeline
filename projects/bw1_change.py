"""What a change of bw1-decomp is made of: its files at two commits, or at one and in the working tree, and the units
that it newly calls matching. The checkout is only read."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from projects.base import AdapterError
from projects.bw1_mac_tree import ref_problem
from projects.bw1_project_copy import git_bytes
from projects.waves import CONFIGURE, canonical_paths, matching_units, newly_matching, source_spellings, texts_at


def refuse_options(*refs: str | None) -> None:
    """Before git sees them: it would take `--output=<file>` for an option and write the file. None is the working tree."""
    for ref in refs:
        if ref is not None and (problem := ref_problem(ref)):
            raise AdapterError(problem)


def commit_id(root: Path, ref: str) -> str:
    refuse_options(ref)
    return git_bytes(root, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}").decode().strip()


def merge_base(root: Path, base: str, ref: str | None = None) -> str:
    refuse_options(base, ref)
    return git_bytes(root, "merge-base", "--end-of-options", base, ref or "HEAD").decode().strip()


@dataclass(frozen=True)
class Change:
    """`old` is the whole id of the commit before it. `ref` is that of the commit after it, or None for the working tree."""

    root: Path
    old: str
    ref: str | None = None

    @classmethod
    def since(cls, root: Path, base: str, ref: str | None = None) -> Change:
        """What `ref` has on top of its merge base with `base`."""
        return cls(root, merge_base(root, base, ref), None if ref is None else commit_id(root, ref))

    @property
    def refs(self) -> tuple[str, ...]:
        return (self.old,) if self.ref is None else (self.old, self.ref)

    def names(self, *paths: str) -> list[str]:
        """The files below `paths` that differ, deleted ones and those that git does not know yet too."""
        found = git_bytes(self.root, "diff", "--name-only", "--no-renames", "-z", "--end-of-options", *self.refs, "--", *paths)
        if self.ref is None:
            found += git_bytes(self.root, "ls-files", "--others", "--exclude-standard", "-z", "--", *paths)
        return sorted({name for name in found.decode("utf-8", "replace").split("\0") if name})

    def before(self, paths: Iterable[str]) -> dict[str, str]:
        return _plain_ends(texts_at(self.root, self.old, paths))

    @cached_property
    def _spellings(self) -> dict[str, str]:
        return source_spellings(self.root, self.ref)

    def canonical(self, paths: Iterable[str]) -> list[str]:
        return canonical_paths(paths, self._spellings)

    def after(self, paths: Iterable[str]) -> dict[str, str]:
        """{path: text}, without the files that are not there."""
        paths = self.canonical(paths)
        if self.ref is not None:
            return _plain_ends(texts_at(self.root, self.ref, paths))
        there = [path for path in paths if (self.root / path).is_file()]
        return {path: (self.root / path).read_text(encoding="utf-8", errors="replace") for path in there}

    @cached_property
    def configures(self) -> tuple[str, str]:
        return tuple(texts([CONFIGURE]).get(CONFIGURE, "") for texts in (self.before, self.after))

    @cached_property
    def newly_matching(self) -> tuple[str, ...]:
        """The units, by their path below `src`, that configure.py calls matching now and did not before."""
        return newly_matching(*self.configures)

    @cached_property
    def reclassified(self) -> frozenset[str]:
        """The units that are matching on one side alone."""
        old, new = self.configures
        return frozenset() if old == new else matching_units(old) ^ matching_units(new)


def _plain_ends(texts: dict[str, str]) -> dict[str, str]:
    return {path: text.replace("\r\n", "\n") for path, text in texts.items()}
