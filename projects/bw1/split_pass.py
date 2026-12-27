"""What one pass of `dtk coff split` did to a bw1-decomp build's config, and what the passes say together."""
from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from projects.bw1.split_edits import FileEdits, edits_of

PASSES = 2  # that a verdict takes
MOST_PASSES = 3  # after a bad second one
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_WROTE = re.compile(r"\bWriting updated\s+(\S.*?)\s*$", re.MULTILINE)
_FOUND = re.compile(r"(?:([^\s:]+):\s+)?x86 analysis:\s+(\d+) functions? discovered")
_COMPLETED = "Splitting completed"


@dataclass(frozen=True)
class SplitPass:
    """`changed` are the files whose bytes differ after the pass, with the first line that does, and `edits` has the same
    files with every line that it took away or added."""

    wrote: tuple[str, ...]
    discovered: tuple[tuple[str, int], ...]  # (module, functions), of the modules with any
    changed: tuple[str, ...]
    edits: Mapping[str, FileEdits]
    complete: bool  # it printed an analysis and its last line: else its silence proves nothing

    @property
    def is_clean(self) -> bool:
        """Whether it left the config alone. What it only discovered does not count: the next pass reads the same bytes,
        so it finds the same, and ninja does not split again."""
        return self.complete and not (self.wrote or self.changed)

    def __str__(self) -> str:
        said = [f"{count} functions discovered in {module}" for module, count in self.discovered]
        said += [f"`Writing updated {name}`" for name in self.wrote]
        said += [f"changed {name}" for name in self.changed]
        if said and self.is_clean:
            said.append("nothing written")
        if not self.complete:
            said.append("the output is not that of a complete split")
        return "; ".join(said) or "nothing discovered, nothing written"


def _first_change(name: str, before: bytes | None, after: bytes | None) -> str:
    if before is None or after is None:
        return f"{name} ({'made' if before is None else 'removed'})"
    old, new = before.splitlines(), after.splitlines()
    at = next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
    lines = [(side[at] if at < len(side) else b"").decode("utf-8", "replace") for side in (old, new)]
    return f"{name}:{at + 1} (`{lines[0]}` -> `{lines[1]}`)"


def read_pass(output: str, before: Mapping[str, bytes], after: Mapping[str, bytes]) -> SplitPass:
    """What one `dtk coff split` did, from its output and the config files before and after it."""
    text = _ANSI.sub("", output).replace("\r\n", "\n")
    found = [(module or "?", int(count)) for module, count in _FOUND.findall(text)]
    names = [name for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)]
    return SplitPass(
        tuple(name.replace("\\", "/") for name in _WROTE.findall(text)),
        tuple((module, count) for module, count in found if count),
        tuple(_first_change(name, before.get(name), after.get(name)) for name in names),
        {name: edits_of(before.get(name), after.get(name)) for name in names},
        bool(found) and _COMPLETED in text,
    )


def problems_of(passes: Sequence[SplitPass]) -> tuple[str, ...]:
    """Why these passes, one after another over the same files, do not show an idempotent split."""
    if len(passes) < PASSES:
        return (f"{len(passes)} pass(es) show nothing: it takes {PASSES}",)
    found = [f"pass {n}: {one}" for n, one in enumerate(passes, 1) if n > 1 and not one.is_clean]
    if not passes[0].complete:
        found.insert(0, f"pass 1: {passes[0]}")
    if found and passes[-1].is_clean:
        found.append(f"it settles in pass {len(passes)}")
    return tuple(found)


def is_inherited(passes: Sequence[SplitPass], base: Sequence[SplitPass]) -> bool:
    """Whether the passes after the first do nothing that those of the merge base did not do at the same point: each file
    that one changes, the base's changed too, and with the same line edits, which are all that happened to its bytes."""
    if len(base) < PASSES or not all(one.complete for one in (*passes, *base)):
        return False
    for n, one in enumerate(passes[1:], 1):
        if one.is_clean:
            continue
        if n >= len(base):
            return False
        if not set(one.wrote) <= set(base[n].wrote):
            return False
        if not all(name in base[n].edits and edits.is_part_of(base[n].edits[name]) for name, edits in one.edits.items()):
            return False
    return True
