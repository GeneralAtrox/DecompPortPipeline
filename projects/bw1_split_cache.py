"""What `dtk coff split` made of a commit of bw1-decomp, kept on this machine.

A commit never changes, so its passes stay what they were as long as dtk, the originals and the code that reads them do.
All of these are in the name of an entry. An entry that cannot be read is no entry: its passes are run again and replace
it. The folder is never inside of a checkout, and it may be deleted at any time.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import os
import time
import zlib
from collections.abc import Sequence
from pathlib import Path

from core.filelock import atomic_write_bytes, retry_permission_error
from core.stamp import DEFAULT_SHORT_ROOT
from projects.bw1_split_edits import FileEdits
from projects.bw1_split_pass import MOST_PASSES, PASSES, SplitPass

FOLDER = "DecompilePipeline/bw1-split-cache"
KEPT = 60  # entries, of 1 to 2 MB each: those used last
_UNREADABLE = (OSError, EOFError, zlib.error, ValueError, TypeError, KeyError, IndexError, AttributeError)


def cache_folder(root: Path) -> Path | None:
    """Where the entries are. None if that would be in the checkout `root`."""
    folder = (Path(os.environ.get("LOCALAPPDATA") or DEFAULT_SHORT_ROOT) / FOLDER).resolve()
    return None if folder.is_relative_to(root.resolve()) else folder


def entry_of(folder: Path, commit: str, build: str, dtk: str, inputs: str) -> Path:
    key = hashlib.sha256("\n".join((commit, build, dtk, inputs)).encode()).hexdigest()
    return folder / f"{build}-{commit[:12]}-{key}.json.gz"


def _packed(edits: FileEdits) -> dict:
    """Of `new` only the lines that did not stay: the rest stands in `old`. Bytes are written as Latin-1, one to one."""
    stayed = {j for _, j in edits.stays}
    runs: list[list[int]] = []
    for i, j in edits.stays:
        if runs and (i, j) == (runs[-1][0] + runs[-1][2], runs[-1][1] + runs[-1][2]):
            runs[-1][2] += 1
        else:
            runs.append([i, j, 1])
    added = [line.decode("latin-1") for j, line in enumerate(edits.new) if j not in stayed]
    return {"kind": edits.kind, "old": [line.decode("latin-1") for line in edits.old], "added": added, "stays": runs}


def _unpacked(data: dict) -> FileEdits:
    old, added = (tuple(line.encode("latin-1") for line in data[side]) for side in ("old", "added"))
    stays = tuple((i + n, j + n) for i, j, count in data["stays"] for n in range(count))
    origin = {j: i for i, j in stays}
    if len(origin) != len(stays) or min((*origin, *origin.values()), default=0) < 0:
        raise ValueError("lines that stay twice or nowhere")
    left = iter(added)
    new = tuple(old[origin[j]] if j in origin else next(left, None) for j in range(len(origin) + len(added)))
    if None in new or data["kind"] not in ("made", "removed", "edited", "reordered"):
        raise ValueError("not the edits of a file")
    return FileEdits(data["kind"], old, new, stays)


def _pass(data: dict) -> SplitPass:
    found = SplitPass(
        tuple(data["wrote"]), tuple((module, count) for module, count in data["discovered"]), tuple(data["changed"]),
        {name: _unpacked(edits) for name, edits in data["edits"].items()}, data["complete"])
    if found.complete is not True or not all(isinstance(one, str) for one in (*found.wrote, *found.changed)):
        raise ValueError("not a complete pass")
    if not all(isinstance(module, str) and type(count) is int for module, count in found.discovered):
        raise ValueError("not a count of functions")
    return found


def read_entry(entry: Path) -> tuple[SplitPass, ...] | None:
    """The passes, or None where there are none that can be read."""
    try:
        data = json.loads(gzip.decompress(entry.read_bytes()))
        if data["entry"] != entry.name or not PASSES <= len(data["passes"]) <= MOST_PASSES:
            return None
        passes = tuple(map(_pass, data["passes"]))
    except _UNREADABLE:
        return None
    try:
        retry_permission_error(lambda: os.utime(entry))  # used last
    except OSError:
        pass
    return passes


def write_entry(entry: Path, passes: Sequence[SplitPass]) -> None:
    """In one step, so that no other run sees half of it. A cache that cannot be written is no fault of the check."""
    data = {"entry": entry.name, "passes": [
        {"wrote": one.wrote, "discovered": one.discovered, "changed": one.changed, "complete": one.complete,
         "edits": {name: _packed(edits) for name, edits in one.edits.items()}} for one in passes]}  # fmt: skip
    try:
        atomic_write_bytes(entry, gzip.compress(json.dumps(data).encode(), 3, mtime=0))
    except OSError:
        return
    _prune(entry.parent)


def _prune(folder: Path) -> None:
    """Drops the entries used longest ago, and what a run that broke off left."""
    dated = []
    try:
        paths = list(folder.iterdir())
    except OSError:
        return
    for path in paths:
        try:
            dated.append((path.stat().st_mtime, path))
        except OSError:
            continue  # another run has dropped it
    entries = sorted((one for one in dated if one[1].name.endswith(".json.gz")), reverse=True)
    old = entries[KEPT:]
    old += [(at, path) for at, path in dated if path.name.endswith(".tmp") and at < time.time() - 3600]
    for at, path in old:
        try:
            if path.stat().st_mtime == at:  # another worker may have used or replaced it
                path.unlink(missing_ok=True)
        except OSError:
            continue  # another run has it open, and a later one drops it
