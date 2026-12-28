"""Planted unreadable, linked and odd entries in a stamped tree, and damaged or raced memo shards.

These import only names that the first Phase 0 commit already had, so the file can be run against
it to show each fault went unnoticed.
"""
from __future__ import annotations

import os
import shutil
import threading
from pathlib import Path

import pytest

from core.filelock import FileLock, lock_path_for, read_json, write_json
from core.schema import FastVerifyResult, SchemaError
from core.stamp import hash_tree
from core.wave.verdict_memo import VerdictMemo

EXACT = {
    "build_id": "B1",
    "symbol_id": "_f",
    "exact_bytes": True,
    "exact_relocs": True,
    "verified": True,
    "match_ratio": 1.0,
    "compiled_size": 3,
    "target_size": 3,
}
PASSED = FastVerifyResult(**EXACT)
FAILED = FastVerifyResult(**{**EXACT, "exact_bytes": False, "verified": False, "match_ratio": 0.5})
KEY = "ab" * 32


@pytest.fixture
def tree(work) -> Path:
    for name in ("tree/a.h", "tree/sub/b.h", "outside/c.h"):
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(name, encoding="utf-8")
    return work / "tree"


class SymlinkEntry:
    """A scandir entry that reports a real folder as a symbolic link to one."""

    def __init__(self, entry) -> None:
        self.name, self.path = entry.name, entry.path

    def __fspath__(self) -> str:
        return self.path

    def is_symlink(self) -> bool:
        return True

    def is_junction(self) -> bool:
        return False

    def is_dir(self, *, follow_symlinks: bool = True) -> bool:
        return follow_symlinks

    def is_file(self, *, follow_symlinks: bool = True) -> bool:
        return False


class PatchedScan:
    """os.scandir with every entry passed through `change`."""

    def __init__(self, entries, change) -> None:
        self.entries, self.change = entries, change

    def __enter__(self):
        return self

    def __exit__(self, *exc_info) -> None:
        self.entries.close()

    def __iter__(self):
        return self

    def __next__(self):
        return self.change(next(self.entries))


def make_symlink(link: Path, target: Path, monkeypatch) -> None:
    """A folder symlink, or on Windows without the privilege a folder that reports itself as one."""
    try:
        link.symlink_to(target, target_is_directory=True)
        return
    except OSError:
        if os.name != "nt":
            raise
    shutil.copytree(target, link)
    scandir, islink = os.scandir, os.path.islink

    def change(entry):
        return SymlinkEntry(entry) if Path(entry.path) == link else entry

    monkeypatch.setattr(os, "scandir", lambda path=".": PatchedScan(scandir(path), change))
    monkeypatch.setattr(os.path, "islink", lambda path: Path(path) == link or islink(path))


@pytest.mark.plant
def test_plant_unreadable_folder_in_a_stamped_tree(tree, monkeypatch):
    scandir = os.scandir

    def deny(path="."):
        if Path(path).name == "sub":
            raise PermissionError(13, "Access is denied", str(path))
        return scandir(path)

    hash_tree(tree)
    monkeypatch.setattr(os, "scandir", deny)
    with pytest.raises(PermissionError):
        hash_tree(tree)


@pytest.mark.plant
def test_plant_symlinked_folder_in_a_stamped_tree(tree, monkeypatch):
    make_symlink(tree / "linked", tree.parent / "outside", monkeypatch)
    with pytest.raises((ValueError, OSError), match="symbolic link"):
        hash_tree(tree)


@pytest.mark.skipif(os.name != "nt", reason="junctions exist only on Windows")
def test_junction_content_is_stamped_like_a_real_folder(tree):
    import _winapi

    outside = tree.parent / "outside"
    shutil.copytree(outside, tree / "extra")
    copied = hash_tree(tree)
    shutil.rmtree(tree / "extra")
    _winapi.CreateJunction(str(outside), str(tree / "extra"))
    assert hash_tree(tree) == hash_tree(tree) == copied
    (outside / "c.h").write_text("changed", encoding="utf-8")
    assert hash_tree(tree) != copied
    _winapi.CreateJunction(str(tree), str(tree / "sub" / "loop"))
    with pytest.raises(ValueError, match="folder above"):
        hash_tree(tree)


@pytest.mark.plant
@pytest.mark.parametrize(
    "content",
    [b"", b'{"ab', b"not json", b"null", b"[]", b"7", b"\xff\xfe\x00", b"[" * 100_000],
    ids=["empty", "truncated", "text", "null", "list", "number", "binary", "deep"],
)
def test_plant_damaged_shard_is_a_miss_and_is_rewritten(work, content):
    memo = VerdictMemo(work / "memo")
    memo.record(KEY, PASSED)
    shard = work / "memo" / "ab.json"
    shard.write_bytes(content)
    assert memo.lookup(KEY) is None
    assert memo.record(KEY, FAILED) is False
    shard.write_bytes(content)
    assert memo.record(KEY, PASSED) is True
    assert memo.lookup(KEY)["symbol_id"] == "_f"
    assert set(read_json(shard)) == {KEY}


@pytest.mark.plant
def test_plant_pass_stored_while_a_fail_waits_is_dropped(work):
    memo = VerdictMemo(work / "memo")
    shard = work / "memo" / "ab.json"
    with FileLock(lock_path_for(shard)):
        failing = threading.Thread(target=memo.record, args=(KEY, FAILED), daemon=True)
        failing.start()
        failing.join(0.5)
        write_json(shard, {KEY: {"verdict": "PASS"}})
    failing.join(30)
    assert not failing.is_alive()
    assert memo.lookup(KEY) is None


@pytest.mark.plant
def test_plant_fail_verdict_is_never_a_cached_pass(work):
    memo = VerdictMemo(work / "memo")
    assert memo.record(KEY, FAILED) is False
    assert memo.lookup(KEY) is None
    assert memo.record(KEY, PASSED) is True  # an earlier FAIL does not block a later PASS
    assert memo.lookup(KEY)["symbol_id"] == "_f"
    assert memo.record(KEY, FAILED) is False  # a contradicted PASS is dropped
    assert memo.lookup(KEY) is None
    write_json(memo.directory / "ab.json", {KEY: {"verdict": "FAIL"}})
    assert memo.lookup(KEY) is None


@pytest.mark.plant
@pytest.mark.parametrize(
    "change",
    [
        {"match_ratio": 0.0},
        {"match_ratio": 0.99},
        {"diff_shapes": ("reg-swap",)},
        {"compiled_size": 0, "target_size": 0},
        {"compiled_size": 4},
        {"exact_bytes": False},
        {"exact_relocs": False},
    ],
    ids=str,
)
def test_plant_meaningless_pass_is_rejected(change):
    with pytest.raises(SchemaError):
        FastVerifyResult(**{**EXACT, **change})
