"""Short temp directories for compiler runs: path rules, locking and cleanup."""
from __future__ import annotations

import os
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from core.config import load_config
from core.filelock import FileLock, LockTimeout
from core.short_root import DEFAULT_SHORT_ROOT, MAX_SHORT_PATH, ShortTempError
from core.stamp import short_temp_dir, short_temp_path
from dp import REPO


def test_short_temp_dir_is_short_private_and_removed():
    with short_temp_dir("some key") as folder:
        assert folder.is_dir()
        assert folder.parent == Path(DEFAULT_SHORT_ROOT)
        with short_temp_dir("some key", timeout_s=0) as other:
            assert other != folder and folder.exists()
        assert not other.exists()
        assert folder.name.startswith("dp-") and len(folder.name) == len("dp-") + 8
        assert len(str(folder)) <= MAX_SHORT_PATH
        read_only = folder / "sub" / "read_only.obj"
        read_only.parent.mkdir()
        read_only.write_bytes(b"x")
        read_only.chmod(0o444)
    assert not folder.exists()
    assert not folder.with_name(folder.name + ".lock").exists()


def test_short_temp_dir_is_removed_after_an_error_and_leaves_other_runs_alone(work):
    stale = short_temp_path("stale key", work)
    stale.mkdir()
    (stale / "old.obj").write_bytes(b"left by a crash")
    with pytest.raises(RuntimeError, match="boom"):
        with short_temp_dir("stale key", work) as folder:
            assert list(folder.iterdir()) == []
            raise RuntimeError("boom")
    assert not folder.exists()
    assert (stale / "old.obj").read_bytes() == b"left by a crash"


def test_explicit_shared_name_is_locked(work):
    with short_temp_dir("busy key", work, shared=True) as folder:
        (folder / "work.obj").write_bytes(b"x")
        with pytest.raises(LockTimeout):
            with short_temp_dir("busy key", work, shared=True, timeout_s=0.1):
                pass
    with short_temp_dir("busy key", work, shared=True) as again:
        assert again == folder and (again / "work.obj").read_bytes() == b"x"
    assert not folder.with_suffix(".lock").exists()


@pytest.fixture
def held_open(monkeypatch, work):
    """Every folder delete fails, as when `mspdbsrv` keeps a PDB open."""

    def refuse(path, **options):
        raise PermissionError(13, "in use", str(path))

    monkeypatch.setattr("core.stamp.CLEANUP_RETRY_S", 0.05, raising=False)
    monkeypatch.setattr(shutil, "rmtree", refuse)
    yield work
    monkeypatch.undo()


@pytest.mark.plant
def test_plant_cleanup_failure_does_not_hide_the_run_error(held_open):
    with pytest.raises(RuntimeError, match="boom") as caught:
        with short_temp_dir("held key", held_open):
            raise RuntimeError("boom")
    assert "left behind" in caught.value.__notes__[0]


@pytest.mark.plant
def test_plant_cleanup_failure_does_not_fail_a_good_run(held_open):
    with pytest.warns(RuntimeWarning, match="left behind"):
        with short_temp_dir("held key", held_open) as folder:
            pass
    assert folder.exists()


@pytest.mark.plant
@pytest.mark.parametrize(
    "root",
    [
        os.path.join(DEFAULT_SHORT_ROOT, "x" * 40),
        os.path.join(DEFAULT_SHORT_ROOT, "x" * (MAX_SHORT_PATH - len(DEFAULT_SHORT_ROOT) - 12)),
        os.path.join(DEFAULT_SHORT_ROOT, "AppData"),
        Path(DEFAULT_SHORT_ROOT).anchor,
        "tmp",
        "",
    ],
)
def test_plant_unsuitable_temp_root_is_rejected(root):
    with pytest.raises(ShortTempError):
        with short_temp_dir("key", root):
            pass
    config = load_config(REPO / "config.json")
    assert config.short_tmp_root == DEFAULT_SHORT_ROOT
    with pytest.raises(ShortTempError):
        replace(config, short_tmp_root=root)


@pytest.mark.skipif(os.name != "nt", reason="Windows sharing violation after closing a lock")
def test_transient_sharing_violation_does_not_leave_a_lock(work, monkeypatch):
    lock = work / "retry.lock"
    unlink = Path.unlink
    denied = False

    def busy_once(self, **options):
        nonlocal denied
        if self == lock and not denied:
            denied = True
            raise PermissionError("indexer")
        return unlink(self, **options)

    monkeypatch.setattr(Path, "unlink", busy_once)
    with FileLock(lock, remove_on_release=True):
        assert lock.exists()
    assert denied and not lock.exists()
