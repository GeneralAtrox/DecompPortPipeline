"""Stamps, short temp directories, clean-room guard, locks and the PASS-only memo."""
from __future__ import annotations

import base64
import json
import multiprocessing
import os
import shutil
import statistics
import time
from dataclasses import replace
from pathlib import Path

import pytest

from core.filelock import (
    FileLock,
    LockTimeout,
    atomic_update_json,
    atomic_write_bytes,
    read_json,
    write_json,
)
from core.schema import (
    CleanRoomViolation,
    FastVerifyResult,
    RelocSite,
    SliceRecord,
    assert_clean_room_path,
)
from core.stamp import (
    DEFAULT_SHORT_ROOT,
    MAX_SHORT_PATH,
    ShortTempError,
    compiler_identity_stamp,
    hash_file,
    hash_tree,
    short_temp_dir,
    short_temp_path,
    verdict_key,
)
from core.verdict_memo import VerdictMemo

PROCESSES = 8
UPDATES = 200

CODE = bytes.fromhex("8b4604e800000000c3")
TARGET = SliceRecord(
    build_id="B1",
    binary_id="game.exe",
    symbol_id="?Get@Thing@@QAEHXZ",
    va=0x401000,
    size=len(CODE),
    section=".text",
    raw_bytes_b64=base64.b64encode(CODE).decode(),
    relocs=(RelocSite(offset=4, kind="REL32", target_kind="function", target_name="_helper"),),
    saved_regs=("esi",),
)
PASSED = FastVerifyResult(
    build_id="B1",
    symbol_id=TARGET.symbol_id,
    exact_bytes=True,
    exact_relocs=True,
    verified=True,
    match_ratio=1.0,
    compiled_size=len(CODE),
    target_size=len(CODE),
)
FAILED = replace(PASSED, exact_bytes=False, verified=False, match_ratio=0.9)


@pytest.fixture
def work(request):
    with short_temp_dir(request.node.nodeid) as folder:
        yield folder


def make_workspace(root: Path) -> Path:
    files = {
        "toolchain/cl.exe": b"driver",
        "toolchain/c2.dll": b"backend",
        "sdk/windows.h": b"#define WINVER 0x0400\n",
        "headers/lean/unit.h": b"struct Thing { int a; int b; };\n",
        "unit.cpp": b'#include "unit.h"\nint Thing::Get() { return b; }\n',
    }
    for name, data in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return root


def workspace_key(root: Path, target: SliceRecord = TARGET, optimise: str = "/O2") -> str:
    return verdict_key(
        compiler_stamp=compiler_identity_stamp(
            [root / "toolchain/cl.exe", root / "toolchain/c2.dll"], [root / "sdk"]
        ),
        header_stamp=hash_tree(root / "headers"),
        verifier_stamp="rules-1",
        flags=[optimise, f"/I{root}\\headers\\lean", f"/I{root.as_posix()}/sdk"],
        source=(root / "unit.cpp").read_bytes(),
        target=target,
        path_roots=[root],
    )


def flip_byte(path: Path) -> None:
    data = bytearray(path.read_bytes())
    data[-2] ^= 1
    path.write_bytes(data)


# --- stamps -----------------------------------------------------------------------------------


def test_stamps_survive_copying_and_moving_a_workspace(work):
    original = make_workspace(work / "ws")
    before = hash_tree(original), workspace_key(original)
    copy = Path(shutil.copytree(original, work / "a much longer name" / "ws2"))
    for path in copy.rglob("*"):
        os.utime(path, (1, 1))
    assert (hash_tree(copy), workspace_key(copy)) == before
    moved = original.rename(work / "moved")
    assert (hash_tree(moved), workspace_key(moved)) == before


def flip_flag(root: Path) -> str:
    return workspace_key(root, optimise="/O1")


def flip_header(root: Path) -> str:
    flip_byte(root / "headers/lean/unit.h")
    return workspace_key(root)


def flip_compiler(root: Path) -> str:
    flip_byte(root / "toolchain/c2.dll")
    return workspace_key(root)


def flip_sdk(root: Path) -> str:
    flip_byte(root / "sdk/windows.h")
    return workspace_key(root)


def flip_source(root: Path) -> str:
    flip_byte(root / "unit.cpp")
    return workspace_key(root)


def flip_target_bytes(root: Path) -> str:
    code = bytes([CODE[0] ^ 1]) + CODE[1:]
    return workspace_key(root, replace(TARGET, raw_bytes_b64=base64.b64encode(code).decode()))


def flip_target_reloc(root: Path) -> str:
    reloc = replace(TARGET.relocs[0], target_name="_helpes")
    return workspace_key(root, replace(TARGET, relocs=(reloc,)))


@pytest.mark.plant
@pytest.mark.parametrize(
    "plant",
    [
        flip_flag,
        flip_header,
        flip_target_bytes,
        flip_target_reloc,
        flip_compiler,
        flip_sdk,
        flip_source,
    ],
)
def test_plant_one_byte_change_misses_the_memo(work, plant):
    root = make_workspace(work / "ws")
    memo = VerdictMemo(work / "memo")
    key = workspace_key(root)
    memo.record(key, PASSED)
    assert memo.lookup(key)
    changed = plant(root)
    assert changed != key
    assert memo.lookup(changed) is None


@pytest.mark.plant
def test_plant_sibling_folder_is_not_mistaken_for_the_workspace(work):
    def key(flag: str) -> str:
        return verdict_key(
            compiler_stamp="c",
            header_stamp="h",
            verifier_stamp="v",
            flags=[flag],
            source=b"",
            target=TARGET,
            path_roots=[work / "ws"],
        )

    assert key(f"/I{work / 'ws' / 'inc'}") != key(f"/I{work / 'ws2' / 'inc'}")


def test_hash_tree_sees_renamed_files(work):
    root = make_workspace(work / "ws")
    before = hash_tree(root)
    (root / "unit.cpp").rename(root / "unit2.cpp")
    assert hash_tree(root) != before
    assert hash_file(root / "unit2.cpp")


# --- short temp directories -------------------------------------------------------------------


def test_short_temp_dir_is_short_deterministic_and_removed():
    with short_temp_dir("some key") as folder:
        assert folder.is_dir()
        assert folder.parent == Path(DEFAULT_SHORT_ROOT)
        assert folder == short_temp_path("some key")
        assert folder.name.startswith("dp-") and len(folder.name) == len("dp-") + 8
        assert len(str(folder)) <= MAX_SHORT_PATH
        read_only = folder / "sub" / "read_only.obj"
        read_only.parent.mkdir()
        read_only.write_bytes(b"x")
        read_only.chmod(0o444)
    assert not folder.exists()
    assert not folder.with_name(folder.name + ".lock").exists()


def test_short_temp_dir_is_removed_after_an_error_and_clears_stale_content():
    stale = short_temp_path("stale key")
    stale.mkdir()
    (stale / "old.obj").write_bytes(b"left by a crash")
    with pytest.raises(RuntimeError, match="boom"):
        with short_temp_dir("stale key") as folder:
            assert list(folder.iterdir()) == []
            raise RuntimeError("boom")
    assert not stale.exists()


def test_short_temp_dir_in_use_is_not_shared():
    with short_temp_dir("busy key") as folder:
        (folder / "work.obj").write_bytes(b"x")
        with pytest.raises(LockTimeout):
            with short_temp_dir("busy key", timeout_s=0.1):
                pass
        assert (folder / "work.obj").exists()


@pytest.mark.plant
@pytest.mark.parametrize(
    "root",
    [
        os.path.join(DEFAULT_SHORT_ROOT, "x" * 40),
        os.path.join(DEFAULT_SHORT_ROOT, "x" * (MAX_SHORT_PATH - len(DEFAULT_SHORT_ROOT) - 12)),
        r"C:\Users\someone\AppData\Local\Temp",
        os.path.join(DEFAULT_SHORT_ROOT, "AppData"),
    ],
)
def test_plant_long_or_user_temp_root_is_rejected(root):
    with pytest.raises(ShortTempError):
        with short_temp_dir("key", root):
            pass
    assert not os.path.exists(root)


# --- clean-room guard -------------------------------------------------------------------------


@pytest.mark.plant
@pytest.mark.parametrize("inner", [".", "CLEANROOM.md", "src", "src/deep/file.c", "not/there.h"])
def test_plant_clean_room_path_is_rejected(work, inner):
    repo = work / "truth"
    (repo / "src/deep").mkdir(parents=True)
    (repo / "src/deep/file.c").write_bytes(b"")
    assert assert_clean_room_path(repo / inner) == repo / inner
    (repo / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
    with pytest.raises(CleanRoomViolation):
        assert_clean_room_path(repo / inner)
    assert_clean_room_path(work / "elsewhere")


# --- memo -------------------------------------------------------------------------------------


@pytest.mark.plant
def test_plant_fail_verdict_is_never_a_cached_pass(work):
    memo = VerdictMemo(work / "memo")
    key = "ab" * 32
    assert memo.record(key, FAILED) is False
    assert memo.lookup(key) is None
    assert memo.record(key, PASSED) is True  # an earlier FAIL does not block a later PASS
    assert memo.lookup(key)["symbol_id"] == TARGET.symbol_id
    assert memo.record(key, FAILED) is False  # a contradicted PASS is dropped
    assert memo.lookup(key) is None
    write_json(memo.directory / "ab.json", {key: {"verdict": "FAIL"}})
    assert memo.lookup(key) is None


# --- locks ------------------------------------------------------------------------------------


def test_lock_wait_is_bounded_and_names_the_path(work):
    path = work / "state.lock"
    with FileLock(path):
        start = time.monotonic()
        with pytest.raises(LockTimeout, match="state.lock"):
            FileLock(path, timeout_s=0.2).acquire()
        assert time.monotonic() - start < 2
    with FileLock(path, timeout_s=0.2):
        pass


def test_failed_update_leaves_the_file_unchanged(work):
    path = work / "state.json"
    write_json(path, {"n": 1})
    with pytest.raises(TypeError):
        atomic_update_json(path, lambda state: state.update(n=2))
    assert read_json(path) == {"n": 1}
    assert not list(work.glob("*.tmp"))


def stress_key(process: int, step: int) -> str:
    return f"{process * UPDATES + step:064x}"[::-1]


def stress_worker(folder: str, process: int, barrier) -> None:
    """Any lost lock, PermissionError or wrong read ends this process with a non-zero code."""
    root = Path(folder)
    memo = VerdictMemo(root / "memo")
    timings = []
    barrier.wait(60)
    for step in range(UPDATES):
        start = time.perf_counter()
        atomic_update_json(root / "counter.json", lambda n: n + 1, default=0)
        timings.append((time.perf_counter() - start) * 1000)
        memo.record(stress_key(process, step), PASSED)
        assert memo.lookup(stress_key(process, step))
        assert read_json(root / "counter.json") >= step + 1  # unlocked read during replaces
    atomic_write_bytes(root / f"timings{process}.json", json.dumps(timings).encode())


def test_concurrent_updates_are_never_lost(work):
    context = multiprocessing.get_context("spawn")
    barrier = context.Barrier(PROCESSES)
    children = [
        context.Process(target=stress_worker, args=(str(work), index, barrier))
        for index in range(PROCESSES)
    ]
    start = time.monotonic()
    try:
        for child in children:
            child.start()
        for child in children:
            child.join(max(0, start + 120 - time.monotonic()))
        assert [child.exitcode for child in children] == [0] * PROCESSES
    finally:
        for child in children:
            if child.is_alive():
                child.kill()
                child.join(10)
    assert read_json(work / "counter.json") == PROCESSES * UPDATES
    memo = VerdictMemo(work / "memo")
    keys = [stress_key(p, s) for p in range(PROCESSES) for s in range(UPDATES)]
    assert len(set(keys)) == PROCESSES * UPDATES
    assert all(memo.lookup(key) for key in keys)
    assert not list(work.rglob("*.tmp"))

    timings = [t for p in range(PROCESSES) for t in read_json(work / f"timings{p}.json")]
    cuts = statistics.quantiles(timings, n=20)
    print(
        f"stress: {len(timings)} counter updates in {time.monotonic() - start:.1f} s, "
        f"p50 {cuts[9]:.1f} ms, p95 {cuts[18]:.1f} ms, max {max(timings):.1f} ms"
    )
