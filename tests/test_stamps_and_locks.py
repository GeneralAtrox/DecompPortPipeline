"""Content stamps, file locks and atomic updates."""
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
from core.schema import FastVerifyResult, RelocSite, SliceRecord
from core.stamp import compiler_identity_stamp, hash_file, hash_tree, verdict_key
from core.wave.verdict_memo import VerdictMemo

PROCESSES = 8
UPDATES = 200

CODE = bytes.fromhex("8b4604e800000000c3")
TARGET = SliceRecord(
    build_id="B1",
    binary_id="game.exe",
    arch="x86_32",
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


def workspace_key(
    root: Path, target: SliceRecord = TARGET, optimise: str = "/O2", verifier: str = "rules-1"
) -> str:
    return verdict_key(
        compiler_stamp=compiler_identity_stamp(
            [root / "toolchain/cl.exe", root / "toolchain/c2.dll"], [root / "sdk"]
        ),
        header_stamp=hash_tree(root / "headers"),
        verifier_stamp=verifier,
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


def flip_verifier(root: Path) -> str:
    return workspace_key(root, verifier="rules-2")


def flip_arch(root: Path) -> str:
    return workspace_key(root, replace(TARGET, arch="x86_33"))


def flip_symbol(root: Path) -> str:
    return workspace_key(root, replace(TARGET, symbol_id="?Get@Thing@@QBEHXZ"))


def flip_section(root: Path) -> str:
    return workspace_key(root, replace(TARGET, section=".texu"))


def flip_frame(root: Path) -> str:
    return workspace_key(root, replace(TARGET, frame_bytes=4))


def flip_saved_regs(root: Path) -> str:
    return workspace_key(root, replace(TARGET, saved_regs=("edi",)))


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
        flip_verifier,
        flip_arch,
        flip_symbol,
        flip_section,
        flip_frame,
        flip_saved_regs,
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


def simple_key(**changes) -> str:
    facts = {
        "compiler_stamp": "c",
        "header_stamp": "h",
        "verifier_stamp": "v",
        "flags": [],
        "source": b"",
        "target": TARGET,
    }
    return verdict_key(**{**facts, **changes})


@pytest.mark.plant
def test_plant_sibling_folder_is_not_mistaken_for_the_workspace(work):
    """`ws2` is outside the workspace `ws`, so its location must stay in the key."""

    def key(base: str, folder: str) -> str:
        flag = f"/I{work / base / folder / 'inc'}"
        return simple_key(flags=[flag], path_roots=[work / base / "ws"])

    assert key("a", "ws") == key("b", "ws")
    assert key("a", "ws2") != key("b", "ws2")


@pytest.mark.plant
@pytest.mark.parametrize("stamp", ["compiler_stamp", "header_stamp", "verifier_stamp"])
def test_plant_empty_stamp_is_rejected(stamp):
    assert simple_key()
    with pytest.raises(ValueError):
        simple_key(**{stamp: ""})


def test_hash_tree_sees_renamed_files(work):
    root = make_workspace(work / "ws")
    before = hash_tree(root)
    (root / "unit.cpp").rename(root / "unit2.cpp")
    assert hash_tree(root) != before
    assert hash_file(root / "unit2.cpp")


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


@pytest.mark.plant
def test_plant_read_only_lock_file_is_not_reported_as_contention(work):
    path = work / "state.lock"
    path.write_bytes(b"")
    path.chmod(0o444)
    start = time.monotonic()
    with pytest.raises(PermissionError, match="access denied"):
        FileLock(path, timeout_s=10).acquire()
    assert time.monotonic() - start < 0.5


@pytest.mark.plant
@pytest.mark.skipif(os.name != "nt", reason="only Windows denies access for passing reasons")
def test_plant_lasting_access_denial_is_not_reported_as_contention(work, monkeypatch):
    path = work / "state.lock"
    real_open, denials = os.open, [3]

    def deny(name, *args, **options):
        if Path(name) == path and denials[0]:
            denials[0] -= 1
            raise PermissionError(13, "Permission denied", str(name))
        return real_open(name, *args, **options)

    monkeypatch.setattr(os, "open", deny)
    with FileLock(path):  # a short denial, such as a virus scan, is waited out
        assert denials == [0]
    denials[0] = 10**9
    start = time.monotonic()
    with pytest.raises(PermissionError, match="access denied"):
        FileLock(path, timeout_s=10).acquire()
    assert time.monotonic() - start < 5


@pytest.mark.plant
def test_plant_failed_replace_leaves_no_temp_file(work, monkeypatch):
    """The write error is reported even when the temp file is briefly locked too."""
    real_unlink, denials = Path.unlink, [2 if os.name == "nt" else 0]

    def unlink(path, missing_ok=False):
        if denials[0]:
            denials[0] -= 1
            raise PermissionError(13, "in use", str(path))
        real_unlink(path, missing_ok=missing_ok)

    def replace_fails(source, target):
        raise OSError(28, "disk full")

    monkeypatch.setattr(Path, "unlink", unlink)
    monkeypatch.setattr(os, "replace", replace_fails)
    with pytest.raises(OSError, match="disk full"):
        atomic_write_bytes(work / "state.json", b"{}")
    assert list(work.iterdir()) == []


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
