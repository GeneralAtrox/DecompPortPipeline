"""Tests and planted faults for Phase B (P0.6: Linux wibo + M2 bridge)."""
from __future__ import annotations

import base64
import subprocess
from pathlib import Path

import pytest

from compilers.registry import CompilerRegistry
from core.headers.escape import EscapeError, Reach
from core.headers.opened import preprocessed
from core.schema import SliceRecord
from core.worker.expansion import UnsealedRead, _Places
from core.worker.wibo_paths import (
    is_wibo_toolchain,
    parse_drive_token,
    pdb_flag_for,
    planned_source_layout,
    stage_compile_source,
    unmap_wibo_paths,
)
from matching.multi_ver import CompileError, CompileJob, Toolchain, _JUDGES, compiler_environment


def _dummy_slice() -> SliceRecord:
    return SliceRecord("b1", "bin", "x86_32", "fn", 0x1000, 1, ".text", base64.b64encode(b"\xc3").decode("ascii"))


def _make_wibo_vc71(tmp_path: Path) -> Toolchain:
    wibo = tmp_path / "wibo"
    wibo.write_bytes(b"#!/bin/sh\n")
    bins = [wibo]
    for name in ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll", "mspdb71.dll", "MSVCR71.dll", "MSVCP71.dll"):
        p = tmp_path / name
        p.write_bytes(b"stub")
        bins.append(p)
    return Toolchain(tuple(bins))


def _make_native_vc71(tmp_path: Path) -> Toolchain:
    bins = []
    for name in ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll", "mspdb71.dll", "msvcr71.dll", "msvcp71.dll"):
        p = tmp_path / name
        p.write_bytes(b"stub")
        bins.append(p)
    return Toolchain(tuple(bins))


@pytest.mark.plant
def test_wibo_drive_e_staging_env_isolation_and_faults(tmp_path, monkeypatch):
    wibo_tc = _make_wibo_vc71(tmp_path / "wibo_tc" if (tmp_path / "wibo_tc").mkdir() or True else tmp_path)
    native_tc = _make_native_vc71(tmp_path / "native_tc" if (tmp_path / "native_tc").mkdir() or True else tmp_path)
    assert is_wibo_toolchain(wibo_tc)
    assert not is_wibo_toolchain(native_tc)
    assert "worker/wibo_paths" in _JUDGES

    folder = tmp_path / "stage"
    folder.mkdir()
    token = r"E:\builds\1448.0.63122\white\M2Probe.cpp"
    job = CompileJob(
        wibo_tc, ("/nologo", "/c", "{src}", "/Fo{obj}"), "h", _dummy_slice(),
        source_token=token,
    )
    src_bytes = b'const char* M2GetFile() { return __FILE__; }\n'
    src_path, run_dir, src_arg, extra_env = stage_compile_source(job, folder, src_bytes)
    assert src_arg == token
    assert run_dir == folder
    assert src_path == folder / "drive_e" / "builds" / "1448.0.63122" / "white" / "M2Probe.cpp"
    assert src_path.read_bytes() == src_bytes
    assert extra_env == {"WIBO_DRIVE_E": str(folder / "drive_e")}

    # Host WIBO_DRIVE_* variables must be stripped by compiler_environment
    monkeypatch.setenv("WIBO_DRIVE_E", "/host/leak")
    monkeypatch.setenv("WIBO_DRIVE_X", "/host/other")
    env = compiler_environment(job, folder, extra_env)
    assert env["WIBO_DRIVE_E"] == str(folder / "drive_e")
    assert "WIBO_DRIVE_X" not in env

    # Planted faults: non-wibo drive token, Z: drive token, traversal, /FC combination
    native_job = CompileJob(native_tc, ("/c", "{src}", "/Fo{obj}"), "h", _dummy_slice(), source_token=token)
    with pytest.raises(ValueError, match="relative path"):
        stage_compile_source(native_job, folder, src_bytes)
    for bad_token in (r"Z:\etc\passwd", r"E:\builds\..\..\escape.cpp", r"E:\builds\bad:stream.cpp"):
        assert parse_drive_token(bad_token) is None
        bad_job = CompileJob(wibo_tc, ("/c", "{src}", "/Fo{obj}"), "h", _dummy_slice(), source_token=bad_token)
        with pytest.raises(ValueError):
            stage_compile_source(bad_job, folder, src_bytes)
    fc_job = CompileJob(wibo_tc, ("/c", "/FC", "{src}", "/Fo{obj}"), "h", _dummy_slice(), source_token=token)
    with pytest.raises(ValueError, match="/FC"):
        stage_compile_source(fc_job, folder, src_bytes)


def test_wibo_relative_source_token_with_backslashes(tmp_path):
    wibo_dir = tmp_path / "tc"
    wibo_dir.mkdir()
    wibo_tc = _make_wibo_vc71(wibo_dir)
    folder = tmp_path / "stage"
    folder.mkdir()
    job = CompileJob(
        wibo_tc, ("/nologo", "/c", "{src}", "/Fo{obj}"), "h", _dummy_slice(),
        source_token=r".\LHGenLog.cpp", cl_dir="rel_dir",
    )
    src_path, run_dir, src_arg, extra_env = stage_compile_source(job, folder, b"int x;\n")
    assert src_arg == r".\LHGenLog.cpp"
    assert run_dir == folder / "rel_dir"
    assert src_path.resolve() == (folder / "rel_dir" / "LHGenLog.cpp").resolve()
    assert src_path.read_bytes() == b"int x;\n"
    assert extra_env == {}


@pytest.mark.plant
def test_wibo_expansion_places_drive_unmapping_and_refusals(tmp_path):
    tc_dir = tmp_path / "tc"
    tc_dir.mkdir()
    wibo_tc = _make_wibo_vc71(tc_dir)
    stage = tmp_path / "stage"
    stage.mkdir()
    vouched_inc = tmp_path / "vc71_inc"
    vouched_inc.mkdir()
    (vouched_inc / "stdio.h").write_text("// ok\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.h").write_text("// secret\n", encoding="utf-8")

    token = r"E:\builds\1448.0.63122\white\M2Probe.cpp"
    job = CompileJob(
        wibo_tc,
        ("/nologo", "/c", f"/I{vouched_inc}", "{src}", "/Fo{obj}"),
        "h", _dummy_slice(),
        env={"WIBO_DRIVE_Z": str(tmp_path)},
        source_token=token,
    )
    places = _Places(job, stage, headers=())

    # Own source via E:\ is NOT a header (is_own = True), never UnsealedRead
    assert places.is_header(token) is False
    # Vouched header via Z:\ (mapped via WIBO_DRIVE_Z) IS a header
    assert places.is_header(r"Z:\vc71_inc\stdio.h") is True
    # Planted fault 1: existing file outside vouched headers via Z:\ -> UnsealedRead
    with pytest.raises(UnsealedRead):
        places.is_header(r"Z:\outside\secret.h")
    # Planted fault 2: unmapped drive letter D:\ -> UnsealedRead (never vacuously True)
    with pytest.raises(UnsealedRead, match="drive is not mapped"):
        places.is_header(r"D:\unmapped\evil.h")
    # Planted fault 3: traversal escaping E:\ into existing outside file -> UnsealedRead
    with pytest.raises(UnsealedRead):
        places.is_header(r"E:\..\..\outside\secret.h")

    # POSIX Z:\ -> / mapping check (platform-independent)
    assert unmap_wibo_paths(r"z:\opt\bw2\toolchain\VC71_3077\include\stdio.h", {}, wibo=True) == (
        "/opt/bw2/toolchain/VC71_3077/include/stdio.h",
    )
    assert unmap_wibo_paths(r"E:\builds\a\..\..\..\..\etc\passwd", {"WIBO_DRIVE_E": "/tmp/dp/drive_e"}, wibo=True) == (
        "/tmp/etc/passwd", "/tmp/dp/drive_e/etc/passwd",
    )


@pytest.mark.plant
def test_wibo_reach_drive_unmapping_and_refusals(tmp_path):
    tc_dir = tmp_path / "tc"
    tc_dir.mkdir()
    wibo_tc = _make_wibo_vc71(tc_dir)
    snap = tmp_path / "snap"
    (snap / "headers").mkdir(parents=True)
    (snap / "headers" / "ok.h").write_text("int a;\n", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "escape.h").write_text("int b;\n", encoding="utf-8")
    temp = tmp_path / "temp"
    temp.mkdir()

    token = r"E:\builds\1448.0.63122\white\M2Probe.cpp"
    job = CompileJob(
        wibo_tc, ("/c", f"/I{snap / 'headers'}", "{src}", "/Fo{obj}"), "h", _dummy_slice(),
        env={"WIBO_DRIVE_Z": str(tmp_path)},
        source_token=token,
    )
    src_path, *_ = stage_compile_source(job, temp, b"int f() { return 1; }\n")
    reach = Reach.of(job, snap, (snap / "headers",), temp)

    # Valid opened paths (own source on E:\ and snapshot header on Z:\) accepted
    reach.refuse_opened([token, r"Z:\snap\headers\ok.h"])
    assert reach.names_path([token, r"Z:\snap\headers\ok.h"], src_path)

    # Planted fault: Z:\ pointing outside snapshot -> EscapeError
    with pytest.raises(EscapeError):
        reach.refuse_opened([r"Z:\outside\escape.h"])
    # Planted fault: unmapped drive D:\ -> EscapeError
    with pytest.raises(EscapeError):
        reach.refuse_opened([r"D:\secret.h"])


def test_wibo_pdb_separator_and_preprocessed_staging(tmp_path, monkeypatch):
    tc_dir = tmp_path / "tc"
    tc_dir.mkdir()
    wibo_tc = _make_wibo_vc71(tc_dir)
    assert pdb_flag_for(wibo_tc, "vc71.pdb") == "/Fd{tmp}/vc71.pdb"

    seen: dict[str, object] = {}

    def fake_run(cmd, *, cwd, env, stdout, stderr, **_kw):
        seen["cmd"] = list(cmd)
        seen["cwd"] = cwd
        seen["env"] = dict(env)
        stdout.write(b'#line 1 "E:\\\\builds\\\\1448.0.63122\\\\white\\\\M2Probe.cpp"\nint f() { return 1; }\n')
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr("core.headers.opened.SandboxExec.run", fake_run)
    temp = tmp_path / "pp"
    temp.mkdir()
    token = r"E:\builds\1448.0.63122\white\M2Probe.cpp"
    job = CompileJob(wibo_tc, ("/nologo", "/c", "{src}", "/Fo{obj}"), "h", _dummy_slice(), source_token=token)
    out, err = preprocessed(job, b"int f() { return 1; }\n", temp, "/E")
    assert err == ""
    assert b"M2Probe.cpp" in out
    assert token in seen["cmd"]
    assert seen["env"]["WIBO_DRIVE_E"] == str(temp / "drive_e")
    assert (temp / "drive_e" / "builds" / "1448.0.63122" / "white" / "M2Probe.cpp").is_file()


def test_registry_case_insensitive_vc71_companion_dlls_and_bin_subdir(tmp_path):
    wibo = tmp_path / "wibo"
    wibo.write_bytes(b"wibo")
    vc_root = tmp_path / "VC71_3077"
    vc_bin = vc_root / "bin"
    ide = vc_root / "Common7" / "IDE"
    vc_bin.mkdir(parents=True)
    ide.mkdir(parents=True)
    for name in ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll", "MSVCR71.DLL", "MSVCP71.DLL"):
        (vc_bin / name).write_bytes(b"bin")
    (ide / "mspdb71.dll").write_bytes(b"pdb")

    # Works whether pointing at VC71_3077/bin or VC71_3077 root
    for cfg_path in (vc_bin, vc_root):
        reg = CompilerRegistry(compilers={"msvc7.1": cfg_path}, wrapper=wibo)
        res = reg.resolve("msvc7.1")
        assert res.kind == "wrapped" and res.toolchain is not None
        assert len(res.toolchain.binaries) == 8  # wibo + 7 VC71 files

    # Removing a required companion DLL still refuses cleanly
    (ide / "mspdb71.dll").unlink()
    reg_bad = CompilerRegistry(compilers={"msvc7.1": vc_bin}, wrapper=wibo)
    assert reg_bad.resolve("msvc7.1").toolchain is None
