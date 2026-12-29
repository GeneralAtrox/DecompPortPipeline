"""Tests for Carbon validation hardening fixes: VC71 companion DLLs/PDB isolation,
literal source_token/cl_dir staging, strict pragmas & clean-room bans, and escalation tiers."""
from __future__ import annotations

import base64
from dataclasses import replace
from pathlib import Path

import pytest

from compilers.catalogue import CATALOGUE
from compilers.registry import load_registry
from core.cleanroom import CleanRoomViolation, assert_clean_room_input, refuse_forbidden_names
from core.schema import SliceRecord
from core.stamp import short_temp_dir
from core.wave.headers import WaveHeaders
from core.wave.orch import Orchestrator
from core.wave.orch_types import FunctionTask, Hooks, OrchSettings, Prepared
from core.wave.profile import effective_limits, escalate_task
from core.worker.policy import STRICT, SourcePolicy, policy_refusal
from core.worker.sandbox import CheckResult, SessionLimits, WorkerTurn
from formats import load_object
from matching.multi_ver import CompileError, CompileJob, Toolchain, run_compiler


def _dummy_slice() -> SliceRecord:
    return SliceRecord("b1", "bin", "x86_32", "f", 0x1000, 1, ".text", base64.b64encode(b"\xc3").decode("ascii"))


def test_vc71_catalogue_includes_companion_dlls_and_pdb_isolation(tmp_path):
    spec = CATALOGUE["msvc7.1"]
    for dll in ("cl.exe", "c1.dll", "c1xx.dll", "c2.dll", "mspdb71.dll", "msvcr71.dll", "msvcp71.dll"):
        assert dll in spec.binaries
    bins = []
    for name in spec.binaries:
        path = tmp_path / name
        path.write_bytes(b"stub")
        bins.append(path)
    tc = Toolchain(tuple(bins))
    job_a = CompileJob(tc, ("/nologo", "/c", "{src}", "/Fo{obj}"), "h", _dummy_slice())
    job_b = CompileJob(tc, ("/nologo", "/c", "{src}", "/Fo{obj}", r"/Fd{tmp}\vc71.pdb"), "h", _dummy_slice())
    assert job_a.key(b"int f(){return 1;}") != ""
    assert job_b.key(b"int f(){return 1;}") != ""


@pytest.mark.plant
@pytest.mark.parametrize("bad", [
    "D:/BW2/bw2modtools.zip",
    "D:/external/gtasa-windows-matching/foo.cpp",
    "D:/external/sa_modern/a.h",
    "D:/external/black-and-white-decomp-verified/src/x.cpp",
    "D:/BW2/Analysis/info_fields.tsv",
])
def test_cleanroom_blocks_bw2_forbidden_names_and_nested_files(bad, tmp_path):
    with pytest.raises(CleanRoomViolation):
        refuse_forbidden_names(bad)
    folder = tmp_path / "inputs"
    folder.mkdir()
    (folder / "info_fields.tsv").write_text("x", encoding="utf-8")
    with pytest.raises(CleanRoomViolation):
        assert_clean_room_input(tmp_path, "inputs")


@pytest.mark.plant
@pytest.mark.parametrize("pragma", ["intrinsic", "function", "pack", "vtordisp", "pointers_to_members"])
def test_strict_pragmas_reject_codegen_and_layout_pragmas(pragma):
    src = f"#pragma {pragma}(1)\nint f() {{ return 0; }}\n".encode()
    strict_cpp = SourcePolicy(strict_pragmas=True)
    assert policy_refusal(src, strict_cpp) is not None
    if pragma in ("intrinsic", "function"):
        assert policy_refusal(src, STRICT) is not None
    else:
        assert policy_refusal(src, STRICT) is None
    assert "strict_pragmas" in strict_cpp.stamp


def test_source_token_emits_exact_file_macro_with_real_vc71_and_refuses_fc():
    resolved = load_registry().resolve("msvc7.1")
    if resolved.toolchain is None:
        pytest.skip("msvc7.1 not installed")
    tc = resolved.toolchain
    token = r"src\White\SampleUnit.cpp"
    src = b'extern "C" const char * __cdecl file_name() { return __FILE__; }\n'
    job = CompileJob(
        tc, ("/nologo", "/MT", "/O2", "/c", "{src}", "/Fo{obj}"), "h", _dummy_slice(),
        source_token=token, cl_dir="build/obj",
    )
    bad_fc = replace(job, flags=(*job.flags, "/FC"))
    with short_temp_dir("vc71-token-fc") as folder:
        with pytest.raises(CompileError, match="/FC"):
            run_compiler(bad_fc, src, folder)
    with short_temp_dir("vc71-token-ok") as folder:
        obj = run_compiler(job, src, folder)
        unit = load_object(obj, "b1")
        rdata = b"".join(sec.data for sec in unit.sections if sec.name == ".rdata")
        assert token.encode("ascii") + b"\x00" in rdata
        assert str(folder).encode("ascii") not in rdata


def test_escalation_bumps_technique_stamp_and_large_function_reasoning_cap(tmp_path):
    calls = []
    seen_caps = []

    def prepare(task):
        return Prepared("int f(){return 0;}", "# d", "", "")

    def check(task, source):
        return CheckResult(0.5, verified=False, compared=True, detail="diff")

    def worker(task, request):
        calls.append(task.technique_stamp)
        seen_caps.append(request.max_output_tokens)
        return WorkerTurn(10)

    hooks = Hooks(prepare, check, worker=worker, scope_keys=lambda t: {"b1": "k"})
    settings = OrchSettings(SessionLimits(max_stalls=1, output_token_cap=12000, max_attempts=2))
    orch = Orchestrator(hooks, tmp_path, settings)

    # Wave 1: fast model stalls -> records exhausted_6c_scope for fast stamp
    t_fast = FunctionTask("big_fn", header_wave_id="w1", technique_stamp="6c/1/fast", code_bytes=900)
    r1 = orch.run_wave([t_fast], skip_calibrate=True)
    assert r1.entries["big_fn"].outcome == "UNMATCHED"
    assert len(calls) == 1
    # >800 B function automatically gets reasoning_output_token_cap (24000)
    assert seen_caps[0] == 24000
    assert effective_limits(t_fast, settings).output_token_cap == 24000

    # Wave 2: same fast stamp -> zero-token skipped
    r2 = orch.run_wave([t_fast], skip_calibrate=True)
    assert r2.entries["big_fn"].output_tokens == 0
    assert len(calls) == 1

    # Wave 3: escalated to reasoning model -> technique_stamp bumped, NOT zero-token skipped
    t_reason = escalate_task(t_fast, tier="reasoning", model="opus-5-6", base_limits=settings.limits)
    assert t_reason.technique_stamp != t_fast.technique_stamp
    assert effective_limits(t_reason, settings).output_token_cap >= 24000
    r3 = orch.run_wave([t_reason], skip_calibrate=True)
    assert len(calls) == 2
    assert r3.entries["big_fn"].output_tokens == 10
