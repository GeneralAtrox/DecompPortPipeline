"""Carbon Step 6: Mode C constant pool, tail-call stubs, source policy, and wave quarantine."""
from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

import pytest

from core import audit
from core.audit_fixture import FIRST, small_workspace
from core.broker_zword import ZWORD_DEFAULT
from core.filelock import write_json
from core.schema import FastVerifyResult
from core.stamp import slug
from core.wave.cli import add_wave_command
from core.wave.orch import Orchestrator
from core.wave.orch_support import ledger_path, read_ledger, record_entry
from core.wave.orch_types import FunctionTask, Hooks, LedgerEntry, Prepared
from core.wave.verdict_memo import VerdictMemo
from core.worker.sandbox import CheckResult
from modes.mode_c.cli import Backend32, Decoder
from modes.mode_c.oracle import CandidateError, OracleError, judge_mode_c
from modes.mode_c.pool import POOL_BASE, ConstPool, bind_object, check_mode_c_source
from modes.mode_c.records import SCHEMA, read_mode_c, record_mode_c, records_path
from modes.mode_c.vectors import Parameter, Vector
from modes.mode_c.wave_bridge import load_mode_c_hook
from modes.mode_c.x86 import Contract, Frame, Stub
from modes.mode_c.x86_box64 import INTERP_DEFAULT
from tests.binary_fixtures import COFF_TEXT, Sec, Sym, coff_object

VA, HELPER, COFF_RDATA = 0x401000, 0x402000, 0x40000040
requires_zword = pytest.mark.skipif(not ZWORD_DEFAULT.is_file(), reason="needs Zword binary")
requires_box64 = pytest.mark.skipif(
    not (ZWORD_DEFAULT.is_file() and INTERP_DEFAULT.is_file()), reason="needs Zword + dp-x86-interp"
)


def words(*values: int) -> bytes:
    return struct.pack(f"<{len(values)}I", *values)


def _sample_verdict(fn_id: str = "TargetFn", accepted: bool = True) -> dict:
    return {
        "mode": "C",
        "engine": "Zword 0.2.7 + dp-x86-interp",
        "function": fn_id,
        "arch": "x86_32",
        "behavioral_accepted": accepted,
        "reasons": () if accepted else ("mismatch",),
        "requested_vectors": {"dev": 48, "hidden": 48},
        "blocks_hit": 4,
        "blocks_total": 4,
        "seed": 7,
        "mutants": {"m0": "killed", "m1": "killed"},
        "completed": {"original_zero": 96, "candidate_zero": 96},
        "dev_failing": [],
    }


# --- Constant pool & source policy -------------------------------------------------------------


def test_const_pool_allocates_disjoint_and_detects_conflict():
    pool = ConstPool({POOL_BASE: b"\x00" * 16})
    a1 = pool.alloc("__real@3f800000", b"\x00\x00\x80\x3f")
    a2 = pool.alloc("__real@40000000", b"\x00\x00\x00\x40")
    assert a1 >= POOL_BASE + 16 and a2 >= a1 + 4 and a1 % 16 == 0 and a2 % 16 == 0
    assert pool.alloc("__real@3f800000", b"\x00\x00\x80\x3f") == a1
    with pytest.raises(OracleError, match="conflicting"):
        pool.alloc("__real@3f800000", b"\x00\x00\x00\x00")


def test_bind_object_auto_pools_rdata_constants(work):
    # mov eax, [__real@3f800000]; ret
    code = b"\xa1\x00\x00\x00\x00\xc3"
    rdata = b"\x00\x00\x80\x3f"
    syms = [Sym("work", 1, is_function=True), Sym("__real@3f800000", 2)]
    obj = coff_object(
        [Sec(".text", code, COFF_TEXT, ((1, 1, 6),)), Sec(".rdata", rdata, COFF_RDATA)],
        syms,
    )
    path = work / "pool.obj"
    path.write_bytes(obj)
    linked, extra = bind_object(path, "work", "x86_32", VA, {}, 0, {}, allow_pool=True)
    assert len(extra) == 1
    (pool_addr, pool_bytes), = extra.items()
    assert pool_bytes == rdata and pool_addr >= POOL_BASE
    assert int.from_bytes(linked[1:5], "little") == pool_addr
    with pytest.raises(OracleError, match="cannot bind const"):
        bind_object(path, "work", "x86_32", VA, {}, 0, {}, allow_pool=False)


@pytest.mark.plant
@pytest.mark.parametrize("bad", [
    '#include "../secret.h"\nint f() { return 0; }\n',
    '#pragma optimize("", off)\nint f() { return 0; }\n',
    'int f() { __asm { nop } return 0; }\n',
])
def test_mode_c_source_policy_rejects_escapes_and_pragmas(bad):
    with pytest.raises(CandidateError):
        check_mode_c_source(bad)
    check_mode_c_source("int f(int x) { return x + 1; }\n")


# --- Tail-call stubs (x86 scalar, x86 box64, MIPS) ---------------------------------------------


@requires_box64
@pytest.mark.parametrize("use_native", [False, True])
def test_x86_tail_call_stub_both_backends(work, use_native):
    decoder = Decoder(work, x86_native=use_native)
    # jmp HELPER (e9 <rel32>) — tail call forwarding cdecl arg0
    rel = HELPER - (VA + 5)
    code = b"\xe9" + struct.pack("<i", rel)
    spec = Contract("cdecl", 32, stubs={HELPER: Stub("tail_fn", 1, abi="cdecl", returns=32)})
    trace = decoder.model("x86_32", VA, code).run(
        Frame(Vector("dev", 0, (42,), (("tail_fn", 99),)), "junk", spec)
    )
    assert trace.returned == 99 and len(trace.calls) == 1 and trace.calls[0].arguments == (42,)

    # Planted faults: undeclared target, cleanup mismatch, clobbered callee-saved reg
    bad_spec = Contract("cdecl", 32, stubs={})
    with pytest.raises(OracleError, match="undeclared"):
        decoder.model("x86_32", VA, code).run(Frame(Vector("dev", 0, (42,), ()), "junk", bad_spec))

    mismatch_spec = Contract("cdecl", 32, stubs={HELPER: Stub("tail_fn", 1, abi="stdcall", returns=32)})
    with pytest.raises(OracleError, match="cleanup"):
        decoder.model("x86_32", VA, code).run(
            Frame(Vector("dev", 0, (42,), (("tail_fn", 99),)), "junk", mismatch_spec)
        )

    clobber = b"\x43\xe9" + struct.pack("<i", HELPER - (VA + 6))  # inc ebx; jmp HELPER
    with pytest.raises(OracleError, match="callee-saved"):
        decoder.model("x86_32", VA, clobber).run(
            Frame(Vector("dev", 0, (42,), (("tail_fn", 99),)), "junk", spec)
        )


@requires_zword
def test_mips_tail_call_stub_and_faults(work):
    decoder = Decoder(work)
    # j HELPER; addiu a0, a0, 1  (delay slot increments arg before tail stub)
    code = words(0x08000000 | (HELPER >> 2), 0x24840001)
    spec = Contract("eabi32", 32, stubs={HELPER: Stub("tail_fn", 1, returns=32)})
    trace = decoder.model("r5900", VA, code).run(
        Frame(Vector("dev", 0, (10,), (("tail_fn", 77),)), "junk", spec)
    )
    assert trace.returned == 77 and trace.calls[0].arguments == (11,)

    # Undeclared tail jump target must fail closed
    with pytest.raises(OracleError, match="undeclared"):
        decoder.model("r5900", VA, code).run(Frame(Vector("dev", 0, (10,), ()), "junk", Contract("eabi32")))

    # Clobbered callee-saved register in delay slot must fail closed
    bad = words(0x08000000 | (HELPER >> 2), 0x24100001)  # j HELPER; addiu s0, zero, 1
    with pytest.raises(OracleError, match="changed saved"):
        decoder.model("r5900", VA, bad).run(
            Frame(Vector("dev", 0, (10,), (("tail_fn", 77),)), "junk", spec)
        )


# --- Wave opt-in integration & strict quarantine -----------------------------------------------


def _dummy_hooks(mode_c=None) -> Hooks:
    def prepare(task: FunctionTask) -> Prepared:
        return Prepared("int work(int x) { return x; }\n", "dossier", "", "# check")

    def check(task: FunctionTask, source: bytes) -> CheckResult:
        return CheckResult(0.5, verified=False, detail="near miss")

    return Hooks(prepare, check, mode_c=mode_c)


def test_wave_mode_c_is_opt_in_and_strictly_quarantined(work):
    proj = small_workspace(work / "ws")
    root = proj.parent
    task = FunctionTask("OpenFn", unit="Open.cpp")

    # Default (mode_c=None): stays UNMATCHED, no state/mode_c.json created
    rep_off = Orchestrator(_dummy_hooks(None), root).run_wave([task], skip_calibrate=True)
    assert rep_off.entries["OpenFn"].outcome == "UNMATCHED"
    assert not records_path(root).exists()

    # Opt-in mode_c: produces MODE_C_ACCEPTED, never touches matched/, best/, or verdicts/
    proj2 = small_workspace(work / "ws2")
    root2 = proj2.parent
    memo_before = sorted((root2 / "state" / "verdicts").rglob("*.json"))
    matched_before = sorted((root2 / ".work" / "wave" / "matched").rglob("*")) if (root2 / ".work" / "wave" / "matched").exists() else []

    def mc_hook(t: FunctionTask, src: bytes):
        assert "hidden" not in t.fn_id
        return _sample_verdict(t.fn_id, accepted=True)

    rep_on = Orchestrator(_dummy_hooks(mc_hook), root2).run_wave([task], skip_calibrate=True)
    entry = rep_on.entries["OpenFn"]
    assert entry.outcome == "MODE_C_ACCEPTED" and not entry.is_match
    assert entry.closed_builds == () and entry.verdict_keys == {} and entry.matched_source_path == ""
    assert read_ledger(root2).functions["OpenFn"].outcome == "MODE_C_ACCEPTED"

    recs = read_mode_c(root2)
    assert "OpenFn" in recs and recs["OpenFn"].problem is None
    assert (root2 / recs["OpenFn"].source_path).is_file()
    assert not (root2 / "state" / "best" / f"{slug('OpenFn')}.cpp").exists()
    assert sorted((root2 / "state" / "verdicts").rglob("*.json")) == memo_before
    matched_after = sorted((root2 / ".work" / "wave" / "matched").rglob("*")) if (root2 / ".work" / "wave" / "matched").exists() else []
    assert matched_after == matched_before

    # Audit passes with 0 errors and Mode A/B exact matched counts are NOT inflated
    report = audit.audit_workspace(proj2)
    assert report.passed and not report.errors, report.errors
    assert report.modes["mode_a"] == {"functions": 2, "matched": 2}
    assert report.modes["mode_c"] == {"functions": 1, "matched": 0}
    assert report.checked["mode_c"] == 1


@pytest.mark.plant
def test_audit_catches_all_mode_c_quarantine_and_integrity_faults(work):
    # 1. Ledger claims MODE_C_ACCEPTED without state/mode_c.json
    p1 = small_workspace(work / "q1")
    record_entry(p1.parent, "GhostFn", LedgerEntry("MODE_C_ACCEPTED", 0.5))
    assert "mode-c-missing" in audit.audit_workspace(p1).codes

    # 2. Tampered Mode C source file
    p2 = small_workspace(work / "q2")
    rec = record_mode_c(p2.parent, "Fn2", _sample_verdict("Fn2"), b"int f(){return 1;}\n")
    record_entry(p2.parent, "Fn2", LedgerEntry("MODE_C_ACCEPTED", 0.5))
    (p2.parent / rec.source_path).write_bytes(b"int f(){return 2;}\n")
    assert "mode-c-source-tampered" in audit.audit_workspace(p2).codes

    # 3. Mode C function smuggled into exact-match ledger (is_match=True)
    p3 = small_workspace(work / "q3")
    record_mode_c(p3.parent, FIRST, _sample_verdict(FIRST), b"int f(){return 1;}\n")
    assert "mode-c-quarantine" in audit.audit_workspace(p3).codes

    # 4. Mode C function with a PASS smuggled into VerdictMemo
    p4 = small_workspace(work / "q4")
    record_mode_c(p4.parent, "Fn4", _sample_verdict("Fn4"), b"int f(){return 1;}\n")
    record_entry(p4.parent, "Fn4", LedgerEntry("MODE_C_ACCEPTED", 0.5))
    key = hashlib.sha256(b"smuggled-pass").hexdigest()
    VerdictMemo(p4.parent / "state" / "verdicts").record(
        key, FastVerifyResult("V1", "Fn4", True, True, True, 1.0, 4, 4)
    )
    assert "mode-c-quarantine" in audit.audit_workspace(p4).codes

    # 5. Mode C source leaked into state/best/<slug>.cpp
    p5 = small_workspace(work / "q5")
    src = b"int f(){return 1;}\n"
    record_mode_c(p5.parent, "Fn5", _sample_verdict("Fn5"), src)
    record_entry(p5.parent, "Fn5", LedgerEntry("MODE_C_ACCEPTED", 0.5))
    best = p5.parent / "state" / "best" / f"{slug('Fn5')}.cpp"
    best.parent.mkdir(parents=True, exist_ok=True)
    best.write_bytes(src)
    assert "mode-c-quarantine" in audit.audit_workspace(p5).codes

    # 6. Mode C record pointing into .work/wave/matched
    p6 = small_workspace(work / "q6")
    rec6 = record_mode_c(p6.parent, "Fn6", _sample_verdict("Fn6"), src)
    bad_path = ".work/wave/matched/Fn6.cpp"
    (p6.parent / bad_path).parent.mkdir(parents=True, exist_ok=True)
    (p6.parent / bad_path).write_bytes(src)
    write_json(records_path(p6.parent), {"schema": SCHEMA, "functions": {
        "Fn6": rec6.to_json() | {"source_path": bad_path}
    }})
    assert "mode-c-quarantine" in audit.audit_workspace(p6).codes

    # 7. Invalid metrics (surviving mutant)
    p7 = small_workspace(work / "q7")
    write_json(records_path(p7.parent), {"schema": SCHEMA, "functions": {
        "Fn7": rec6.to_json() | {"mutants_killed": 1, "mutants_total": 2}
    }})
    assert "mode-c-invalid" in audit.audit_workspace(p7).codes


def test_wave_cli_accepts_enable_mode_c_and_bridge_validates(work):
    parser = argparse.ArgumentParser()
    add_wave_command(parser.add_subparsers())
    args = parser.parse_args(["wave", "--project", str(work), "--enable-mode-c"])
    assert args.enable_mode_c is True and args.mode_c_jobs is None
    with pytest.raises(ValueError, match="requires a Mode C jobs file"):
        load_mode_c_hook(work)
