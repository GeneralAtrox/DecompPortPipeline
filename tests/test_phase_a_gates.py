"""Tests and planted faults for Carbon Phase A (P0.1-P0.5 + P1.1)."""
from __future__ import annotations

import base64
import dataclasses
from pathlib import Path

import pytest

from arch import get_adapter
from compilers.registry import load_registry
from core.onboard.pe_tables import PeTables
from core.schema import RelocSite, SliceRecord
from core.wave.lint_gate import apply_lint_gate, check_source_lint
from core.wave.project import compile_flags
from core.wave.symbol_bind import emit_shared_headers, merge_cleanroom_symbols, qualified_cpp_symbols
from core.worker.sandbox import CheckResult, SandboxSession, SessionLimits, WorkerSandbox, WorkerTurn
from formats import load_binary
from formats.base import make_slice
from matching.linked_target import LinkedTarget
from matching.msvc_sym import demangled_cpp_key, msvc_cpp_keys
from matching.multi_ver import CompileJob, _JUDGES, load_object, run_compiler, verifier_stamp
from matching.reloc_compare import RelocComparer
from matching.variant_compile import MatchGoal


# --- P0.1: NEAR_MISS_PLATEAU must NOT abort 6C when best check is lint-rejected ---------------


@pytest.mark.plant
def test_p01_lint_rejection_does_not_plateau_abort_6c():
    starter = b"int Target(void* ptr) { return 2; }\n"
    dirty = b"int Target(void* ptr) { return *reinterpret_cast<int*>(ptr); }\n"
    clean = b"int Target(int* ptr) { return *ptr; }\n"
    sealed = {"check.py": b"", "lean_context.h": b"", "dossier.md": b""}
    with WorkerSandbox(sealed, starter, key="p01") as sb:
        seen_details: list[str] = []

        def check_fn(src: bytes) -> CheckResult:
            if src == starter:
                return CheckResult(0.50, detail="starter mismatch")
            raw = CheckResult(1.0, verified=True, cfg_matches=True, memo_entries=())
            return apply_lint_gate(raw, src)

        def worker(req):
            seen_details.append(req.last_detail)
            if req.attempt == 1:
                req.sandbox.write_work(dirty)
                return WorkerTurn(output_tokens=20)
            assert "review-lint rejected" in req.last_detail
            req.sandbox.write_work(clean)
            return WorkerTurn(output_tokens=20)

        baseline = check_fn(starter)
        assert baseline.match_ratio == 0.50 < 0.85
        sess = SandboxSession(
            sb, worker, check_fn,
            limits=SessionLimits(max_attempts=4, max_stalls=3, plateau_threshold=0.85, handoff_on_plateau=True),
            baseline=baseline,
        )
        res = sess.run()
        assert res.outcome == "MATCHED", f"expected MATCHED on Turn 2, got {res.outcome}: {seen_details}"
        assert res.attempts == 2
        assert res.source == clean


# --- P0.2: verifier_stamp covers lint_gate and symbol_bind ------------------------------------


def test_p02_verifier_stamp_includes_lint_gate_and_symbol_bind():
    assert "wave/lint_gate" in _JUDGES
    assert "wave/symbol_bind" in _JUDGES
    assert len(verifier_stamp()) == 64


# --- P0.4: cpp:: qualified symbol soundness ---------------------------------------------------


@pytest.mark.plant
def test_p04_withdrawn_overload_prevents_false_uniqueness_and_abi_mismatch():
    # Two overloads of Foo::Bar, one withdrawn -> must NOT collapse to unique VA!
    pe = PeTables(
        withdrawn_vas=frozenset({0x401000}),
        fn_names_by_va={
            0x401000: "Foo::Bar(int)",
            0x402000: "Foo::Bar(float)",
        },
        fn_sigs_by_va={
            0x401000: ("thiscall", "0", 4, "void", "void __thiscall Foo::Bar(int)"),
            0x402000: ("thiscall", "0", 4, "void", "void __thiscall Foo::Bar(float)"),
        },
    )
    assert qualified_cpp_symbols(pe) == {}

    # Single non-withdrawn Foo::Bar(float) const -> rejects static/int/void*/non-const attacks!
    pe_one = PeTables(
        fn_names_by_va={0x402000: "Foo::Bar(float) const"},
        fn_sigs_by_va={0x402000: ("thiscall", "0", 4, "void", "void __thiscall Foo::Bar(float) const")},
    )
    q = qualified_cpp_symbols(pe_one)
    assert "cpp:fn:member:thiscall:c:f::Foo::Bar" in q
    # Valid mangled symbol matches:
    assert "cpp:fn:member:thiscall:c:f::Foo::Bar" in msvc_cpp_keys("?Bar@Foo@@QBEXM@Z")
    # Attacks: non-const, static int, member void*, wrong param type -> NONE match the stored key!
    for bad in ("?Bar@Foo@@QAEXM@Z", "?Bar@Foo@@SAXH@Z", "?Bar@Foo@@QAEXPAX@Z", "?Bar@Foo@@QBEXH@Z"):
        assert not any(k in q for k in msvc_cpp_keys(bad)), f"attack {bad} must not bind"
    # Custom calling convention is refused conservatively:
    assert demangled_cpp_key("Foo::Custom(int)", cc="custom", is_free="1") is None


@pytest.mark.plant
def test_p04_is_elsewhere_checks_cpp_data_key():
    from formats.base import BinaryImage, SectionView
    sec = SectionView(".rdata", 0x401000, 8, 0, False, b"\x01\x02\x03\x04\x01\x02\x03\x04", readonly=True)
    img = BinaryImage("test", "x86_32", "pe", (sec,), ())
    lt = LinkedTarget(img, {"cpp:data::Foo::ConstVal": {0x401000}})
    assert not lt._is_elsewhere("?ConstVal@Foo@@2HB", 0x401000)
    assert lt._is_elsewhere("?ConstVal@Foo@@2HB", 0x401004)


# --- P1.1: lint_gate _lex `@`-masking, line splicing, address comments, work_symbol -----------


@pytest.mark.plant
def test_p11_lint_gate_hardening():
    # Pointer C cast on string literal caught via `@` masking:
    assert check_source_lint('void F(char* s); void G() { F((char*)"hello"); }\n')
    # Phase-2 backslash-newline splice caught:
    assert check_source_lint("int G(void* p) { return *re\\\ninterpret_cast<int*>(p); }\n")
    # Uppercase hex and prose-like fake address comments rejected:
    assert check_source_lint("// TODO deadbeef\nint G() { return 2; }\n")
    assert check_source_lint("// NOTE null\nint G() { return 2; }\n")
    assert check_source_lint("// BW2W120 004334E0\nint G() { return 2; }\n")
    # Valid 8-lowercase-hex comment accepted:
    assert check_source_lint("// BW2W120 004334e0 BW2M101 null\nint G() { return 2; }\n") == []
    # Non-synthetic work_symbol ("Type") must NOT mutate unrelated identifiers or bypass lint:
    hits = check_source_lint("int GetScriptType(int a1) { return a1; }\n", work_symbol="Type")
    assert any("placeholder" in msg for _, msg in hits)
    # emit_shared_headers skips type:object symbols in cleanroom_funcs.h:
    assert check_source_lint("int WinBody_00401000(int n) { return n + 2; }\n", work_symbol="WinBody_00401000") == []


def test_p11_emit_shared_headers_skips_type_object(tmp_path):
    sym = tmp_path / "symbols.txt"
    sym.write_text(
        "Type = .data:0x10093000; // type:object size:0x4\n"
        "Process = .text:0x10004160; // type:function size:0x10\n",
        encoding="utf-8",
    )
    inc = tmp_path / "inc"
    emit_shared_headers(inc, symbols_txt=(sym,))
    funcs_h = (inc / "cleanroom_funcs.h").read_text(encoding="utf-8")
    assert "Process" in funcs_h
    assert "Type" not in funcs_h


def test_p03_pe_indexed_build_does_not_call_ps2_check_indexed_source(monkeypatch, tmp_path):
    """P0.3: PE indexed build skips PS2 check_indexed_source when review_lint handles lint,
    while preserving address-in-source enforcement when review_lint is off."""
    from core.wave import check as wave_check
    from core.worker.policy import SourcePolicy
    from formats.base import SectionView
    from matching.fast_verify import VerifyReport

    calls = {"ps2_check": 0}

    def track_call(*_a, **_kw):
        calls["ps2_check"] += 1

    monkeypatch.setattr("core.onboard.indexed_inputs.check_indexed_source", track_call)
    monkeypatch.setattr(wave_check, "run_compiler", lambda _job, _src, folder: folder / "work.obj")
    monkeypatch.setattr(wave_check, "load_object", lambda _p, _bid: object())
    monkeypatch.setattr(
        wave_check, "verify_object_against_target",
        lambda *_a, **_kw: VerifyReport("BW2", "fn", True, True, True, 1.0, 1, 1),
    )
    monkeypatch.setattr(wave_check, "expansion_refusal", lambda *_a, **_kw: None)

    sec = SectionView(".text", 0x401000, 4, 0, True, b"\xc3\x90\x90\x90", readonly=True)
    slc = make_slice("x86_32", sec, b"\xc3", 0x401000, "fn", (), "BW2", "pe", linked=True)
    prog = wave_check.Program(tmp_path / "t.exe", "pe", {}, "k", indexed=True, part="")
    monkeypatch.setattr(wave_check.Program, "target", lambda self: object())
    monkeypatch.setattr(wave_check.Build, "key", lambda self, _s: "k1")
    monkeypatch.setattr(wave_check.Build, "unit_before", lambda self, _s, _f: None)
    monkeypatch.setattr(wave_check.Build, "extra", lambda self, *_a, **_kw: None)
    monkeypatch.setattr(
        wave_check.Build, "goal",
        lambda self: type("G", (), {"compiled_name": lambda self, _u: "fn"})(),
    )
    from core.short_root import DEFAULT_SHORT_ROOT
    job = CompileJob(
        toolchain=type("TC", (), {"stamp": "st", "command": ("cl.exe",)})(),
        flags=("/c",), header_stamp="hs", target=slc,
    )
    # With review_lint=True: apply_lint_gate handles lint without zeroing match_ratio
    bld_lint = wave_check.Build(job, prog, 0x401000, 1, policy=SourcePolicy(review_lint=True))
    _k, rep, err, _tr = wave_check._one(bld_lint, b"void fn() {}\n", DEFAULT_SHORT_ROOT)
    assert err == "" and rep is not None and rep.verified
    assert calls["ps2_check"] == 0

    # With review_lint=False: indexed PE still enforces check_indexed_source (map-functions --plant)
    bld_plain = wave_check.Build(job, prog, 0x401000, 1, policy=SourcePolicy(review_lint=False))
    _k, rep2, err2, _tr = wave_check._one(bld_plain, b"void fn() {}\n", DEFAULT_SHORT_ROOT)
    assert err2 == "" and rep2 is not None and rep2.verified
    assert calls["ps2_check"] == 1


def test_p11_types_header_id_non_empty_with_shared_include_dir(tmp_path):
    from core.onboard.prepare_types import Types

    inc = tmp_path / "inc"
    inc.mkdir()
    (inc / "bw2_types.h").write_text("struct Foo { int x; };\n", encoding="utf-8")
    t1 = Types((inc,), {})
    assert t1.header_id != ""
    (inc / "bw2_types.h").write_text("struct Foo { int x; int y; };\n", encoding="utf-8")
    t2 = Types((inc,), {})
    assert t2.header_id != t1.header_id


# --- P0.5 (Step 1): Linked-PE `_$E*` local atexit thunk proof + all 6 planted faults ----------


def _thunk_site(
    name: str, *, kind: str = "code", section: str | None = ".text$yd", is_local: bool = True,
    addend: int = 0, body: bytes = b"\xb9\x00\x00\x00\x00\xe9\x00\x00\x00\x00",
    nested: tuple[RelocSite, ...] = (),
) -> RelocSite:
    return RelocSite(
        0x36, "IMAGE_REL_I386_DIR32", kind, name, addend,
        is_local=is_local, target_section=section,
        target_const_bytes_b64=base64.b64encode(body).decode("ascii"),
        target_relocs=nested,
    )


@pytest.mark.plant
def test_p05_linked_atexit_thunk_synthetic_and_planted_faults():
    ad = get_adapter("x86_32")
    from formats.base import SectionView
    sec = SectionView(".text", 0x4336A0, 122, 0, True, b"\x90" * 122, readonly=True)
    t_fn = make_slice("x86_32", sec, b"\x90" * 122, 0x4336A0, "fn", (), "b", "bin", linked=True)
    c_fn = make_slice("x86_32", sec, b"\x90" * 122, 0, "fn", (), "b", "obj", linked=False)
    nested_ok = (
        RelocSite(1, "IMAGE_REL_I386_DIR32", "bss", "?serialiser@S@@3VA@@A"),
        RelocSite(6, "IMAGE_REL_I386_REL32", "address", "??1S@@UAE@XZ"),
    )
    t_ok = _thunk_site("0x00C0A920", section=None, is_local=False, nested=nested_ok)
    c_ok = _thunk_site("_$E2", section=".text$yd", is_local=True, nested=nested_ok)
    assert RelocComparer(ad, ad, (t_fn, c_fn)).difference(t_ok, c_ok) is None

    # Fault 1: wrong destructor target inside thunk
    t_bad_dtor = dataclasses.replace(t_ok, target_relocs=(
        nested_ok[0], RelocSite(6, "IMAGE_REL_I386_REL32", "address", "0x00929FA0"),
    ))
    assert RelocComparer(ad, ad, (t_fn, c_fn)).difference(t_bad_dtor, c_ok) is not None

    # Fault 2: wrong static singleton .bss VA inside thunk
    t_bad_bss = dataclasses.replace(t_ok, target_relocs=(
        RelocSite(1, "IMAGE_REL_I386_DIR32", "bss", "0x0179A999"), nested_ok[1],
    ))
    assert RelocComparer(ad, ad, (t_fn, c_fn)).difference(t_bad_bss, c_ok) is not None

    # Fault 3: perturbed thunk opcode bytes
    t_bad_body = dataclasses.replace(t_ok, target_const_bytes_b64=base64.b64encode(
        b"\xe8\x00\x00\x00\x00\xc3\x90\x90\x90\x90"
    ).decode("ascii"))
    assert RelocComparer(ad, ad, (t_fn, c_fn)).difference(t_bad_body, c_ok) is not None

    # Fault 4: conflicting real symbol at thunk VA (t_address is None)
    t_real_sym = dataclasses.replace(t_ok, target_name="OtherRealFunction")
    assert RelocComparer(ad, ad, (t_fn, c_fn)).difference(t_real_sym, c_ok) is not None

    # Fault 5: aliasing two _$E thunks to one target VA, or non-zero addend
    cmp_alias = RelocComparer(ad, ad, (t_fn, c_fn))
    assert cmp_alias.difference(t_ok, c_ok) is None
    assert cmp_alias.difference(t_ok, dataclasses.replace(c_ok, target_name="_$E3")) is not None
    assert RelocComparer(ad, ad, (t_fn, c_fn)).difference(t_ok, dataclasses.replace(c_ok, addend=4)) is not None

    # Fault 6: _$S* writable data slot against raw linked VA must stay strictly rejected
    t_slot = _thunk_site("0x00C0A920", kind="data", section=None, is_local=False, nested=nested_ok)
    c_slot = _thunk_site("_$S1", kind="data", section=".CRT$XCU", is_local=True, nested=nested_ok)
    assert RelocComparer(ad, ad, (t_fn, c_fn)).difference(t_slot, c_slot) is not None


def test_p05_real_vc71_get_static_serialiser_positive_and_faults(tmp_path):
    r = load_registry().resolve("msvc7.1")
    exe_bin = Path(r"D:\OpenBlack2\orig\BW2W120\white-merged.exe")
    if not (r.toolchain and exe_bin.is_file()):
        pytest.skip("msvc7.1 or read-only BW2 target image not present")

    src = """#define NULL 0
class type_info { public: virtual ~type_info(); const char* raw_name() const; };
class LHSerialiserBase {
public:
    LHSerialiserBase(const char* name, int flags);
    virtual ~LHSerialiserBase();
    virtual void Slot1(); virtual void Slot2(); virtual void Slot3();
    virtual void Slot4(); virtual void Slot5(); virtual void Slot6();
    virtual void Slot7(); virtual void Slot8(); virtual void Slot9();
    virtual void Slot10(); virtual void Slot11();
    unsigned char flags0, flags1, flags2, flags3;
    char pad0[0x20];
    void* ptr28; void* ptr2C; void* ptr30;
    void (*memberFn)();
};
class LHSerialiserWrap : public LHSerialiserBase {
public:
    LHSerialiserWrap(const char* name) : LHSerialiserBase(name, 0) {
        flags0 |= 2; flags2 |= 1; ptr2C = NULL; ptr28 = NULL; ptr30 = NULL;
    }
};
extern "C" void __cdecl MemberData();
class PlatoonAtEaseBehaviour {
public:
    class Serialiser : public LHSerialiserWrap {
    public:
        Serialiser() : LHSerialiserWrap(typeid(PlatoonAtEaseBehaviour).raw_name()) { memberFn = MemberData; }
        virtual void Slot5();
        static Serialiser* GetStaticSerialiser();
    };
};
PlatoonAtEaseBehaviour::Serialiser* PlatoonAtEaseBehaviour::Serialiser::GetStaticSerialiser() {
    static Serialiser serialiser;
    return &serialiser;
}
"""
    exe_img = load_binary(exe_bin)
    exe_sec = next(s for s in exe_img.sections if s.executable)
    raw = exe_img.read_va(0x004336A0, 122)
    sym = "?GetStaticSerialiser@Serialiser@PlatoonAtEaseBehaviour@@SAPAV12@XZ"
    tgt = make_slice("x86_32", exe_sec, raw, 0x004336A0, sym, (), "BW2W120", exe_bin.name, linked=True)
    job = CompileJob(
        r.toolchain, compile_flags(("/nologo", "/MT", "/O2", "/G7", "/arch:SSE", "/GR"), "msvc"),
        "p20", tgt, source_name="p20.cpp",
    )
    out = tmp_path / "b20"
    out.mkdir()
    unit = load_object(run_compiler(job, src.encode("utf-8"), out), "BW2W120")

    base_syms = {
        "??_R0?AVPlatoonAtEaseBehaviour@@@8": {0x00D728C0},
        "??_7Serialiser@PlatoonAtEaseBehaviour@@6B@": {0x00C1B4C0},
        "?raw_name@type_info@@QBEPBDXZ": {0x00AD43C3},
        "??0LHSerialiserBase@@QAE@PBDH@Z": {0x0092CCA0},
        "??1LHSerialiserBase@@UAE@XZ": {0x00929F90},
        "??_GSerialiser@PlatoonAtEaseBehaviour@@UAEPAXI@Z": {0x0084C290},
        "??_ESerialiser@PlatoonAtEaseBehaviour@@UAEPAXI@Z": {0x0084C290},
        "?Slot1@LHSerialiserBase@@UAEXXZ": {0x006D1090},
        "?Slot2@LHSerialiserBase@@UAEXXZ": {0x006D10A0},
        "?Slot3@LHSerialiserBase@@UAEXXZ": {0x009AF300},
        "?Slot4@LHSerialiserBase@@UAEXXZ": {0x0092A0D0},
        "?Slot5@Serialiser@PlatoonAtEaseBehaviour@@UAEXXZ": {0x00433830},
        "?Slot6@LHSerialiserBase@@UAEXXZ": {0x0092B350},
        "?Slot7@LHSerialiserBase@@UAEXXZ": {0x0092A1B0},
        "?Slot8@LHSerialiserBase@@UAEXXZ": {0x0092AE00},
        "?Slot9@LHSerialiserBase@@UAEXXZ": {0x0092ADC0},
        "?Slot10@LHSerialiserBase@@UAEXXZ": {0x0092ABA0},
        "?Slot11@LHSerialiserBase@@UAEXXZ": {0x0092B500},
        "_MemberData": {0x00433C30},
        "_atexit": {0x00AD4844},
        "?serialiser@?1??GetStaticSerialiser@Serialiser@PlatoonAtEaseBehaviour@@SAPAV23@XZ@4V23@A": {0x0179A098},
        "?$S1@?1??GetStaticSerialiser@Serialiser@PlatoonAtEaseBehaviour@@SAPAV23@XZ@4IA": {0x0179A0D0},
    }
    ver_ok = MatchGoal(LinkedTarget(exe_img, base_syms), sym, 0x004336A0, 122, True).verify(unit, compiled_symbol=sym)
    assert ver_ok.verified and ver_ok.exact_bytes and ver_ok.exact_relocs, ver_ok.reloc_mismatches

    # Real-compiler planted faults:
    # 1. Wrong destructor VA inside _$E2 -> rejected
    bad_dtor = dict(base_syms, **{"??1LHSerialiserBase@@UAE@XZ": {0x00929FA0}})
    assert not MatchGoal(LinkedTarget(exe_img, bad_dtor), sym, 0x004336A0, 122, True).verify(unit, compiled_symbol=sym).verified
    # 2. Conflicting real symbol at 0x00C0A920 -> rejected
    bad_sym = dict(base_syms, **{"OtherRealFunc": {0x00C0A920}})
    assert not MatchGoal(LinkedTarget(exe_img, bad_sym), sym, 0x004336A0, 122, True).verify(unit, compiled_symbol=sym).verified
    # 3. Shorter known symbol size at 0x00C0A920 -> rejected by LinkedTarget size-floor guard
    lt_short = LinkedTarget(exe_img, base_syms, sizes=[(0x00C0A920, "fn_00C0A920", 4)])
    assert not MatchGoal(lt_short, sym, 0x004336A0, 122, True).verify(unit, compiled_symbol=sym).verified
