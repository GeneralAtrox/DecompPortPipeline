"""Tests and planted faults for Gate 1 (review-lint acceptance) and Gate 2 (symbol/header binding)."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from compilers.registry import load_registry
from core.onboard.pe_tables import PeTables
from core.wave.check import Build, Program, check_builds
from core.wave.lint_gate import apply_lint_gate, check_source_lint, lint_refusal
from core.wave.orch_loop import match_function
from core.wave.orch_types import FunctionTask, Hooks, OrchSettings, Prepared
from core.wave.profile import WaveProfile, resolve_profile
from core.wave.project import compile_flags
from core.wave.symbol_bind import (
    emit_shared_headers,
    is_placeholder_data_symbol,
    merge_cleanroom_symbols,
    parse_dtk_symbols_txt,
    shared_include_flags,
)
from core.worker.policy import SourcePolicy
from core.worker.sandbox import CheckResult, WorkerTurn
from formats import load_binary
from formats.base import make_slice
from matching.linked_target import LinkedTarget
from matching.multi_ver import CompileJob, load_object, run_compiler
from matching.variant_compile import MatchGoal


# --- Gate 1: review-lint planted faults & positive controls ------------------------------------


@pytest.mark.parametrize(
    "label,code",
    [
        ("reinterpret_cast_table", "int Run() { return *reinterpret_cast<int*>(0x00c12000); }"),
        ("static_cast", "int Run(void* ptr) { return *static_cast<int*>(ptr); }"),
        ("c_scalar_cast", "int Run(float val) { return (int)val; }"),
        ("c_pointer_cast", "int Run(void* ptr) { return *(int*)ptr; }"),
        ("functional_cast", "int Run(float val) { return int(val); }"),
        ("extern_in_cpp", 'extern "C" int Helper();\nint Run() { return Helper(); }'),
        ("pragma_in_cpp", "#pragma optimize(\"\", off)\nint Run() { return 2; }"),
        ("return_zero_literal", "int Run() { return 0; }"),
        ("return_one_literal", "int Run() { return 1; }"),
        ("compare_zero", "int Run(int count) { if (count == 0) return 2; return count; }"),
        ("true_macro", "bool Run() { return TRUE; }"),
        ("literal_bitmask", "int Run(int flags) { return flags & 0x10; }"),
        ("literal_shift", "int Run(int flags) { return flags << 2; }"),
        ("sentinel_literal", "int Run() { return 0x7fffffff; }"),
        ("pi_literal", "float Run() { return 3.14159f; }"),
        ("placeholder_v1", "int Run() { int v1 = 2; return v1; }"),
        ("placeholder_field_0x", "struct Box { int field_0x04; };\nint Run(Box* box) { return box->field_0x04; }"),
        ("placeholder_g_prefix", "int Run() { return g_count; }"),
        ("placeholder_addr_suffix", "int Run() { return Helper_00401230(); }"),
        ("forbidden_comment", "// TODO fix this\nint Run() { return 2; }"),
        ("block_comment", "/* decompiler note */\nint Run() { return 2; }"),
        ("cpp11_auto", "int Run() { auto count = 2; return count; }"),
        ("cpp11_nullptr", "void* Run() { return nullptr; }"),
        ("line_macro", "int Run() { return __LINE__; }"),
        ("backward_goto", "int Run(int n) { retry: n--; if (n > 2) goto retry; return n; }"),
        ("raw_this_arith", "struct S { int Run() { return *(this + 4); } };"),
        ("define_magic", "#define MAX_ITEMS 64\nint Run() { return MAX_ITEMS; }"),
    ],
)
def test_review_lint_rejects_all_planted_faults(label, code):
    hits = check_source_lint(code)
    assert hits, f"planted fault {label!r} survived review-lint"
    verified_result = CheckResult(1.0, True, True, ("B1",), (("k", SimpleNamespace(verified=True)),), "")
    gated = apply_lint_gate(verified_result, code.encode("utf-8"))
    assert not gated.verified, f"apply_lint_gate failed to reject {label!r}"
    assert gated.memo_entries == (), "lint-rejected candidate must not carry cacheable memo entries"
    assert "review-lint rejected" in gated.detail


def test_review_lint_accepts_clean_cpp03_and_valid_comments_and_strings():
    clean = """\
// BW2W120 004334e0 BW2M101 001a2b40
// clang-format off
static const int TableRows[] = {
    2, //
    3, //
};
// clang-format on
long PlatoonAtEase::WinBody_004334E0(int min_count, int max_count)
{
    if (max_count == min_count)
    {
        return max_count;
    }
    return DebugRand(max_count - min_count, "v1 return 0 reinterpret_cast __LINE__", 237) + min_count;
}
"""
    hits = check_source_lint(clean, work_symbol="WinBody_004334E0")
    assert hits == []
    verified_result = CheckResult(1.0, True, True, ("B1",), (("k", SimpleNamespace(verified=True)),), "")
    gated = apply_lint_gate(verified_result, clean.encode("utf-8"), work_symbol="WinBody_004334E0")
    assert gated.verified and len(gated.memo_entries) == 1


def test_review_lint_policy_stamp_separates_verdict_keys():
    assert SourcePolicy(review_lint=True).stamp != SourcePolicy(review_lint=False).stamp
    assert "review_lint" in SourcePolicy(review_lint=True).stamp


def test_orch_6a_rejects_dirty_shortcut_and_6c_closes_after_lint_feedback(tmp_path):
    dirty = "int WinBody_00401000() { return *reinterpret_cast<int*>(0x00c12000); }\n"
    clean = "int WinBody_00401000(int* value_ptr) { return *value_ptr; }\n"
    seen_prompts: list[str] = []

    def check(task: FunctionTask, data: bytes) -> CheckResult:
        raw = CheckResult(1.0, True, True, ("B1",), (("k", SimpleNamespace(verified=True)),), "")
        return apply_lint_gate(raw, data, work_symbol=task.fn_id)

    def worker(task: FunctionTask, req) -> WorkerTurn:
        seen_prompts.append(req.last_detail or "")
        req.sandbox.write_work(clean.encode("utf-8"))
        return WorkerTurn(output_tokens=42)

    task = FunctionTask(
        "WinBody_00401000", (), policy=SourcePolicy(strict_pragmas=True, review_lint=True)
    )
    prepared = Prepared(dirty, "dossier", "", "", {})
    hooks = Hooks(lambda _: prepared, check, worker=worker)
    res = match_function(task, prepared, hooks, OrchSettings(), workspace=tmp_path)
    assert res.entry.outcome == "MATCHED_6C"
    assert res.source == clean.encode("utf-8")
    assert any("review-lint rejected" in p and "C++ cast" in p for p in seen_prompts)


# --- Gate 2: clean-room symbols.txt, placeholder filtering & shared headers --------------------


def test_parse_dtk_symbols_filters_placeholders_and_adds_cdecl_aliases(tmp_path):
    sym_file = tmp_path / "symbols.txt"
    sym_file.write_text(
        "Process = .text:0x10004160; // type:function size:0x10\n"
        "_adler32 = .text:0x10036230; // type:function size:0x12D\n"
        "?DebugGameRand@GRand@@SAJJPADJ@Z = .text:0x00612A50; // type:function\n"
        "str_0x00c1b484 = .rdata:0x00c1b484; // type:object\n"
        "lbl_10051234 = .rdata:0x10051234; // type:label\n"
        "flt_00c1b480 = .rdata:0x00c1b480; // type:object\n",
        encoding="utf-8",
    )
    parsed = parse_dtk_symbols_txt(sym_file)
    assert parsed["Process"] == {0x10004160}
    assert parsed["_Process"] == {0x10004160}
    assert parsed["_adler32"] == {0x10036230}
    assert parsed["?DebugGameRand@GRand@@SAJJPADJ@Z"] == {0x00612A50}
    for bad in ("str_0x00c1b484", "lbl_10051234", "flt_00c1b480"):
        assert bad not in parsed
        assert is_placeholder_data_symbol(bad)

    tables = PeTables(
        globals_by_va={
            0x019503C8: ("GameInstance", "void*", 4),
            0x00C1B484: ("str_0x00c1b484", "char*", 4),
        }
    )
    merged = merge_cleanroom_symbols({"lbl_00c10000": {0xC10000}}, symbols_txt=(sym_file,), pe_tables=tables)
    assert merged["GameInstance"] == (0x019503C8,)
    assert merged["_GameInstance"] == (0x019503C8,)
    assert "str_0x00c1b484" not in merged
    assert "lbl_00c10000" not in merged


def test_emit_shared_headers_and_linked_target_real_vc71_placeholder_and_reloc_proof(tmp_path):
    r = load_registry().resolve("msvc7.1")
    sl_dll = Path(r"D:\OpenBlack2\orig\BW2W120\ScriptLibraryR.dll")
    exe_bin = Path(r"D:\OpenBlack2\orig\BW2W120\white-merged.exe")
    if not (r.toolchain and sl_dll.is_file() and exe_bin.is_file()):
        pytest.skip("msvc7.1 or read-only BW2 target images not present")

    # 1. Shared header eliminates `extern` in .cpp and binds real symbol VA cleanly
    sym_file = tmp_path / "sl_symbols.txt"
    sym_file.write_text("ProcessHelper = .text:0x1000DCC0; // type:function\n", encoding="utf-8")
    inc_dir = tmp_path / "include"
    emit_shared_headers(inc_dir, pe_tables=PeTables(rtti_sizes={"ScriptHost": 16}), symbols_txt=(sym_file,))
    inc_flags = shared_include_flags((inc_dir,), "msvc")

    src = '#include "cleanroom_shared.h"\nint __cdecl WinBody_10004160(int mask) { ProcessHelper(mask); return 0; }\n'
    assert check_source_lint(src, work_symbol="WinBody_10004160") == [(2, "return 0/1: return true/false for booleans or name the value")]

    sl_img = load_binary(sl_dll)
    sl_sec = next(s for s in sl_img.sections if s.executable)
    raw = sl_img.read_va(0x10004160, 16)
    tgt = make_slice("x86_32", sl_sec, raw, 0x10004160, "WinBody_10004160", (), "BW2W120", sl_dll.name, linked=True)
    flags = compile_flags(("/nologo", "/MT", "/O2", "/G7", "/GS", "/EHsc", "/GR-", *inc_flags), "msvc")
    job = CompileJob(r.toolchain, flags, "hdr-test", tgt, source_name="process.cpp")
    out_dir = tmp_path / "build"
    out_dir.mkdir()
    obj = run_compiler(job, src.encode("utf-8"), out_dir)
    unit = load_object(obj, "BW2W120")

    # Positive control: right VA in symbols.txt -> strict verified
    good_syms = merge_cleanroom_symbols({}, symbols_txt=(sym_file,))
    lt_good = LinkedTarget(sl_img, {k: set(v) for k, v in good_syms.items()})
    ver_good = MatchGoal(lt_good, "WinBody_10004160", 0x10004160, 16, True).verify(unit)
    assert ver_good.verified and ver_good.exact_bytes and ver_good.exact_relocs

    # Planted fault: wrong callee VA in symbols.txt -> strictly rejected!
    lt_bad = LinkedTarget(sl_img, {"_ProcessHelper": {0x1000EED0}, "ProcessHelper": {0x1000EED0}})
    ver_bad = MatchGoal(lt_bad, "WinBody_10004160", 0x10004160, 16, True).verify(unit)
    assert not ver_bad.verified and not ver_bad.exact_relocs

    # 2. LinkedTarget._name ignores placeholder `str_0x00c1b484` so .rdata string matches by content!
    exe_img = load_binary(exe_bin)
    exe_sec = next(s for s in exe_img.sections if s.executable)
    raw14 = exe_img.read_va(0x004334E0, 57)
    src14 = (
        "struct GRand { static long __cdecl DebugGameRand(long range, char* file, long line); };\n"
        "struct PlatoonInfo { char reserved[28]; long minMembers; long maxMembers; };\n"
        "struct PlatoonAtEaseBehaviour { void* vtable; PlatoonInfo* info; long WinBody_004334E0(); };\n"
        "long PlatoonAtEaseBehaviour::WinBody_004334E0() {\n"
        "  if (info->maxMembers == info->minMembers) return info->maxMembers;\n"
        '  return GRand::DebugGameRand(info->maxMembers - info->minMembers, '
        '"E:\\\\builds\\\\1448.0.63122\\\\white\\\\PlatoonAtEaseBehaviour.cpp", 237) + info->minMembers;\n'
        "}\n"
    )
    assert check_source_lint(src14, work_symbol="WinBody_004334E0") == []
    tgt14 = make_slice("x86_32", exe_sec, raw14, 0x004334E0, "WinBody_004334E0", (), "BW2W120", exe_bin.name, linked=True)
    job14 = CompileJob(
        r.toolchain,
        compile_flags(("/nologo", "/MT", "/O2", "/G7", "/arch:SSE", "/GR"), "msvc"),
        "hdr-test-14", tgt14, source_name="fn14.cpp",
    )
    out14 = tmp_path / "build14"
    out14.mkdir()
    unit14 = load_object(run_compiler(job14, src14.encode("utf-8"), out14), "BW2W120")
    # Deliberately inject placeholder `str_0x00c1b484` into LinkedTarget.symbols — must NOT break ??_C@ content proof!
    lt14 = LinkedTarget(
        exe_img,
        {
            "?DebugGameRand@GRand@@SAJJPADJ@Z": {0x00612A70},  # wrong VA check first -> wait, let's read actual call VA
            "str_0x00c1b484": {0x00C1B484},
        },
    )
    from arch import get_adapter
    call_va = next(int(i.op_str, 16) for i in get_adapter("x86_32").disasm(raw14, 0x004334E0) if i.mnemonic == "call")
    lt14_ok = LinkedTarget(exe_img, {"?DebugGameRand@GRand@@SAJJPADJ@Z": {call_va}, "str_0x00c1b484": {0x00C1B484}})
    ver14 = MatchGoal(lt14_ok, "WinBody_004334E0", 0x004334E0, 57, True).verify(unit14)
    assert ver14.verified and ver14.exact_bytes and ver14.exact_relocs

    # 3. Clean-room PeTables typed qualified C++ binding (no hand-mangled name needed!):
    pe_ok = PeTables(fn_names_by_va={call_va: "GRand::DebugGameRand(long, char*, long)"})
    syms_q = merge_cleanroom_symbols({"str_0x00c1b484": {0x00C1B484}}, pe_tables=pe_ok)
    assert "cpp:fn:any:nc:ipi::GRand::DebugGameRand" in syms_q
    ver_q = MatchGoal(LinkedTarget(exe_img, syms_q), "WinBody_004334E0", 0x004334E0, 57, True).verify(unit14)
    assert ver_q.verified and ver_q.exact_bytes and ver_q.exact_relocs

    # Planted faults: wrong VA, overloaded (ambiguous) qualified name, and withdrawn VA must all be rejected!
    pe_wrong = PeTables(fn_names_by_va={call_va + 0x10: "GRand::DebugGameRand(long, char*, long)"})
    assert not MatchGoal(LinkedTarget(exe_img, merge_cleanroom_symbols({}, pe_tables=pe_wrong)),
                         "WinBody_004334E0", 0x004334E0, 57, True).verify(unit14).verified
    pe_ambig = PeTables(fn_names_by_va={
        call_va: "GRand::DebugGameRand(long, char*, long)",
        call_va + 0x20: "GRand::DebugGameRand(int, char*, int)",
    })
    assert not any(k.endswith("::GRand::DebugGameRand") for k in merge_cleanroom_symbols({}, pe_tables=pe_ambig))
    pe_withdrawn = PeTables(
        withdrawn_vas=frozenset({call_va}),
        fn_names_by_va={call_va: "GRand::DebugGameRand(long, char*, long)"},
    )
    assert not any(k.endswith("::GRand::DebugGameRand") for k in merge_cleanroom_symbols({}, pe_tables=pe_withdrawn))
