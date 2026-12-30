"""Compile-only checks of declaration windows and the 6C retry boundary."""
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from time import perf_counter
from unittest.mock import Mock

import pytest

from compilers.registry import load_registry
from core.headers.requests import enqueue_request, resolve_window
from core.schema import PAD_NAME
from core.wave.orch_attempts import AttemptLedger, AttemptRecord
from core.wave.orch import Orchestrator
from core.wave.orch_loop import Match, match_function
from core.wave.orch_types import Candidate, FunctionTask, Hooks, LedgerEntry, OrchSettings, Prepared
from core.worker.sandbox import CheckResult, SourceRefused, WorkerSandbox
from core.worker.sealed_text import SealedText
from matching.doctor import subtier_6d as tier
from matching.doctor.doctor_fixtures import MSVC_FLAGS, MSVC_ROOT, _WINDOW_SOURCE, goal_of, msvc, window_site
from matching.doctor.tiebreak_solver import (
    BuildProbe, is_mod64_sensitive, is_mod64_tie_compiler, solve_builds,
    solve_decl_window, with_padding,
)
from matching.fast_verify import VerifyReport
from matching.multi_ver import Toolchain
from matching.variant_compile import CompilerBackend, FunctionBackend, VariantResult
from modes.mode_a.lint import lint_source

_PLAIN = "int f(int k) { return k * 3 + 8; }"


def _backend(version, mode="/TP"):
    if version == "14.44":
        paths = Path("C:/Program Files/Microsoft Visual Studio").glob(
            "*/*/VC/Tools/MSVC/14.44.*/bin/Hostx64/x86/cl.exe")
        path = next(paths, None)
        if not path:
            pytest.skip("MSVC 14.44 absent")
        return CompilerBackend(Toolchain((path,)), ("/c", "/Gy", "/GL-", mode, "{src}", "/Fo{obj}"))
    if (MSVC_ROOT / version / "cl.exe").is_file():
        toolchain = msvc(version).toolchain
    else:
        toolchain = load_registry().resolve("msvc" + version).toolchain
        if not toolchain:
            registry = load_registry(config="D:/DecompilePipeline/config.local.json")
            toolchain = registry.resolve("msvc" + version).toolchain
    if not toolchain:
        pytest.skip("MSVC " + version + " absent")
    return CompilerBackend(toolchain, (*MSVC_FLAGS, mode, "/GL-"))


def _measure(backend, source, symbol, expected):
    before = backend.invocations
    start = perf_counter()
    assert is_mod64_sensitive(source, backend, symbol) is expected
    calls = backend.invocations - before
    print(f"sensitive={expected} {calls} calls {perf_counter()-start:.3f}s")
    assert calls <= 2
    return calls


@pytest.mark.parametrize("version,mode,own", [
    ("6.5", "/TC", 7), ("6.5", "/TP", 0),
    ("7.0", "/TC", 63), ("7.0", "/TP", 60),
    ("7.1", "/TC", 53), ("7.1", "/TP", 61),
])
def test_real_windows(version, mode, own):
    # Align each front end's starting symbol number to the same window boundary.
    backend = _backend(version, mode)
    source = _WINDOW_SOURCE
    if mode == "/TC":
        source = source.replace("extern Item", "extern struct Item")
    source = "".join(f"struct Own{i};" for i in range(own)) + "\n" + source
    goal = goal_of(backend.compile_one(with_padding(source, 13, "f")), "f")
    assert not goal.verify(backend.compile_one(source)).verified
    assert _measure(backend, source, goal.symbol, True)
    assert _measure(backend, _PLAIN, "f", False)
    found = solve_builds([BuildProbe("b", own, backend, goal, source)], window_site())
    assert found.confirmed and found.padding == 13
    assert found.request.synthetic_pad and found.request.kind == "decl_count_window"


@pytest.mark.parametrize("mode", ["/TC", "/TP"])
def test_modern_compiler_skips_even_first_batch(mode):
    backend = _backend("14.44", mode)
    assert backend.compile_one(_PLAIN)
    assert _measure(backend, _PLAIN, "f", False) == 0


def test_family_and_ltcg():
    for compiler in ("msvc6.5_sp5", "msvc7.0", "msvc7.1_sp1"):
        assert is_mod64_tie_compiler(compiler)
        assert not is_mod64_tie_compiler(compiler, ltcg=True)
    for compiler in ("msvc7.1 /GL", "msvc7.2", "msvc8.0", "msvc14.44", "gcc", "shc", "mwcc"):
        assert not is_mod64_tie_compiler(compiler)
    backend = _backend("7.1")
    backend.flags = (*backend.flags, "/GL")
    assert not is_mod64_sensitive(_PLAIN, backend, "f")
    assert backend.invocations == 0


def test_odd_stride_finds_one_rare_residue():
    def compile_one(source):
        gap = int("_dp_gap1;" in source)
        assert source.count("_f(int ") == 64 and source.count("struct _dp_gap") == 63 * gap
        def record(name):
            index = int(name.split("copy")[1].split("_")[0])
            code = bytes([(index * (2 + gap)) % 64 == 63])
            return SimpleNamespace(arch="x86_32", raw_bytes=code, relocs=())
        symbols = [SimpleNamespace(name=f"__dp_copy{i}_f", is_function=True, section_index=i)
                   for i in range(64)]
        return SimpleNamespace(symbols=symbols, slice_symbol=record)
    assert _measure(FunctionBackend(compile_one), _PLAIN, "f", True) == 2


def test_sibling_rejects_entire_window():
    backend = _backend("7.1")
    body = _WINDOW_SOURCE[_WINDOW_SOURCE.index("int f(int k)"):]
    source = _WINDOW_SOURCE + body.replace("int f(", "int sibling(")
    target = goal_of(backend.compile_one(with_padding(source, 13, "f")), "f")
    sibling = goal_of(backend.compile_one(source), "sibling")
    probe = BuildProbe("b", 0, backend, target, source)
    assert 13 in solve_builds([probe]).window
    assert not sibling.verify(backend.compile_one(with_padding(source, 13, "f"))).verified
    guarded = solve_builds([probe], sibling_goals=[("b", sibling)])
    assert not guarded.solvable and not guarded.window and not guarded.request


def test_synthetic_refusals():
    source = with_padding(_PLAIN, 1, "f")
    assert PAD_NAME in source and not lint_source(source).passed
    with pytest.raises(ValueError):
        tier.Proposal(source)
    with WorkerSandbox(Prepared(_PLAIN, "", "", "").sealed_files(), _PLAIN, key="window") as sandbox:
        with pytest.raises(SourceRefused):
            sandbox.write_work(source)
            sandbox.read_submission()
    request = solve_decl_window({"b": 0}, {"b": [1]}, site=window_site()).request
    with pytest.raises(ValueError):
        replace(request, synthetic_pad=False)


@pytest.mark.parametrize("fault", ["global", "immediate", "verified", "insensitive", "sensitive"])
def test_permuter_precedes_gate(monkeypatch, fault):
    report = VerifyReport("b", "f", False, True, False, .8, 8, 8,
                          diff_lines=("! 0 mov eax, ecx | 0 mov edx, ecx  register",))
    if fault == "global":
        report = replace(report, exact_relocs=False, reloc_mismatches=("wrong symbol",))
    if fault == "immediate":
        report = replace(report, diff_lines=("! 0 add eax, 8 | 0 add eax, 9  operand",))
    assert tier._is_tied(report) == (fault not in ("global", "immediate"))
    result = VariantResult(_PLAIN, "single", report)
    done = SimpleNamespace(source=_PLAIN, start=result, result=result, verified=fault == "verified",
                           stage="none", closed_by=None)
    monkeypatch.setattr(tier, "permute_near_miss", lambda *a, **kw: done)
    gate = Mock(return_value=fault == "sensitive")
    solver = Mock(return_value=replace(solve_decl_window({"b": 0}, {"b": [13]}, site=window_site()),
                                       confirmed=True))
    monkeypatch.setattr(tier, "is_mod64_sensitive", gate)
    monkeypatch.setattr(tier, "solve_builds", solver)
    build = tier.BuildInput("b", FunctionBackend(None), SimpleNamespace(symbol="f", va=0))
    offered = list(tier.proposals(_PLAIN, [build], arch="x86_32", compiler="msvc7.1"))
    assert gate.call_count == int(fault in ("sensitive", "insensitive"))
    assert solver.call_count == int(fault == "sensitive")
    assert all(PAD_NAME not in p.source for p in offered)
    assert bool(offered[-1].request) == (fault == "sensitive")


def test_retry_tracks_sealed_context(work):
    request = solve_decl_window({"b": 0}, {"b": [13]}, site=window_site()).request
    enqueue_request(work, request)
    task = FunctionTask("f", header_wave_id="same")
    prepared = Prepared(_PLAIN, "", "struct A;", "")
    check = CheckResult(.6)
    hooks = Hooks(lambda _: prepared, lambda *_: check, worker=Mock(side_effect=AssertionError),
                  subtier_6d=Mock(return_value=None))
    match = Match(LedgerEntry("HEADER_REQUEST", .6, reason=request.request_id, padding_count=13),
                  best_source=_PLAIN.encode(), best_check=check)
    ledger = AttemptLedger(work)
    record = ledger.save(task, match, hooks)
    assert record.tie_window_blocked and record.context_hash
    old = record.to_json()
    del old["context_hash"], old["tie_window_blocked"]
    assert not AttemptRecord.from_json(old).tie_window_blocked
    resume = AttemptLedger(work).resume(task, hooks)
    assert resume.or_from(Candidate(b"better", CheckResult(.7))).exhausted_6c
    host = Orchestrator(hooks, work)
    for _ in range(2):
        result = host.run_wave([task], skip_calibrate=True).entries["f"]
        assert not result.attempts and result.match_ratio == .6
    hooks.worker.assert_not_called()
    hooks.subtier_6d.assert_not_called()
    match_function(task, replace(prepared, starter="int f() { return 1; }"), hooks,
                   OrchSettings(), workspace=work, start=resume.start,
                   exhausted_6c=resume.exhausted_6c, exhausted_6d=resume.exhausted_6d)
    hooks.subtier_6d.assert_called_once()
    resolve_window(work, request.request_id, " ".join(f"class Descriptor{i};" for i in range(13)))
    assert not ledger.resume(replace(task, header_wave_id="promoted"), hooks).exhausted_6c
    assert not ledger.resume(task, replace(hooks, scope_keys=lambda _: {"b": "new"})).exhausted_6c
    unknown = replace(task, header_wave_id="")
    ledger.save(unknown, match, hooks)
    assert not ledger.resume(unknown, hooks).exhausted_6c
    prepared = replace(prepared, lean_context="struct A; struct B;")
    assert not ledger.resume(task, hooks).exhausted_6c


@pytest.mark.parametrize("mode", ["/TP", "/TC"])
@pytest.mark.parametrize("case", ["enum", "guard", "external", "linkage"])
def test_independent_declarations(work, mode, case):
    backend = _backend("7.1", mode)
    source = _WINDOW_SOURCE
    if mode == "/TC":
        source = source.replace("extern Item", "extern struct Item")
    if case == "enum":
        source = "enum Kind { KIND_A, KIND_B };\n" + source.replace("int i = 0", "int i = KIND_A")
    elif case == "guard":
        head, body = source.split("int f(int k)")
        header = f"// sealed\n#pragma once\n#ifndef H\n#define H\n{head}\n#endif // H\n"
        backend.sealed_files = (SealedText.of("lean_context.h", header),)
        source = '#include "lean_context.h"\nint f(int k)' + body
    elif case == "linkage":
        source = '#ifdef __cplusplus\nextern "C" {\n#endif\n' + source + '#ifdef __cplusplus\n}\n#endif\n'
    else:
        (work / "project.h").write_text("typedef int ProjInt;\n")
        backend.flags += ("-I" + str(work),)
        source = "#include <project.h>\n" + source.replace("f(int k)", "f(ProjInt k)")
    assert backend.compile_one(source)
    _measure(backend, source, "f", True)


@pytest.mark.parametrize("scope", ['extern "C"', "namespace Example"])
def test_scoped_declarations(scope):
    backend = _backend("7.1")
    source = f"{scope} {{\n{_WINDOW_SOURCE}\n}}"
    assert backend.compile_one(source)
    _measure(backend, source, "f", True)


@pytest.mark.parametrize("version", ["7.0", "7.1"])
@pytest.mark.parametrize("sealed", [False, True])
def test_vc7_window_proposal_at_definition(version, sealed, monkeypatch):
    backend = _backend(version)
    source = _WINDOW_SOURCE
    goal = goal_of(backend.compile_one(with_padding(source, 13, "f", "Item")), "f")
    if sealed:
        head, body = source.split("int f(int k)")
        backend.sealed_files = (SealedText.of("lean_context.h", "#pragma once\n" + head),)
        source = '#include "lean_context.h"\nint f(int k)' + body
    assert tier._swapped_loads(goal.verify(backend.compile_one(source)))
    batches = Mock(wraps=backend.compile_each)
    monkeypatch.setattr(backend, "compile_each", batches)
    build = tier.BuildInput("b", backend, goal)
    offers = list(tier.proposals(source, [build], arch="x86_32", compiler="msvc" + version, deadline_s=0))
    request = offers[-1].request
    assert request and request.target_type == "Item" and offers[-1].source == source
    padded = [s for call in batches.call_args_list for s in call.args[0] if PAD_NAME in s]
    assert len(padded) == 63
    assert all(s.index("struct Hero;") < s.index(PAD_NAME) < s.index("struct Item") for s in padded)


def test_proposals_guard_sibling():
    backend = _backend("7.1")
    body = _WINDOW_SOURCE[_WINDOW_SOURCE.index("int f(int k)"):]
    source = _WINDOW_SOURCE + body.replace("int f(", "int sibling(")
    target = goal_of(backend.compile_one(with_padding(source, 13, "f", "Item")), "f")
    sibling = goal_of(backend.compile_one(source), "sibling")
    build = tier.BuildInput("b", backend, target)
    def requests(goals):
        return [p.request for p in tier.proposals(source, [build], arch="x86_32", compiler="msvc7.1",
                                                sibling_goals=goals, deadline_s=0) if p.request]
    assert requests([])
    assert not requests([("b", sibling)])


def test_wave_guards_separately_matched_sibling(work, monkeypatch):
    from core.wave import project
    from core.wave.orch_matched import MatchedSources
    from core.wave.orch_support import record_entry
    from core.wave.wave_fixture import small_spec

    _backend("6.5")
    head, body = _WINDOW_SOURCE.split("int f(int k)")
    source = '#include "lean_context.h"\nint f(int k)' + body
    other = source.replace("int f(", "int sibling(")
    wanted = with_padding(_WINDOW_SOURCE, 13, "f", "Item")
    spec = small_spec(work / "first", wanted, source, lean=head, unit="item.cpp")
    sib = small_spec(work / "second", _WINDOW_SOURCE.replace("int f(", "int sibling("), other,
                     lean=head, unit="item.cpp", symbol="?sibling@@YAHH@Z")
    hooks = project.wave_hooks({spec.task.fn_id: spec, sib.task.fn_id: sib}, workspace=work)
    monkeypatch.setattr(project, "proposals", lambda *a, **kw: tier.proposals(*a, **kw, deadline_s=0))
    checked = hooks.check(spec.task, source.encode())
    assert hooks.subtier_6d(spec.task, source.encode(), checked).request
    matched = hooks.check(sib.task, other.encode())
    assert matched.verified
    path, digest = MatchedSources(work).save(sib.task.fn_id, other.encode())
    record_entry(work, sib.task.fn_id, LedgerEntry("MATCHED_6A", 1., matched.builds,
                                                  matched_source_path=path, source_sha256=digest))
    assert not hooks.subtier_6d(spec.task, source.encode(), checked).request


def test_sealed_declarations_are_independent_in_batches():
    head, body = _WINDOW_SOURCE.split("int f(int k)")
    backend = _backend("7.1")
    backend.sealed_files = (SealedText.of("lean_context.h", head),)
    backend.flags = tuple(flag for flag in backend.flags if flag != "/Gy")
    source = '#include "lean_context.h"\nint f(int k)' + body
    assert _measure(backend, source, "f", True)
    assert "/Gy" not in backend.flags


@pytest.mark.parametrize("change", [("left", "right"), ("8", "9")])
def test_real_wrong_reference_or_literal(change):
    backend = _backend("7.1")
    source = "extern int left, right; int f() { return left + 8; }"
    goal = goal_of(backend.compile_one(source), "f")
    changed = source.replace("return left + 8", "return left + 8".replace(*change))
    report = goal.verify(backend.compile_one(changed))
    assert report.target_size == report.compiled_size and not report.verified
    assert not tier._is_tied(report)
    build = tier.BuildInput("b", backend, goal)
    offers = list(tier.proposals(changed, [build], arch="x86_32", compiler="msvc7.1", deadline_s=0))
    assert offers and not any(offer.request for offer in offers)
