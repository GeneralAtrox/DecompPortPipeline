"""Synthetic translation units only. Compile to COFF, never link or run them."""
from __future__ import annotations

import re
import subprocess
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from compilers.registry import load_registry
from formats.coff_object import parse_coff_object
from matching.doctor.bss_msvc import (
    BssDecl, c1_bss_key, diagnose_bss_order_mismatch, predict_msvc_bss_order,
)
from matching.doctor.doctor import classify_diff
from matching.doctor.order_solver import bss_variants, solve_msvc_bss_order
from matching.doctor.rules_msvc7 import diagnose_msvc_c2
from matching.fast_verify import VerifyReport
from matching.mismatch import MismatchClass
from modes.mode_a.lint import LintPolicy, lint_source

VC7 = dict(compiler="msvc7.1", c_mode=True, pch=False)
STRICT = LintPolicy(strict_no_quirk_comments=True, allow_tu_local_inline=False)


def _cl(version):
    if version == "msvc14.44":
        for base in ("C:/Program Files", "C:/Program Files (x86)"):
            root = Path(base) / "Microsoft Visual Studio"
            for exe in root.glob("*/*/VC/Tools/MSVC/14.44.*/bin/Hostx64/x86/cl.exe"):
                return exe
    else:
        for config in ("config.local.json", "D:/DecompilePipeline/config.local.json"):
            tool = load_registry(config=config).resolve(version).toolchain
            if tool:
                return tool.binaries[0]
    pytest.skip(f"{version} unavailable")


def _fixture():
    decls = [BssDecl(f"item{i}", 64 if i in (3, 27, 48) else 4,
                     static=i % 7 != 0, zero=i % 7 == 1) for i in range(64)]
    decls += [BssDecl("item72"), BssDecl("item94")]
    decls += [BssDecl(f"counter{i}", function="read", zero=i % 4 == 0) for i in range(12)]
    source, uses = [], []
    for decl in decls:
        if decl.name == "counter0":
            source.append("int read(void) {")
        array = decl.size == 64
        init = (" = {0}" if array else " = 0") if decl.zero else ""
        source.append(("static " if decl.static else "") + "int " + decl.name
                      + ("[16]" if array else "") + init + ";")
        uses.append(decl.name + ("[0]" if array else ""))
    source.append("return " + "+".join(uses) + "; }")
    return decls, "\n".join(source)


def _compile(source, compiler, c_mode):
    with TemporaryDirectory() as temp:
        Path(temp, "unit.c").write_text(source, encoding="ascii")
        run = subprocess.run([_cl(compiler), "/TC" if c_mode else "/TP", "/Od", "/c", "unit.c"],
                             cwd=temp, capture_output=True, check=True)
        version = {"msvc7.0": "13.00.9466", "msvc7.1": "13.10.3077", "msvc14.44": "19.44."}[compiler]
        assert version.encode() in run.stderr + run.stdout
        return parse_coff_object(Path(temp, "unit.obj").read_bytes())


@pytest.mark.parametrize("compiler", ["msvc7.0", "msvc7.1", "msvc14.44"])
@pytest.mark.parametrize("c_mode", [True, False], ids=["TC", "TP"])
def test_compiled_layout(compiler, c_mode):
    decls, source = _fixture()
    unit = _compile(source, compiler, c_mode)
    actual, common, comdat = [], set(), []
    for sym in unit.symbols:
        match = re.fullmatch(r"[_?]((?:item|counter)\d+)(?:@.*)?", sym.name)
        if not match:
            continue
        name = match[1]
        if sym.storage_class == "common":
            assert sym.size == 4
            common.add(name)
        else:
            assert sym.section == ".bss"
            if sym.is_comdat:
                assert sym.offset == 0
                comdat.append((sym.section_index, name))
            else:
                actual.append((sym.offset, name))
    predicted = predict_msvc_bss_order(decls, compiler=compiler, c_mode=c_mode, pch=False)
    assert len(actual) + len(common) + len(comdat) == len(decls) == 78
    assert common == set(predicted.common)
    assert len({section for section, _ in comdat}) == len(comdat)
    assert tuple(n for _, n in sorted(comdat)) == predicted.comdat
    assert sorted(actual) == [(predicted.offsets[n], n) for n in predicted.order]


@pytest.mark.parametrize("compiler", ["msvc7.0", "msvc7.1", "msvc14.44"])
@pytest.mark.parametrize("c_mode", [True, False], ids=["TC", "TP"])
def test_compiled_wide_scalars(compiler, c_mode):
    # The VC7 bucket order matches declaration order. Only VC14 backfills the gap at 4.
    source = ("static int b; static double wide; static int tail; static __int64 wide2; static int a; "
              "double read(void){return b+wide+tail+wide2+a;}")
    decls = [BssDecl("b"), BssDecl("wide", 8), BssDecl("tail"), BssDecl("wide2", 8), BssDecl("a")]
    unit = _compile(source, compiler, c_mode)
    actual = {sym.name[1:].partition("@")[0]: sym.offset for sym in unit.symbols
              if sym.section == ".bss" and sym.name.startswith(("_", "?"))}
    offsets = (0, 8, 4, 16, 24) if compiler == "msvc14.44" else (0, 8, 16, 24, 32)
    assert actual == dict(zip((d.name for d in decls), offsets, strict=True))
    assert predict_msvc_bss_order(decls, compiler=compiler, c_mode=c_mode, pch=False).offsets == actual


def test_eight_byte_aggregate_keeps_explicit_alignment():
    decls = [BssDecl("b"), BssDecl("wide", 8, alignment=4)]
    assert predict_msvc_bss_order(decls, **VC7).offsets == {"b": 0, "wide": 4}


@pytest.mark.plant
@pytest.mark.parametrize("plant", ["static int UnusedDummy;",
                                   "int count; inline void _dp_bss_order() { (void)&count; }"])
def test_plant_4_1(plant):
    assert not lint_source(plant, policy=STRICT).passed
    decls = [BssDecl("item72"), BssDecl("item94")]
    target = ("item72", "item94")
    assert decls[0].key == decls[1].key == 225
    diagnosis = diagnose_bss_order_mismatch(decls, target, **VC7)
    assert "swap declarations of item94 and item72" in diagnosis.proposals
    order = solve_msvc_bss_order(decls, target, **VC7)
    source = "static int item72; static int item94; int read(){return item72+item94;}"
    variants = bss_variants(source, order, mode_a=True)
    assert variants == bss_variants(source, order)
    assert variants == [source.replace("item72; static int item94", "item94; static int item72")]
    assert lint_source(variants[0], policy=STRICT).passed
    for proposal in [*variants, *diagnosis.proposals]:
        assert "_dp_" not in proposal and "UnusedDummy" not in proposal


@pytest.mark.plant
def test_plant_4_2_wrong_version():
    decls = [BssDecl("foo"), BssDecl("bar")]
    hashed = predict_msvc_bss_order(decls, **VC7)
    diagnosis = diagnose_bss_order_mismatch(decls, hashed.order, compiler="msvc14.44",
                                            c_mode=True, pch=False)
    assert not diagnosis.matches and not diagnosis.constraints
    assert diagnosis.predicted.order == ("foo", "bar")


@pytest.mark.plant
def test_plant_4_2_zero():
    decls = [BssDecl("bar", zero=True), BssDecl("foo")]
    diagnosis = diagnose_bss_order_mismatch(decls, ("bar", "foo"), **VC7)
    assert not diagnosis.matches and "bar" not in diagnosis.predicted.keys
    assert "bar: remove = 0" in diagnosis.proposals


def test_constraints_and_linkage():
    decls = [BssDecl("bar"), BssDecl("foo")]
    diagnosis = diagnose_bss_order_mismatch(decls, ("foo", "bar"), **VC7)
    assert diagnosis.constraints["foo"] == (0, c1_bss_key("bar"))
    assert "bar: add = 0" in diagnosis.proposals
    assert "foo: make external" in diagnose_bss_order_mismatch(decls, ("bar",), **VC7).proposals
    decls[1] = replace(decls[1], static=False)
    assert "foo: make static" in diagnose_bss_order_mismatch(decls, ("bar", "foo"), **VC7).proposals


def test_vc6_mentions():
    decls = [BssDecl("foo"), BssDecl("bar"), BssDecl("apple")]
    for pch, order in [(False, ("bar", "foo", "apple")), (True, ("apple", "bar", "foo"))]:
        assert predict_msvc_bss_order(decls, compiler="msvc6.5_sp5", c_mode=True, pch=pch).order == order


def _report(*rows, **kwargs):
    lines = []
    for offset, a, b in rows:
        mark, shape = ("! ", "  operands") if a != b else ("  ", "")
        lines.append(f"{mark}{offset:4x} {a} | {offset:4x} {b}{shape}")
    return VerifyReport("test", "_f", False, True, False, .6, 64, 64, diff_lines=tuple(lines), **kwargs)


def _find(report, source="void f(void) {}", compiler="msvc7.1 /O2"):
    return {d.shape: d.evidence for d in diagnose_msvc_c2(report, source, compiler=compiler)}


def test_exit_scratch():
    for x, y in (("cl", "dl"), ("edx", "ecx")):
        row = (0, f"or [eax], {x}", f"or [eax], {y}")
        end = (2, "ret", "ret")
        assert set(_find(_report(row, end))) == {"exit_edx_live"}
        assert not _find(_report(row, (2, "nop", "nop"), end))
        assert not _find(_report((0, f"mov {x}, 1", f"mov {y}, 1"), end))
    sequence = [(0, "mov cl, [eax]", "mov dl, [eax]"), (2, "inc cl", "inc dl"),
                (4, "mov [eax], cl", "mov [eax], dl"), (6, "ret", "ret")]
    assert set(_find(_report(*sequence))) == {"exit_edx_live"}
    sequence[0] = (0, "mov cl, [ebx]", "mov dl, [ebx]")
    assert not _find(_report(*sequence))


def test_inline():
    report = _report(mismatch_class=MismatchClass(inline_budget_or_helper=True))
    source = "int f(int n){start(3); while(n) tick(n--); return finish(n);}"
    evidence = _find(report, source)["inline_cost_postloop"]
    assert "start (constant argument)" in evidence and "finish (post-loop)" in evidence
    assert "tick" not in evidence
    assert not _find(_report(), source)
    assert not _find(report, "int f(int n){return finish(n);}")


def test_priorities():
    source = "int f(int n){int a; int b; while(n--){a=b+7; b=a+7;} return a+b;}"
    for report in (_report(saved_reg_diff=("-esi",)), _report(mismatch_class=MismatchClass(regalloc_only=True))):
        result = _find(report, source)["reg_priority_weight"]
        assert "a tied with b" in result and "7=32" in result
        assert any(d.shape == "reg_priority_weight" for d in
                   classify_diff(report, source, arch="x86_32", compiler="msvc7.1"))
    assert not _find(_report(saved_reg_diff=("+eax",)), source)
    nested = "int f(int n){int a; int b; a=1; while(n){while(n--) b+=b;} return a;}"
    result = _find(_report(saved_reg_diff=("+ebp",)), nested)["reg_priority_weight"]
    assert "b=128" in result and "inverted" in result


@pytest.mark.plant
@pytest.mark.parametrize("source", [
    "int f(int x){return 10+10+x;}",
    "int f(int x,int y){return x+x+y;}",
])
def test_priority_needs_a_declared_tie_or_inversion(source):
    assert "reg_priority_weight" not in _find(_report(saved_reg_diff=("-esi",)), source)


def test_frame():
    start = [(0, "push ebp", "push esi"), (1, "mov ebp, esp", "mov esi, eax")]
    report = _report(*start)
    assert set(_find(report)) == {"align16_ebp_frame"}
    for compiler in ("msvc7.1 /Od", "msvc14.44 /O2", "msvc6.5 /O2"):
        assert not _find(report, compiler=compiler)
    assert not _find(_report(*start, (3, "and esp, 0xfffffff0", "nop")))


def test_tail_merge():
    source = "int f(int a){if(a) return one(); else return two();}"

    def report(size, swap):
        rows = [(0, "je 0x18", "je 0x18")]
        for start in (2, size + 4):
            a, b = ("eax", "ebx") if start == 2 else ("ebx", "eax")
            for i in range(0, size, 5):
                rows.append((start + i, f"mov {a}, 1000", f"mov {b if swap else a}, 1000"))
            end = "jmp 0x30" if start == 2 else "ret"
            rows.append((start + size, end, end))
        return _report(*rows)

    assert set(_find(report(20, True), source)) == {"tail_merge_parity"}
    assert not _find(report(15, True), source)
    assert not _find(report(20, False), source)
