"""Synthetic modern MSVC listings, compile-only C++ rewrite checks and constant proofs."""
from __future__ import annotations

import math
import struct
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from matching.doctor import rewrites_loop as loop
from matching.doctor import subtier_6d
from matching.cxx_types import TypedFunction
from matching.doctor.doctor import classify_diff
from matching.doctor.doctor_fixtures import msvc
from matching.dossier_constants import explain_constants
from matching.fast_verify import VerifyReport
from matching.mismatch import MismatchClass
from matching.multi_ver import CompileError
from matching.doctor.permuter_steerer import Steerer
from matching.doctor.rewrites_data import reg_swap
from matching.variant_compile import VariantResult
from symbols.plant_report import PlantReport, judge_plants

_SOURCE = "int f(int x, int n) { __m128 v; return x+n; }"
_REPORT = VerifyReport(
    "test", "f", False, True, False, 0.8, 12, 12,
    diff_lines=(
        "! 0 mov eax, ebx | 0 push ebx  register",
        "! 2 add eax, ecx | 1 and esp, 0xfffffff0  other",
        "  4 sub esp, 0x80 | 4 sub esp, 0x80",
    ),
    mismatch_class=MismatchClass(frame_layout=True, schedule_perm=True),
)


def _padding(compiler: str) -> bool:
    """An exact single-build result is eligible for a window search on VC6 only."""
    text = "int f(){return 1;}"
    report = VerifyReport("b", "f", True, True, True, 1.0, 8, 8)
    result = VariantResult(text, "single", report)
    done = SimpleNamespace(source=text, closed_by="test", start=result, result=result)
    build = subtier_6d.BuildInput("b", None, SimpleNamespace(symbol="f", va=0))
    with patch.object(subtier_6d, "permute_near_miss", return_value=done), \
            patch.object(subtier_6d, "solve_builds", return_value=SimpleNamespace(confirmed=False)) as solver:
        list(subtier_6d.proposals(text, [build], arch="x86_32", compiler=compiler))
        return solver.called


def _function(body: str) -> TypedFunction:
    return TypedFunction("int f(int x, int n) {" + body + "}", "f")


def _compiles(fn: TypedFunction, edits, needle: str) -> bool:
    text = fn.with_edits(edits)
    if not text or needle not in text:
        return False
    try:
        return bool(TypedFunction(text, "f").body and msvc().compile_one(text))
    except CompileError:
        return False


def modern_plants() -> PlantReport:
    def diagnoses(compiler, arch="x86_32", ltcg=False, report=_REPORT, source=_SOURCE):
        return {d.shape: d.evidence for d in classify_diff(
            report, source, arch=arch, compiler=compiler, ltcg=ltcg
        )}

    modern = {"frame_layout", "schedule_perm", "ltcg_ebx"}
    faults = {
        "VC6 modern pack": bool(modern & diagnoses("msvc6.5_sp5", ltcg=True).keys()),
        "MWCC modern pack": bool(modern & diagnoses("mwcc_2.4", "ppc_32_be", True).keys()),
        "Saturn modern pack": bool(diagnoses("sh2", "sh2", True)),
        "plain EBX": "ltcg_ebx" in diagnoses("msvc7.1"),
        "unaligned EBX": "ltcg_ebx" in diagnoses("msvc7.1", ltcg=True, source="int f(){return 1;}"),
        "VC7 padding": _padding("msvc7.1"),
        "VC10 padding": _padding("msvc10.0"),
        "continue skips increment": any(loop.loop_swap(_function("for(;x<n;x++){continue;}return x;"))),
        "one use barrier": any(loop.local_ref_barrier(_function("int y=x; return y;"))),
        "const barrier": any(loop.local_ref_barrier(_function("const int y=x; return y+y;"))),
        "other mask": any(loop.bit_test(_function("return (x & (3 << n)) != 0;"))),
        "side effects in place": any("++" in e[2] and "+=" in e[2]
                                     for edits in reg_swap(_function("p[x++] = p[x++] + n;return x;")) for e in edits),
    }
    for init in ("int k=0, y=0", "int* y=p", "int (y)=0"):
        fn = _function("int* p=&x; int y=x; for(" + init + ";n>0;--n){++y;} return y+y;")
        faults["barrier shadows " + init] = any(loop.local_ref_barrier(fn))
    large = replace(_REPORT, diff_lines=tuple(s.replace("0x80", "0x84") for s in _REPORT.diff_lines))
    local = "int f(int x) { int y=x; return y+y; }"
    search = Steerer("f", "x86_32", "msvc7.1")
    list(search.candidates(local, _REPORT))
    faults["barrier before 6D"] = "local_ref_barrier" in diagnoses("msvc7.1", source=local)
    controls = {
        "barrier in 6D": "local_ref_barrier" in search.shapes.values(),
        "VC6 padding": _padding("msvc6.5_sp5"),
        "VC7 small frame": "first IL use" in diagnoses("msvc7.0").get("frame_layout", ""),
        "VC8 large frame": "density" in diagnoses("msvc8.0", report=large).get("frame_layout", ""),
        "VC10 CSE": "0x400/0x800" in diagnoses("msvc10.0").get("schedule_perm", ""),
        "Xenon CSE": "schedule_perm" in diagnoses("x360_1600_11886", "ppc_xenon_be"),
        "VC7.1 /GL": modern <= diagnoses("msvc7.1", ltcg=True).keys(),
    }
    for rewrite, body, wanted in (
        (loop.loop_swap, "for(int i=0;i<n;++i) {x+=i;}return x;", "while (i<n)"),
        (loop.loop_swap, "while(n--) ++x;return x;", "for (; n--; )"),
        (loop.bit_test, "return (x & (1 << n)) != 0;", "(bool)((x >> n) & 1)"),
        (loop.bit_test, "return (bool)((x >> n) & 1);", "(x & (1 << n)) != 0"),
        (loop.local_ref_barrier, "int y=x; y+=n;return y;", "int& ref = y;"),
        (loop.local_ref_barrier, "int y=x; for(int k=y;k<n;++k){y+=k;} return y;", "for(int k=ref;"),
        (reg_swap, "x = x + n;return x;", "x += n;"),
    ):
        fn = _function(body)
        controls[wanted] = any(_compiles(fn, edits, wanted) for edits in rewrite(fn))
    return judge_plants(faults, controls)


def constant_plants() -> PlantReport:
    def single(x):
        return struct.unpack("f", struct.pack("f", x))[0]

    faults, controls = {}, {}
    for width, cast, suffix in ((32, single, "f"), (64, float, "")):
        for value, expr in (
            (9, "A * A"), (1 / 3, f"1.0{suffix} / A"),
            (30 * cast(cast(math.pi) / 180), f"deg * (pi / 180.0{suffix})"),
            (-3, "-A"), (27, "deg - A"), (33, "A + deg"),
        ):
            hints = explain_constants([(cast(value), width)], {"A": 3, "deg": 30})
            controls[f"{expr} {width}"] = any(f"{expr} [float{width}, exact]" in h for h in hints)
        ulp = 2 ** (-23 if width == 32 else -52)
        for n in (1, 4, 5):
            hints = explain_constants([(1 + n * ulp, width)], {"One": 1})
            if n == 5:
                faults[f"five ULP {width}"] = bool(hints)
            else:
                controls[f"{n} ULP {width}"] = any(f"{n} ULP" in h for h in hints)
    faults["nonfinite"] = bool(explain_constants([math.inf, math.nan], {"Zero": 0}))
    return judge_plants(faults, controls)
