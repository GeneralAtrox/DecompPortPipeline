"""Near misses that the Doctor and the permuter must close: `python -m matching.doctor.doctor_fixtures`.

The x86 ones are compiled by the real MSVC 6 of bw1-decomp, targets as well. The PowerPC ones use
the real `mwcceppc.exe`: DP_MWCCEPPC, else an installed GameCube CodeWarrior under `C:\\Tools\\decomp`.
Where there is none, `ppc_standin` compiles them; its targets have to be the instructions given here,
written out by hand from the PowerPC manual, and closing those shows only that the pipeline works on
PowerPC objects. Either way a PowerPC target has to open with the `cror` or `fmadds` it is about.
"""
from __future__ import annotations

import itertools
import os
import struct
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from core.schema import ChangeEvidence
from core.worker.sealed_text import SealedText
from formats import ObjectUnit
from matching.bench_5ver import BW1
from matching.multi_ver import Toolchain
from matching.doctor.permuter import SpeedReport, measure_speedup, permute_near_miss
from matching.doctor.permuter_batch import symbol_of
from matching.doctor.permuter_steerer import Steerer
from matching.ppc.standin import standin_compile
from matching.doctor.subtier_6d import BuildInput, Proposal, proposals
from matching.doctor.tiebreak_solver import (
    BuildProbe,
    PaddingSite,
    WindowSolution,
    solve_builds,
    solve_decl_window,
    with_padding,
)
from matching.variant_compile import (
    Backend,
    CompilerBackend,
    FunctionBackend,
    MatchGoal,
    judge_alone,
)

MSVC_FLAGS = (
    "/nologo", "/W0", "/O2", "/Og", "/Ob1", "/G6", "/Gy", "/MT", "/GR", "/c", "{src}", "/Fo{obj}",
)  # fmt: skip
MWCC_FLAGS = (
    "-c", "-O4,p", "-proc", "gekko", "-fp", "hard", "-fp_contract", "on", "-lang=c++",
    "{src}", "-o", "{obj}",
)  # fmt: skip
MSVC_ROOT = BW1 / "build/compilers/MSVC"
MWCC_ROOT = Path("C:/Tools/decomp")
MWCC_VERSIONS = ("2.6", "1.2.5", "1.3.2")  # the first that is installed
X86, PPC = ("x86_32", "msvc6.5"), ("ppc_32_be", "mwcc_2.4.7")

_S = "struct S { int a, b, c, d; float x, y; S* n; };\nextern int g(int); extern void h();\n"
_T = (
    "struct T { int a, b, c, d; float x, y; T* n; T* m; short s; int arr[8]; int g1(int);"
    " void h1(); int f(int k, T* p); };\n"
)
_J = (
    "struct I { int a[7]; };\nstruct J : I { int b[6]; static J Infos[]; };\n"
    "struct L { int pad[4]; I* info; int k; int f(int v, L* p); };\n"
    "extern int out(int, int, int);\n"
)
_M = (
    "struct M { long x, z; float y; int MapX() const { return ((unsigned short*)this)[1]; }"
    " int MapZ() const { return ((unsigned short*)this)[3]; }"
    " void SetX(int v) { ((unsigned short*)this)[1] = v; } };\n"
    "extern int ok(int, int); extern void take(const M*, M*);\n"
    "struct T { unsigned size; int f(const M& pos, int n); };\n"
)
_V = "extern int gain;\nstruct V { int a, b, c, d; short s; virtual void v1(int); int f(); };\n"


@dataclass(frozen=True)
class NearMiss:
    """`words` are the instructions that a stand-in's target must consist of. A real compiler's
    target has to start with the first two."""

    name: str
    near: str
    wanted: str
    function: str = "f"
    platform: tuple[str, str] = X86
    words: tuple[int, ...] = ()


NEAR_MISSES = (
    NearMiss(
        "bool-result",
        "int f(int a, int b) { int r = 0; if (a == b) r = 1; return r; }",
        "int f(int a, int b) { return a == b; }",
    ),
    NearMiss(
        "exit-order",
        _S + "int f(int a) { if (a == 3) { h(); return g(1); } else { return g(2); } }",
        _S + "int f(int a) { if (a != 3) { return g(2); } else { h(); return g(1); } }",
    ),
    NearMiss(
        "store-run",
        _S + "void f(S* p, int v, int w) { p->a = v; p->b = w; p->c = 0; p->d = v; }",
        _S + "void f(S* p, int v, int w) { p->c = 0; p->a = v; p->b = w; p->d = v; }",
    ),
    NearMiss(
        "ftol",
        _S + "int f(S* p, int k) { return g(k) + (int)p->x; }",
        _S + "int f(S* p, int k) { int t = (int)p->x; return g(k) + t; }",
    ),
    NearMiss(
        "hoisted-load",
        _S + "int f(S* p) { g(p->a); return g(p->a); }",
        _S + "int f(S* p) { int a = p->a; g(a); return g(a); }",
    ),
    NearMiss(  # `GStreetLantern::SaveObject` of bw1-decomp in small
        "hoisted-load-cast",
        _J + "int L::f(int v, L* p) { int d = p->k - v; int t = (const J*)info - J::Infos;"
        " return out(v, d, t); }",
        _J + "int L::f(int v, L* p) { int d = p->k - v; const J* i = (const J*)info;"
        " return out(v, d, i - J::Infos); }",
    ),
    NearMiss(
        "reg-swap",
        _S + "int f(S* p, S* q) { if (p->a == q->a) return p->b + q->c; return 0; }",
        _S + "int f(S* p, S* q) { if (q->a == p->a) return p->b + q->c; return 0; }",
    ),
    NearMiss(
        "r_self_this",
        _T + "int T::f(int k, T* p) { int i = 0; p->d = ((int)(x * y) & (p->b | m->b));"
        " c = (int)(x * y); return i; }",
        _T + "int T::f(int k, T* p) { T* self = this; int i = 0;"
        " p->d = ((int)(self->x * self->y) & (p->b | self->m->b));"
        " self->c = (int)(self->x * self->y); return i; }",
    ),
    NearMiss(
        "r_store_via_ref",
        _V + "int V::f() { a = s + s * gain; return c; }",
        _V + "int V::f() { { int& r = a; r = s + s * gain; } return c; }",
    ),
    NearMiss(  # `ClearAreaState::FindClearArea` of bw1-decomp in small
        "r_store_via_ref-param",
        _M + "int T::f(const M& pos, int n) { for (int x = 0; x < n; x++) { M c;"
        " c.SetX(pos.MapX() - (size / 2) + x); take(&pos, &c); }"
        " return ok(pos.MapX(), pos.MapZ()); }",
        _M + "int T::f(const M& pos, int n) { const M& p = pos; for (int x = 0; x < n; x++) { M c;"
        " c.SetX(p.MapX() - (size / 2) + x); take(&pos, &c); }"
        " return ok(p.MapX(), p.MapZ()); }",
    ),
    NearMiss(
        "minmax",
        "int f(int a, int b) { return a < b ? a : b; }",
        "int f(int a, int b) { return b < a ? b : a; }",
    ),
    NearMiss(  # fcmpo f1,f2; cror eq,gt,eq; bne; blr; fmr f1,f2; blr
        "ppc_cror",
        "float pick(float a, float b) { if (!(a < b)) return a; return b; }",
        "float pick(float a, float b) { if (a >= b) return a; return b; }",
        "pick", PPC,
        (0xFC011040, 0x4C411382, 0x40820008, 0x4E800020, 0xFC201090, 0x4E800020),
    ),
    NearMiss(  # the same with cror eq,lt,eq
        "ppc_cror_le",
        "float pick(float a, float b) { if (a < b || a == b) return a; return b; }",
        "float pick(float a, float b) { if (a <= b) return a; return b; }",
        "pick", PPC,
        (0xFC011040, 0x4C401382, 0x40820008, 0x4E800020, 0xFC201090, 0x4E800020),
    ),
    NearMiss(  # fmadds f1,f1,f2,f3; blr
        "ppc_fmadds",
        "float mix(float a, float b, float c) { float t = a * b; return t + c; }",
        "float mix(float a, float b, float c) { return a * b + c; }",
        "mix", PPC, (0xEC2118BA, 0x4E800020),
    ),
)  # fmt: skip


@dataclass(frozen=True)
class FixtureResult:
    """`start_ratio` is that of the near miss; the window has the lowest of its builds."""

    name: str
    compiler: str
    start_verified: bool
    start_ratio: float
    verified: bool
    closed_by: str | None
    stage: str
    tried: int
    seconds: float
    llm_tokens: int = 0


def msvc(version: str = "6.5") -> CompilerBackend:
    home = MSVC_ROOT / version
    binaries = tuple(home / name for name in ("cl.exe", "c1xx.dll", "c2.dll"))
    return CompilerBackend(Toolchain(binaries), MSVC_FLAGS)


def has_msvc() -> bool:
    return all((MSVC_ROOT / v / "cl.exe").is_file() for v in ("6.4", "6.5"))


def find_mwcc() -> Path | None:
    """DP_MWCCEPPC, else an installed GameCube compiler; None where there is neither."""
    if path := os.environ.get("DP_MWCCEPPC"):
        return Path(path)
    for version in MWCC_VERSIONS:
        if found := sorted(MWCC_ROOT.glob(f"compilers-*/GC/{version}/mwcceppc.exe")):
            return found[-1]  # the newest set of compilers
    return None


def ppc_compiler() -> tuple[Backend, str]:
    """The PowerPC compiler of this machine, and what it is."""
    if path := find_mwcc():
        backend = CompilerBackend(Toolchain((path,)), MWCC_FLAGS)
        return backend, f"mwcceppc.exe GC {path.parent.name}"
    return FunctionBackend(standin_compile), "stand-in (no mwcceppc.exe here)"


def compiler_for(case: NearMiss) -> tuple[Backend, str]:
    return ppc_compiler() if case.platform == PPC else (msvc(), "MSVC 6.5 cl.exe")


def goal_of(unit: ObjectUnit, function: str) -> MatchGoal:
    return MatchGoal(unit, symbol_of(unit, function))


def goal_for(case: NearMiss, backend: Backend) -> MatchGoal:
    goal = goal_of(backend.compile_one(case.wanted), case.function)
    if case.words:
        code = goal.target.slice_symbol(goal.symbol).raw_bytes
        wanted = struct.pack(f">{len(case.words)}I", *case.words)
        is_stand_in = isinstance(backend, FunctionBackend)
        if code != wanted if is_stand_in else not code.startswith(wanted[:8]):
            raise AssertionError(f"{case.name}: the compiler gave {code.hex()}")
    return goal


def close(case: NearMiss) -> FixtureResult:
    backend, compiler = compiler_for(case)
    goal = goal_for(case, backend)
    start = goal.verify(backend.compile_one(case.near))
    arch, family = case.platform
    done = permute_near_miss(case.near, goal, backend, arch=arch, compiler=family)
    return FixtureResult(
        case.name, compiler, start.verified, start.match_ratio, done.verified, done.closed_by,
        done.stage, done.tried, done.seconds, done.llm_tokens,
    )  # fmt: skip


# --- five builds, one number of declarations --------------------------------------------------

# How many declarations each build's own headers have before the class.
WINDOW_BUILDS = {
    "BW1W100": ("6.4", 0), "BW1W110": ("6.4", 1), "BW1W120": ("6.5", 3), "BW1W130": ("6.5", 4),
    "BW1WCI": ("6.5", 6),
}  # fmt: skip
_LOST = 14  # declarations that the original's shared header had, and the source lacks
_FILLER = "".join(f" struct Q{{0}}_{number};" for number in range(8))
_GLOBALS = (
    "extern int g_heroCount;", "extern int g_heroState[];", "extern Item g_items[];",
    "extern int g_order[];", "extern Item g_stock[];", "extern Item* g_current;",
    "extern int g_limit;",
)  # fmt: skip
_WINDOW_SOURCE = (
    "int pick(int); int join(int, int); void show(void*); struct Hero;\n"
    "struct Item { int kind, owner, price, count; float x, y; int u, v, w; };\n"
    + "\n".join(line + _FILLER.format(index) for index, line in enumerate(_GLOBALS))
    + "\nint f(int k) { int i = 0; int j = k; g_heroState[i] = g_items[i].kind;"
    " g_current->kind = (g_limit + g_heroCount); show(g_items);"
    " g_order[j] = pick((g_heroState[3] & g_stock[i].owner));"
    " return join(join(8, g_heroCount), g_heroState[i]); }\n"
)


def window_site() -> PaddingSite:
    return PaddingSite("Item.cpp", "?f@@YAHH@Z", "Item", (ChangeEvidence("BW1W120", "0x401000"),))


def window_probe(build: str, version: str, own: int, lost: int = _LOST) -> BuildProbe:
    source = "".join(f"struct Own{number};\n" for number in range(own)) + _WINDOW_SOURCE
    backend, symbol = msvc(version), "?f@@YAHH@Z"
    target = backend.compile_one(with_padding(source, lost, symbol, "Item"))
    return BuildProbe(build, own, backend, MatchGoal(target, symbol), source)


def close_window() -> tuple[FixtureResult, WindowSolution]:
    probes = [window_probe(build, *how) for build, how in WINDOW_BUILDS.items()]
    starts = [p.goal.verify(p.backend.compile_one(p.source)) for p in probes]
    started = time.perf_counter()
    found = solve_builds(probes, window_site(), "Item")
    result = FixtureResult(
        "decl-window, 5 builds", "MSVC 6.4 and 6.5 cl.exe", any(one.verified for one in starts),
        min(one.match_ratio for one in starts), found.confirmed, "decl_count_window",
        "solver", 64 * len(probes), time.perf_counter() - started,
    )  # fmt: skip
    return result, found


# The same builds as a wave has them: one source for all, and each build's own header.
_SHARED_SOURCE = '#include "own.h"\n' + _WINDOW_SOURCE


def window_input(build: str, version: str, own: int) -> BuildInput:
    header = SealedText.of("own.h", "".join(f"struct Own{number};\n" for number in range(own)))
    backend = CompilerBackend(msvc(version).toolchain, MSVC_FLAGS, sealed_files=(header,))
    target = backend.compile_one(with_padding(_SHARED_SOURCE, _LOST, window_site().function, "Item"))
    return BuildInput(build, backend, MatchGoal(target, window_site().function))


def close_by_proposals() -> tuple[FixtureResult, Proposal | None]:
    """Subtier 6D itself on the five builds: it must find how many declarations are missing. That
    number is what closes the fixture; the padded source is compiled here only to prove it."""
    builds = [window_input(build, *how) for build, how in WINDOW_BUILDS.items()]
    starts = [judge_alone(b.backend, b.goal, _SHARED_SOURCE) for b in builds]
    started = time.perf_counter()
    offered = proposals(_SHARED_SOURCE, builds, arch=X86[0], compiler=X86[1], unit="Item.cpp")
    found = next((one for one in offered if one.request is not None), None)
    seconds, closed = time.perf_counter() - started, False
    if found:
        padded = with_padding(found.source, found.padding, builds[0].goal.symbol)
        closed = all(judge_alone(b.backend, b.goal, padded).verified for b in builds)
    result = FixtureResult(
        "decl-window, 5 builds", "MSVC 6.4 and 6.5 cl.exe", all(one.verified for one in starts),
        min(one.ratio for one in starts), closed, found.closed_by if found else None,
        f"6D: {found.padding if found else 0} missing", 64 * len(builds), seconds,
    )  # fmt: skip
    return result, found


def solve_window_offline(first: int = 13, width: int = 8) -> WindowSolution:
    """The solution for the builds above if `width` residues from `first` on match in each."""
    offsets = {build: own for build, (_, own) in WINDOW_BUILDS.items()}
    valid = {build: range(first, first + width) for build in offsets}
    return solve_decl_window(offsets, valid, site=window_site(), known_text=_WINDOW_SOURCE)


# --- speed ------------------------------------------------------------------------------------

_SPEED_BASE = _T + (
    "int T::f(int k, T* p) { int i = 0; int r = 0; if (p->a == k) { p->b = a; p->c = b; p->d = 0; }"
    " if (r < p->n->a) r = p->n->a; for (i = 0; i < k; i++) { arr[i] = p->arr[i] + r; }"
    " d = g1(p->d) + (int)(x * p->y); c = p->m->b & m->b; return r + p->c; }"
)
_SPEED_WANTED = _SPEED_BASE.replace(
    "p->b = a; p->c = b; p->d = 0;", "p->d = 0; p->b = a; p->c = b;"
)


# A function of 30 bytes, and one of 128 with a loop, calls and floats.
_STORES = next(case for case in NEAR_MISSES if case.name == "store-run")
SPEED_CASES = {"small": (_STORES.near, _STORES.wanted), "medium": (_SPEED_BASE, _SPEED_WANTED)}


def speed_case(size: str, count: int = 160) -> tuple[str, list[str], MatchGoal, Backend]:
    """A near miss with the first `count` variants that the permuter makes of it."""
    backend, (base, wanted) = msvc(), SPEED_CASES[size]
    goal = goal_of(backend.compile_one(wanted), "f")
    steerer = Steerer(goal.symbol, *X86)
    found = list(itertools.islice(steerer.candidates(base, None), count))
    for source in tuple(found):
        if len(found) >= count:
            break
        found += itertools.islice(steerer.candidates(source, None), min(16, count - len(found)))
    return base, found, goal, backend


def measure(size: str, batch_size: int, count: int = 160) -> SpeedReport:
    base, sources, goal, backend = speed_case(size, count)
    return measure_speedup(sources, goal, backend, base=base, batch_size=batch_size)


def table(results: Sequence[FixtureResult]) -> str:
    lines = [f"{'fixture':22} {'start':>5} {'closed':6} {'by':17} {'tried':>5} {'s':>6} tokens"]
    for one in results:
        lines.append(
            f"{one.name:22} {one.start_ratio:5.2f} {one.verified!s:6} {one.closed_by or '-':17} "
            f"{one.tried:5} {one.seconds:6.2f} {one.llm_tokens} ({one.stage}; {one.compiler})"
        )
    return "\n".join(lines)


def main() -> None:
    window, found = close_by_proposals()
    print(table([*map(close, NEAR_MISSES), window]))
    print(f"request: {found and found.request.request_id}")


if __name__ == "__main__":
    main()
