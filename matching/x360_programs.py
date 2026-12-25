"""Small Xbox 360 programs in the style of the time, each with the original it was made for.

The period linker builds the original from the source with other code in front of it, so that no
address is where it would be in the candidate. What it wrote is parsed, and never run.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Mapping

from compilers.x360_drivers import LinkedUnit, Stage, XenonCompiler, find_compiler, staged
from formats.xenon_pe import SymbolOverlay, parse_xenon_pe
from matching.multi_ver import CompilerUnavailable
from matching.x360_source import SourceRequest, SourceUnit
from matching.x360_unit import LinkedCode

OLD, NEW = "x360_1400_2110", "x360_1600_11886"
CONTROLS = {
    "C01": "scalar method with a register save routine, 14.00.2110",
    "C02": "VMX128 kernel with <xtl.h> and a vector literal, 16.00.11886",
    "C03": "switch with nine cases and its table in the code, 14.00.2110",
    "C04": "scalar method through /GL and link /LTCG, 14.00.2110",
    "C05": "static variables that the project has names for, 14.00.2110",
    "C06": "the same through /GL and link /LTCG, 14.00.2110",
    "C07": "the same through /GL and link /LTCG, 16.00.11886",
}

_BEFORE = """
int before_state[37] = { 3, 1, 4 };
const float before_table[3] = { 9.0f, 8.0f, 7.0f };
int before_main(int count) { return before_state[count] + (int)before_table[count & 1]; }
"""
_BEFORE_STATICS = "int before_main(int count) { return count * 3; }\n"  # variables here would change its code

SCALAR_HEADER = """
struct Shape { int kind; float weight; };
class Crowd {
public:
    int Count(Shape* shapes, int total, int limit);
    int seen;
    float average;
};
"""
SCALAR = """
#include "crowd.h"
extern "C" int measure(Shape* shape, int index);
extern char g_state[0x10000];
extern int g_total;
extern int g_arr[8];
extern __int64 g_ticks;
int* g_picks[3] = { &g_arr[1], &g_arr[5], &g_arr[7] };
int Crowd::Count(Shape* shapes, int total, int limit)
{
    int found = 0;
    for (int index = 0; index < total; ++index) {
        int size = measure(&shapes[index], index);
        if (size > limit)
            found += size;
        average = average * 0.5f + shapes[index].weight + 1.0f;
    }
    seen += found;
    g_state[0x7FFC] = (char)found;
    __int64 ticks = g_ticks;
    g_total = *g_picks[found & 1] + (int)(ticks >> 3);
    return found;
}
"""
SCALAR_NAME = "?Count@Crowd@@QAAHPAUShape@@HH@Z"

SWITCH = """
extern int report(int code);
int choose(int kind, int* values)
{
    switch (kind) {
    case 0: return report(values[0]);
    case 1: values[1] = 2; break;
    case 2: return values[7];
    case 3: report(values[1] + 1); return 5;
    case 4: values[3] = 9; break;
    case 5: return 77;
    case 6: values[0] = values[1]; break;
    case 7: return values[3] * 3;
    case 8: report(values[8]); break;
    }
    return values[2];
}
"""
SWITCH_NAME = "?choose@@YAHHPAH@Z"

VECTOR = """
#include <xtl.h>
#include <xboxmath.h>
extern XMVECTOR g_scales[4];
extern void note(unsigned index);
void Blend(XMVECTOR* out, const XMVECTOR* points, const XMMATRIX* world, unsigned count)
{
    XMMATRIX m = *world;
    XMVECTOR tint = { 0.25f, 0.5f, 0.75f, 1.0f };
    XMVECTOR s0 = g_scales[0], s1 = g_scales[1], s2 = g_scales[2], s3 = g_scales[3];
    for (unsigned index = 0; index < count; ++index) {
        XMVECTOR point = __lvx(points, index * 16);
        XMVECTOR x = __vspltw(point, 0), y = __vspltw(point, 1), z = __vspltw(point, 2);
        XMVECTOR a = __vmaddfp(x, m.r[0], __vmulfp(s0, y));
        XMVECTOR b = __vmaddfp(y, m.r[1], __vmulfp(s1, z));
        XMVECTOR c = __vmaddfp(z, m.r[2], __vmulfp(s2, x));
        XMVECTOR d = __vmaddfp(point, m.r[3], __vmulfp(s3, tint));
        XMVECTOR e = __vperm(a, b, __vaddfp(c, d));
        XMVECTOR low = __vmaddfp(a, c, __vmulfp(b, d));
        XMVECTOR high = __vmaddfp(e, tint, __vaddfp(low, a));
        __stvx(__vaddfp(__vmulfp(high, b), __vmaddfp(low, c, d)), out, index * 16);
        note(index);
    }
}
"""
VECTOR_NAME = "?Blend@@YAXPAU__vector4@@PBU1@PBU_XMMATRIX@@I@Z"

STATICS = """
extern "C" int sink(int* values, int count);
static int s_magic = 0x11223344;
static int s_alpha[4] = { 5, 5, 5, 5 };
static int s_beta[4] = { 5, 5, 5, 5 };
static int s_a[16384];
static int s_b[16384];
static const int s_table[4] = { 7, 5, 3, 1 };
int target(int index)
{
    static int calls = 9;
    calls += s_magic;
    s_magic = index;
    s_a[index] = s_table[index & 3];
    return sink(s_a, calls) + s_alpha[index] - s_beta[index];
}
int clear(int index) { s_alpha[index] = s_beta[index] = index; return sink(s_b, index); }
"""
STATICS_NAME = "?target@@YAHH@Z"
STATIC_NAMES = frozenset({"s_magic", "s_alpha", "s_beta", "s_a", "s_b", "s_table", "?calls@?1??target@@YAHH@Z@4HA"})


@dataclass(frozen=True)
class Program:
    """A candidate and what it is judged against. `linked` is the original as the linker wrote it;
    `candidate` is the candidate's own object, or what the linker made of it for /GL."""

    compiler: XenonCompiler
    request: SourceRequest
    linked: LinkedUnit
    names: Mapping[str, int]
    candidate: bytes
    harness: LinkedUnit | None = None


@dataclass(frozen=True)
class Recipe:
    compiler_id: str
    source: str
    name: str
    flags: tuple[str, ...]
    headers: Mapping[str, str] = field(default_factory=dict)
    ltcg: bool = False
    before: str = _BEFORE  # what the original has in front of the source
    others: tuple[SourceUnit, ...] = ()  # that the linker has beside it for /GL


RECIPES = {
    "C01": Recipe(OLD, SCALAR, SCALAR_NAME, ("/O2", "/Gy"), {"crowd.h": SCALAR_HEADER}),
    "C02": Recipe(NEW, VECTOR, VECTOR_NAME, ("/O2", "/Gy", "/fp:fast")),
    "C03": Recipe(OLD, SWITCH, SWITCH_NAME, ("/O2", "/Gy")),
    "C04": Recipe(OLD, SCALAR, SCALAR_NAME, ("/O2", "/Gy"), {"crowd.h": SCALAR_HEADER}, ltcg=True),
    "C05": Recipe(OLD, STATICS, STATICS_NAME, ("/O2", "/Gy"), before=_BEFORE_STATICS),
    "C06": Recipe(OLD, STATICS, STATICS_NAME, ("/O2", "/Gy"), ltcg=True, before=_BEFORE_STATICS),
    "C07": Recipe(NEW, STATICS, STATICS_NAME, ("/O2", "/Gy"), ltcg=True, before=_BEFORE_STATICS),
}


def map_names(linked: LinkedUnit) -> dict[str, int]:
    """Every name in the linker's map: what a project knows once it has named everything."""
    return {row.name: row.va for row in LinkedCode(linked.dll, linked.map_text, linked.unit()).rows}


def build(stage: Stage, recipe: Recipe) -> Program:
    source, headers = recipe.source, recipe.headers
    others = [(unit.text, unit.is_c) for unit in recipe.others]
    harness = None
    if recipe.ltcg:
        linked = stage.compile_ltcg_harness(recipe.before + source, recipe.flags, headers, others=others)
        harness = stage.compile_ltcg_harness(source, recipe.flags, headers, others=others)
        candidate = harness.plain.data
    else:
        linked = stage.link_plain(stage.compile(recipe.before + source, recipe.flags, headers))
        candidate = stage.compile(source, recipe.flags, headers).data
    names, image = map_names(linked), parse_xenon_pe(linked.dll)
    va = names[recipe.name]
    request = SourceRequest(
        image, va, _size(linked, recipe.name), source, recipe.flags, headers,
        SymbolOverlay(names), recipe.name, ltcg=recipe.ltcg, others=recipe.others,
    )  # fmt: skip
    return Program(stage.compiler, request, linked, names, candidate, harness)


def _size(linked: LinkedUnit, name: str) -> int:
    return LinkedCode(linked.dll, linked.map_text, linked.unit()).function(name).body_size


def build_programs() -> dict[str, Program]:
    """All of them, with each compiler in a thread of its own. Raises CompilerUnavailable."""

    def build_all(compiler_id: str) -> dict[str, Program]:
        compiler, reason = find_compiler(compiler_id)
        if compiler is None:
            raise CompilerUnavailable(f"{compiler_id}: {reason}")
        with staged(compiler) as stage:
            mine = {name: recipe for name, recipe in RECIPES.items() if recipe.compiler_id == compiler_id}
            return {name: build(stage, recipe) for name, recipe in mine.items()}

    with ThreadPoolExecutor(max_workers=2) as pool:
        found = [program for part in pool.map(build_all, (OLD, NEW)) for program in part.items()]
    return dict(sorted(found))

