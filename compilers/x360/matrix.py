"""Compile a small file with every sensible set of flags, and see which sets give code with the
habits of a game. Functions whose source is known are compared exactly, which decides."""
from __future__ import annotations

import itertools
import struct
import time
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from compilers.x360.drivers import LinkedUnit, Stage, XenonCompiler, staged
from compilers.x360.traits import census_of
from formats.xenon_pe import SymbolOverlay, XenonImage, parse_xenon_pe
from matching.multi_ver import CompileError
from matching.x360.code_map import function_size

MAX_WORKERS = 2
OPTIMIZE = ("/O1", "/O2", "/Ox", "/O2 /Os", "/O1 /Ot", "/Od")
INLINES = ("", "/Ob1", "/Ob2")
FLOATS = ("", "/fp:fast", "/fp:precise")  # without a word it is /fp:fast
WIDE = ("", "/Zc:wchar_t")
LINKED = ("", "/GL")
EXTRAS = ("", "/GL", "/GS", "/Gy", "/Ob2 /Oi", "/QVMX128")  # each tried alone, beside /EHsc
_TABLES = range(4, 13)
_ENOUGH_TABLES = 20  # so many in a game show which sizes its compiler never makes

_SCALAR = """
typedef unsigned int u32;
struct Item { int kind; float weight; double size; struct Item* next; };
extern int take(struct Item* item, int value);
extern void copy_text(char* to, const char* from);
extern int g_total;
extern float g_scale;
extern double g_sum;
int walk(struct Item* items, int count, int limit)
{
    int found = 0, index;
    for (index = 0; index < count; ++index) {
        int size = take(&items[index], index);
        if (size > limit) found += size;
        items[index].weight = items[index].weight * g_scale + (float)size;
    }
    g_total += found;
    return found;
}
void blend(float* out, const float* a, const float* b, int count)
{
    int index;
    for (index = 0; index < count; ++index)
        out[index] = a[index] * b[index] + out[index] * g_scale - b[index];
}
double weigh(const struct Item* item) { g_sum = item->size * item->weight + g_sum; return g_sum; }
int name_length(const char* from)
{
    char text[64];
    int length = 0;
    copy_text(text, from);
    while (text[length]) ++length;
    return length;
}
"""
_HANDLED = """
struct Holder { Holder(int); ~Holder(); int value; };
extern int risky(Holder& holder);
int guarded(int value) { Holder holder(value); return risky(holder) + holder.value; }
"""


def _switches() -> str:
    """A `switch` for each number of cases, to see from which number on there is a table."""
    found = []
    for count in _TABLES:
        cases = "".join(
            f"    case {index}: return take(0, {index * index * 7 + 3}) + value;\n" for index in range(count)
        )
        found.append(f"int pick{count}(int kind, int value)\n{{\n    switch (kind) {{\n{cases}    }}\n    return value;\n}}\n")
    return "".join(found)


MICRO = _SCALAR + _switches() + _HANDLED


@dataclass(frozen=True)
class Anchor:
    """A function of the game whose source is known."""

    name: str
    va: int
    size: int
    source: str
    headers: Mapping[str, str] = field(default_factory=dict)
    path: str = "unit.cpp"


@dataclass(frozen=True)
class FlagResult:
    compiler_id: str
    flags: tuple[str, ...]
    traits: Mapping[str, object] = field(default_factory=dict)
    disagreements: tuple[str, ...] = ()
    matched: tuple[str, ...] = ()  # anchors that are exact with these flags
    missed: Mapping[str, str] = field(default_factory=dict)  # and why the others are not
    error: str = ""
    seconds: float = 0.0

    @property
    def rank(self) -> tuple:
        return bool(self.error), -len(self.matched), len(self.disagreements), len(self.flags), self.flags


def flag_sets(quick: bool = False) -> list[tuple[str, ...]]:
    """Every combination that can make a difference. `quick` leaves out what rarely does.

    How far functions are expanded, how floats are counted, what `wchar_t` is and who generates the
    code depend on each other, so these are tried in every combination. Handlers and the extras
    do not, and are tried with the usual rest only. Both spellings of `/fp:fast` stay, so that a
    result names the flags as a project would write them."""
    levels = OPTIMIZE[:2] if quick else OPTIMIZE
    inlines, wide = (INLINES[:2], WIDE[:1]) if quick else (INLINES, WIDE)
    floats = FLOATS[:2] if quick else FLOATS
    parts = [
        *itertools.product(levels, inlines, floats, wide, LINKED),
        *itertools.product(levels, floats, ("/EHsc",), LINKED if quick else EXTRAS),
    ]
    return list(dict.fromkeys(tuple(" ".join(part).split()) for part in parts))


def _smallest_table(linked: LinkedUnit, image: XenonImage) -> int | None:
    """The least number of cases for which the compiler made a table of addresses."""
    from matching.x360.unit import LinkedCode

    code = LinkedCode(linked.dll, linked.map_text, linked.plain.unit())
    for count in _TABLES:
        name = next((n for n in code.functions if n.startswith(f"?pick{count}@")), None)
        if name is None:
            continue
        words = struct.unpack(f">{len(body := code.function(name).code) // 4}I", body)
        if any(word >> 26 == 31 and word >> 1 & 0x3FF == 23 for word in words):  # lwzx
            return count
    return None


def compiled_traits(stage: Stage, flags: Sequence[str]) -> dict[str, object]:
    plain = [flag for flag in flags if flag != "/GL"]
    if "/GL" in flags:
        linked = stage.compile_ltcg_harness(MICRO, plain)
    else:
        linked = stage.link_plain(stage.compile(MICRO, plain))
    image = parse_xenon_pe(linked.dll)
    return {**census_of(image).traits(), "smallest_address_table": _smallest_table(linked, image)}


def disagreements(game: Mapping[str, object], made: Mapping[str, object]) -> tuple[str, ...]:
    """The habits of the game that the flags do not give. A game is made of many units, so only
    what it never does, or always does, counts against a set of flags."""
    found = []
    for name in ("link_in_r12", "aligned_frames"):
        if game.get(name) == 1 and made.get(name) not in (1, None):
            found.append(name)
    if (game.get("nops") or 0) < 0.001 < (made.get("nops") or 0):
        found.append("nops")
    for name in ("save_routines", "fused_floats", "exception_handlers"):
        if (game.get(name) or 0) > 0 and not made.get(name):
            found.append(name)
    wanted, table = game.get("smallest_address_table"), made.get("smallest_address_table")
    is_sure = (game.get("address_tables") or 0) >= _ENOUGH_TABLES
    if wanted and table and (table > wanted or table < wanted and is_sure):
        found.append("smallest_address_table")
    return tuple(found)


def _judge(
    stage: Stage, flags: tuple[str, ...], image: XenonImage, game: Mapping[str, object],
    anchors: Sequence[Anchor], known: SymbolOverlay,
) -> FlagResult:  # fmt: skip
    from matching.x360.source import SourceRequest, check_source

    started, name = time.perf_counter(), stage.compiler.compiler_id
    try:
        traits = compiled_traits(stage, flags)
    except CompileError as error:
        return FlagResult(name, flags, error=str(error)[-400:], seconds=time.perf_counter() - started)
    matched, missed = [], {}
    for anchor in anchors:
        try:
            size = anchor.size or function_size(image, anchor.va)
            request = SourceRequest(
                image, anchor.va, size, anchor.source, [f for f in flags if f != "/GL"],
                anchor.headers, known, anchor.name, anchor.path, "/GL" in flags,
            )  # fmt: skip
            verdict = check_source(stage, request)
        except (CompileError, ValueError) as error:
            missed[anchor.name] = str(error)[-200:]
            continue
        if verdict.accepted:
            matched.append(anchor.name)
        else:
            first = verdict.problems[0]
            missed[anchor.name] = f"{first.kind} at {first.offset:#x}: {first.message}"
    seconds = round(time.perf_counter() - started, 3)
    return FlagResult(
        name, flags, traits, disagreements(game, traits), tuple(matched), missed, seconds=seconds
    )


def run_matrix(
    image: XenonImage,
    game: Mapping[str, object],
    compilers: Iterable[XenonCompiler],
    anchors: Sequence[Anchor] = (),
    known: SymbolOverlay = SymbolOverlay(),
    *,
    quick: bool = False,
) -> list[FlagResult]:
    """Best first. At most two compilers run at the same time."""

    def work(job: tuple[XenonCompiler, list[tuple[str, ...]]]) -> list[FlagResult]:
        compiler, sets = job
        with staged(compiler) as stage:
            return [_judge(stage, flags, image, game, anchors, known) for flags in sets]

    sets = flag_sets(quick)
    jobs = [(compiler, sets[start::MAX_WORKERS]) for compiler in compilers for start in range(MAX_WORKERS)]
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        found = [result for part in pool.map(work, jobs) for result in part]
    return sorted(found, key=lambda result: result.rank)
