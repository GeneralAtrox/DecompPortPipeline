"""Run the semantic faults separately with python -m modes.mode_c.semantic_plants --plant."""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict

from core.run_scope import plant_run
from modes.mode_c.mutants import Mutant
from modes.mode_c.oracle import CandidateError, judge
from modes.mode_c.semantic_gate import (
    check_semantic_cleanliness,
    msvc_strict_compiler,
    verify_semantic_candidate,
)
from modes.mode_c.vectors import Parameter, Trace, make_vectors
from symbols.plant_report import PlantReport, judge_plants

CLEAN_C = """typedef struct Entity { unsigned r; unsigned state; } Entity;
unsigned work(Entity *p, unsigned count, unsigned dx)
{
    unsigned x = count + dx;
    unsigned y = count ^ dx;
    unsigned s32_val = x ^ y;
    Entity *entity = p;
    entity->state = s32_val;
    if (count & 1u)
        p->r = x;
    else
        p->r = y;
    return p->r;
}
"""
CLEAN_CPP = CLEAN_C.replace("unsigned work", 'extern "C" unsigned work').replace("Entity *entity", "auto entity")
STORES = frozenset({0x1004, 0x1010, 0x1020})
FAULTS = {
    "raw register": ("int r4 = 1;", "uint32_t eax = 2;", "return r.sr;", "ctx->r[2] = 3;",
                     "return r15d;", "return ymm31;", "return fpul;"),
    "bus helper": ("wr32(p, x);", "tc_call(x);", "host.tick(4);"),
    "opaque intrinsic": ("__opaque(x);", "return __unknown_continuation;", "return in_RCX;"),
    "macro": ("#define P(a,b) a##b", "#define N(x) ((int)(short)(x))", "a##b"),
    "cast ratio": ("return (int)(short)x;", "return static_cast<int>(x);",
                   "; ; ; ; ; ; return (int)(short)x;", "return int(short(x));", "return (int(*)(void))p;"),
    "goto ratio": ("goto done; done: return x;",),
    "placeholder": ("int iVar1 = 0;", "sub_401000();", "return bVar1;", "return qword_401000;"),
}


class StoreBackend:
    """A two-branch model with two alternative store sites for the same output word."""

    fills = ("zero", "junk")

    def __init__(self, observed=STORES):
        self.observed = observed

    def vectors(self):
        return make_vectors((Parameter("buffer", size=8), Parameter("int"), Parameter("int")))

    def blocks(self):
        return frozenset({0x1000, 0x1010, 0x1020})

    def stores(self):
        return STORES

    def reference(self, vectors, fill):
        traces = []
        for vector in vectors:
            _, count, dx = vector.arguments
            x, y = (count + dx) & 0xFFFFFFFF, count ^ dx
            branch = 0x1010 if count & 1 else 0x1020
            result = x if count & 1 else y
            data = result.to_bytes(4, "little") + (x ^ y).to_bytes(4, "little")
            writes = {("arg0", i): byte for i, byte in enumerate(data)}
            traces.append(Trace(result, writes, blocks=frozenset({0x1000, branch}),
                                stores_hit=self.observed & {0x1004, branch}))
        return traces

    def candidate(self, source, vectors, fill):
        if source not in (CLEAN_C, CLEAN_CPP, _mutate(CLEAN_C), _mutate(CLEAN_CPP)):
            raise CandidateError("unknown plant candidate")
        traces = []
        for vector in vectors:
            _, count, dx = vector.arguments
            x = (count + dx if "count + dx" in source else count - dx) & 0xFFFFFFFF
            y = count ^ dx
            result = x if count % 2 else y
            words = (result, x ^ y)
            writes = {("arg0", i): (words[i // 4] >> (8 * (i % 4))) & 255 for i in range(8)}
            traces.append(Trace(result, writes))
        return traces

    def mutants(self, source):
        return [Mutant("arith", 4, ("+", "-"), _mutate(source))]

    def identity(self, source):
        return None


def _mutate(source: str) -> str:
    return source.replace("count + dx", "count - dx")


def run_semantic_plants() -> PlantReport:
    from modes.mode_c.plants_mode_c import find_visual_cpp

    faults, controls = {}, {}
    for rule, snippets in FAULTS.items():
        for snippet in snippets:
            lint = check_semantic_cleanliness(snippet)
            faults[snippet] = lint.passed or not any(rule in issue for issue in lint.violations)
    partial = judge(StoreBackend(STORES - {0x1020}), CLEAN_C)
    faults["uncovered store"] = partial.accepted or "store coverage 2/3 < 100%" not in partial.reasons
    missing = StoreBackend()
    missing.stores = None
    faults["missing store coverage"] = verify_semantic_candidate(CLEAN_C, missing).accepted
    prototype = check_semantic_cleanliness("int (*callback)(void); int work(int count);")
    controls["function pointer declaration"] = prototype.passed and prototype.cast_count == 0
    full = judge(StoreBackend(), CLEAN_C)
    controls["all store sites"] = full.accepted and full.agent_view().get("stores") == [3, 3]
    wrong = verify_semantic_candidate(_mutate(CLEAN_C), StoreBackend())
    faults["changed arithmetic"] = wrong.accepted or not (wrong.oracle and wrong.oracle.failures)
    compiler = find_visual_cpp()
    for language, source, flag in (("C", CLEAN_C, "/TC"), ("C++", CLEAN_CPP, "/TP")):
        strict = msvc_strict_compiler(compiler, ("/W4", "/WX", flag, "/c")) if compiler else None
        good = verify_semantic_candidate(source, StoreBackend(), compile_strict=strict)
        controls[language] = good.accepted and good.mode == "C" and not good.exact_match
        if strict:
            warned = source.replace("unsigned count", "unsigned unused, unsigned count")
            bad = verify_semantic_candidate(warned, StoreBackend(), compile_strict=strict)
            faults[language + " unused argument"] = bad.accepted or "C4100" not in (bad.compile_error or "")
    return judge_plants(faults, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plant", action="store_true", required=True)
    parser.parse_args()
    with plant_run():
        report = run_semantic_plants()
    print(json.dumps({"passed": report.passed, "rejected": report.rejected, **asdict(report)}, indent=2))
    raise SystemExit(0 if report.passed else 1)
