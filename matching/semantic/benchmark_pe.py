"""Static PE input and paired raw/cold measurements for the semantic benchmark."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import asdict, replace
from statistics import median
from time import perf_counter

from core.broker_zword import ZwordPool, signature_of
from core.stamp import short_temp_dir
from formats import load_binary
from formats.win64_pdata import Win64PeImage
from modes.mode_c.semantic_gate import _tokens, check_semantic_cleanliness
from symbols.cold.hir_unify import extract_from_pseudocode

STRATA = ("small", "medium", "large", "complex")
CATEGORIES = ("raw register", "bus helper", "opaque intrinsic", "placeholder", "cast ratio", "goto ratio")


def pe_extents(path):
    image = load_binary(path)
    if not isinstance(image, Win64PeImage) or not image.pdata:
        raise ValueError("expected Win64 exception directory")
    return [(entry.begin_va, entry.function_bytes) for entry in image.pdata]


def elapsed(start):
    return (perf_counter() - start) * 1000


def direct_calls(text, names=None):
    """Resolve direct calls in the body, including calls with no argument flows."""
    words = _tokens(text)
    calls = {}
    if "{" not in words:
        return calls
    for i in range(words.index("{") + 1, len(words) - 1):
        if words[i + 1] != "(" or words[i - 1] in (".", "->", "::"):
            continue
        name = words[i]
        if match := re.fullmatch(r"sub_([0-9a-fA-F]+)", name):
            calls[name] = int(match[1], 16)
        elif names and name in names:
            calls[name] = names[name]
    return calls


def decompile(path, tool, rows, *, max_callees=150, extents=None):
    if type(max_callees) is not int or max_callees < 0:
        raise ValueError("expected non-negative callee limit")
    entries = dict(pe_extents(path) if extents is None else extents)
    with short_temp_dir("semantic-pair") as home:
        pool = ZwordPool(home, tool, workers=1)
        digest = pool.ensure_imported(path)
        texts = {}

        def visit(row):
            va = row["va"]
            start = perf_counter()
            try:
                result = pool.decompile_function(path, va, digest=digest)
                texts[va] = result.pseudocode
                row["status"] = result.status
            except (OSError, RuntimeError) as exc:
                row["refusal"] = f"{type(exc).__name__}: {exc}"
            row["front_ms"] = elapsed(start)

        for row in rows:
            visit(row)
        # Freeze the frontier before visiting any helpers. Never retry a refused root.
        start = perf_counter()
        roots = {row["va"] for row in rows}
        targets = {va for text in texts.values() for va in direct_calls(text).values() if va in entries}
        for va in sorted(targets - roots)[:max_callees]:
            visit(dict(va=va))
        share = elapsed(start) / max(1, len(rows))
        for row in rows:
            row["helper_ms"] = share
        return texts


def function_name(text):
    match = re.search(r"(\w+)\s*\(", signature_of(text))
    if not match:
        raise ValueError("no function signature")
    return match[1]


def extract(va, name, text, names):
    return extract_from_pseudocode(va, name, text, "x86_64", names)


def measure(source, header, compiler, c11, front_ms, declared_symbols=()):
    """Lint the function alone. Compile it independently of that verdict, with declarations."""
    start = perf_counter()
    verdict = check_semantic_cleanliness(source)
    ms = elapsed(start)
    declared = verdict
    if declared_symbols:
        try:
            declared = check_semantic_cleanliness(source, allowed_symbols=declared_symbols)
        except ValueError as exc:
            # Bad recovered names must not suppress the independent strict compile.
            declared = replace(verdict, passed=False, violations=(*verdict.violations, str(exc)))
    unit = header + source
    start = perf_counter()
    error = compiler(unit)
    compile_ms = elapsed(start)
    result = dict(asdict(verdict), clean=verdict.passed, clean_declared=declared.passed,
                  violations_declared=declared.violations, m1_declared=declared.passed and error is None,
                  compile_error=error, compile_ms=compile_ms,
                  total_ms=front_ms + ms, m1=verdict.passed and error is None)
    if c11:
        result["c11_error"] = c11(unit)
    return result


def distribution(values):
    values = sorted(values)
    if values:
        return [median(values), values[math.ceil(.95 * len(values)) - 1]]
    return None


def diagnostics(message):
    """Count a diagnostic code at most once per function, preserving a verbatim example."""
    found = {}
    for line in (message or "").splitlines():
        if match := re.search(r"\b(?:warning|error) ([A-Z]+\d+):", line):
            found.setdefault(match[1], line)
    if message and not found:
        found["other"] = message
    return found


def scores(rows, key):
    results = [row[key] for row in rows if key in row]
    lint, lint_declared, errors, examples, c11 = Counter(), Counter(), Counter(), {}, Counter()
    for result in results:
        for field, counts in (("violations", lint), ("violations_declared", lint_declared)):
            categories = set()
            for issue in result[field]:
                category = next((c for c in CATEGORIES if issue.startswith(c)), issue)
                examples.setdefault(category, issue)
                categories.add(category)
            counts.update(sorted(categories))
        for name, message in diagnostics(result["compile_error"]).items():
            errors[name] += 1
            examples.setdefault(name, message)
        c11.update(diagnostics(result.get("c11_error")).keys())
    return dict(emitted=len(results), clean=sum(r["passed"] for r in results),
                clean_declared=sum(r["clean_declared"] for r in results), lint_declared=lint_declared,
                m1_declared=sum(r["m1_declared"] for r in results),
                compiled=sum(r["compile_error"] is None for r in results),
                m1=sum(r["m1"] for r in results), lint=lint, errors=errors, examples=examples,
                c11_compiled=sum(r.get("c11_error", False) is None for r in results), c11=c11,
                **{k: distribution(r[k] for r in results)
                   for k in ("cast_ratio", "goto_ratio", "compile_ms", "total_ms")})


def aggregate(rows, structs, *, graph_vas=None):
    root_vas = {row["va"] for row in rows}
    vas = root_vas.copy()
    if graph_vas is None:
        vas.update(va for row in rows for va in row.get("helpers", ()))
    else:
        vas.update(graph_vas)
    objects = [obj for obj in structs if vas.intersection(obj.member_funcs)]
    roots = [obj for obj in objects if root_vas.intersection(obj.member_funcs)]
    words = Counter(word for row in rows for _, word in row.get("unsupported", []) if word >= 0)
    populations = {row["stratum"]: row["population"] for row in rows if "population" in row}
    summary = dict(n=len(rows), lifted=sum(row["lifted"] for row in rows),
                   population=sum(populations.values()),
                   flows=sum(row.get("flows", 0) for row in rows),
                   refusals=Counter(row["refusal"] for row in rows if "refusal" in row),
                   structs=len(objects), fields=sum(len(obj.fields) for obj in objects),
                   linked=sum(len(obj.member_funcs) > 1 for obj in objects),
                   root_structs=len(roots), root_fields=sum(len(obj.fields) for obj in roots),
                   root_linked=sum(len(obj.member_funcs) > 1 for obj in roots),
                   cold=scores(rows, "cold"), attempt_ms=distribution(row["attempt_ms"] for row in rows))
    if any("ledger" in row for row in rows):
        summary["ledger"] = Counter(row["ledger"] for row in rows)
        summary["opcodes"] = dict(words.most_common())
        summary["no_word"] = sum(w < 0 for row in rows for _, w in row.get("unsupported", []))
    else:
        summary["raw"] = scores(rows, "raw")
        summary["status"] = Counter(row.get("status", "refused") for row in rows)
        summary["by_status"] = {}
        for status in sorted(summary["status"]):
            group = [r for r in rows if r.get("status", "refused") == status]
            summary["by_status"][status] = dict(n=len(group), raw=scores(group, "raw"),
                                                cold=scores(group, "cold"))
        pairs = [r for r in rows if "cold" in r and "raw" in r]
        if len(pairs) != len(rows):
            summary["paired"] = {key: scores(pairs, key) for key in ("raw", "cold")}
    return summary
