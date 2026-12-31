"""Static PE input and paired raw/cold measurements for the semantic benchmark."""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import asdict
from statistics import median
from time import perf_counter

from core.broker_zword import ZwordPool, signature_of
from core.stamp import short_temp_dir
from formats import load_binary
from formats.win64_pdata import Win64PeImage
from modes.mode_c.semantic_gate import check_semantic_cleanliness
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


def decompile(path, tool, rows):
    with short_temp_dir("semantic-pair") as home:
        pool = ZwordPool(home, tool, workers=1)
        digest = pool.ensure_imported(path)
        texts = {}
        for row in rows:
            va = row["va"]
            start = perf_counter()
            try:
                result = pool.decompile_function(path, va, digest=digest)
                texts[va] = result.pseudocode
                row["status"] = result.status
            except (OSError, RuntimeError) as exc:
                row["refusal"] = f"{type(exc).__name__}: {exc}"
            row["front_ms"] = elapsed(start)
        return texts


def function_name(text):
    match = re.search(r"(\w+)\s*\(", signature_of(text))
    if not match:
        raise ValueError("no function signature")
    return match[1]


def extract(va, name, text, names):
    return extract_from_pseudocode(va, name, text, "x86_64", names)


def measure(source, header, compiler, c11, front_ms):
    """Lint the function alone. Compile it independently of that verdict, with declarations."""
    start = perf_counter()
    verdict = check_semantic_cleanliness(source)
    ms = elapsed(start)
    unit = header + source
    start = perf_counter()
    error = compiler(unit)
    compile_ms = elapsed(start)
    result = dict(asdict(verdict), compile_error=error, compile_ms=compile_ms,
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
    lint, errors, examples, c11 = Counter(), Counter(), {}, Counter()
    for result in results:
        categories = set()
        for issue in result["violations"]:
            category = next((c for c in CATEGORIES if issue.startswith(c)), issue)
            examples.setdefault(category, issue)
            categories.add(category)
        lint.update(sorted(categories))
        for name, message in diagnostics(result["compile_error"]).items():
            errors[name] += 1
            examples.setdefault(name, message)
        c11.update(diagnostics(result.get("c11_error")).keys())
    return dict(emitted=len(results), clean=sum(r["passed"] for r in results),
                compiled=sum(r["compile_error"] is None for r in results),
                m1=sum(r["m1"] for r in results), lint=lint, errors=errors, examples=examples,
                c11_compiled=sum(r.get("c11_error", False) is None for r in results), c11=c11,
                **{k: distribution(r[k] for r in results)
                   for k in ("cast_ratio", "goto_ratio", "compile_ms", "total_ms")})


def aggregate(rows, structs):
    vas = {row["va"] for row in rows}
    objects = [obj for obj in structs if vas.intersection(obj.member_funcs)]
    words = Counter(word for row in rows for _, word in row.get("unsupported", []) if word >= 0)
    populations = {row["stratum"]: row["population"] for row in rows if "population" in row}
    summary = dict(n=len(rows), lifted=sum(row["lifted"] for row in rows),
                   population=sum(populations.values()),
                   flows=sum(row.get("flows", 0) for row in rows),
                   refusals=Counter(row["refusal"] for row in rows if "refusal" in row),
                   structs=len(objects), fields=sum(len(obj.fields) for obj in objects),
                   linked=sum(len(obj.member_funcs) > 1 for obj in objects),
                   cold=scores(rows, "cold"), attempt_ms=distribution(row["attempt_ms"] for row in rows))
    if any("ledger" in row for row in rows):
        summary["ledger"] = Counter(row["ledger"] for row in rows)
        summary["opcodes"] = dict(words.most_common())
        summary["no_word"] = sum(w < 0 for row in rows for _, w in row.get("unsupported", []))
    else:
        summary["raw"] = scores(rows, "raw")
        summary["status"] = Counter(row.get("status", "refused") for row in rows)
        pairs = [r for r in rows if "cold" in r and "raw" in r]
        if len(pairs) != len(rows):
            summary["paired"] = {key: scores(pairs, key) for key in ("raw", "cold")}
    return summary
