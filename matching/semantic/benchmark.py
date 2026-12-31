"""Deterministic, compile-only cold semantic benchmark. Run with python -m matching.semantic.benchmark."""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path
from time import perf_counter

from core.cleanroom import assert_clean_room_path
from modes.mode_c.plants_mode_c import find_visual_cpp
from modes.mode_c.semantic_gate import msvc_strict_compiler
from symbols.cold.hir_emit import emit_unified_header
from symbols.cold.hir_unify import CallFlow, FieldAccess, FuncSummary, unify_subgraph

from .benchmark_pe import (
    STRATA, aggregate, decompile, direct_calls, elapsed, extract, function_name, measure, pe_extents,
)
from .emitter import emit_semantic_c
from .sh4_hir import FPRS, GPRS, Sh4HirFunction, abi_counts, address, lift_sh4


def stratified_sample(extents, count=25):
    """Select floor(i * (N-1) / (count-1)) in each sorted (size, VA) population."""
    if type(count) is not int or count < 1:
        raise ValueError("expected positive sample count")
    bins = {label: [] for label in STRATA}
    seen = set()
    for va, size in extents:
        if type(va) is not int or type(size) is not int or va < 0 or size <= 0 or va in seen:
            raise ValueError(f"invalid or duplicate function: {va}, {size}")
        seen.add(va)
        bins[STRATA[sum(size > limit for limit in (64, 256, 1024))]].append((size, va))
    missing = {k: count - len(v) for k, v in bins.items() if len(v) < count}
    if missing:
        raise ValueError(f"stratum shortfalls: {missing}")
    rows = []
    for label, values in bins.items():
        values.sort()
        for i in range(count):
            size, va = values[i * (len(values) - 1) // max(count - 1, 1)]
            rows.append(dict(va=va, size=size, stratum=label, population=len(values)))
    return rows


def body_ranges(lines, base, end, length):
    """Read hex entry, low, exclusive high. Preserve gaps and clip at the code limit."""
    if not 0 <= base < end <= base + length or base % 2 or end % 2:
        raise ValueError("invalid code bounds")
    groups = defaultdict(list)
    for line in lines:
        va, lo, hi = (int(v, 16) for v in line.split())
        if va >= end:
            continue
        if min(va, lo) < base or hi <= lo or (va | lo | hi) & 1:
            raise ValueError(f"invalid extent: {line}")
        if lo >= end or hi > base + length:
            raise ValueError(f"out of range: {line}")
        groups[va].append((lo, min(hi, end)))
    for va, parts in groups.items():
        parts.sort()
        if not any(lo <= va < hi for lo, hi in parts) or any(
                a[1] > b[0] for a, b in zip(parts, parts[1:])):
            raise ValueError(f"overlap or missing entry at {va:#x}")
    return groups


def provenance(entry):
    if entry is None:
        return "missing"
    if entry["status"] != "readable":
        return "not readable"
    if entry.get("readable_by") in ("machine", "agent"):
        return entry["readable_by"]
    if "readable_by" not in entry and entry.get("model") and entry.get("attempts"):
        return "untagged with agent history"
    return "unknown"


def lift_rows(rows, groups, data, base, ledger):
    """Rows are the fixed sample. Only the HIR map grows by one direct hop."""
    def read(at, n):
        return data[at-base:at-base+n] if at >= base else b""

    def visit(row, arities=None, returns=None):
        va = row["va"]
        start = perf_counter()
        parts = groups[va]
        if parts[0][0] < va:
            row["refusal"] = "body precedes entry"
        else:
            try:
                fn = lift_sh4(va, read(va, parts[-1][1] - va), read,
                              callee_arities=arities, callee_returns=returns)
            except (ValueError, KeyError, IndexError, TypeError, RecursionError) as exc:
                row["refusal"] = f"lift {type(exc).__name__}: {exc}"
            else:
                if fn.unsupported_opcodes:
                    row.update(refusal="unsupported_opcodes", unsupported=fn.unsupported_opcodes)
                else:
                    hirs[va] = fn
        row["front_ms"] = row.get("front_ms", 0) + elapsed(start)

    hirs = {}
    roots = {row["va"] for row in rows}
    for row in rows:
        row["ledger"] = provenance(ledger.get(f"{row['va']:08x}"))
        visit(row)
    start = perf_counter()
    targets = {va for fn in hirs.values() for va in fn.callees if va in groups}
    for va in sorted(targets - roots):
        visit(dict(va=va))
    # A forwarded argument can be untouched in the caller. Iterate to a fixed
    # point so multi-hop sampled chains settle before unified emission.
    arities = {va: abi_counts(fn.param_regs) for va, fn in hirs.items() if va in targets}
    returns = {va: hirs[va].return_kind for va in arities}
    callees = {va: set(fn.callees) for va, fn in hirs.items()}
    share = elapsed(start) / max(1, len(rows))
    for row in rows:
        row["helper_ms"] = share
    dirty = set(arities)
    for _ in range(len(rows) + 1):
        next_dirty = set()
        for row in rows:
            va = row["va"]
            if va not in callees or not callees[va].intersection(dirty):
                continue
            prev = (abi_counts(hirs[va].param_regs), hirs[va].return_kind) if va in hirs else None
            hirs.pop(va, None)
            row.pop("refusal", None)
            row.pop("unsupported", None)
            visit(row, arities, returns)
            if va in hirs:
                callees[va] = set(hirs[va].callees)
            cur = (abi_counts(hirs[va].param_regs), hirs[va].return_kind) if va in hirs else None
            if cur != prev and va in targets:
                if cur is not None:
                    arities[va], returns[va] = cur
                else:
                    arities.pop(va, None)
                    returns.pop(va, None)
                next_dirty.add(va)
        if not next_dirty:
            break
        dirty = next_dirty
    return hirs


def _scalar(reg):
    return "float" if reg in FPRS else "int32_t"


def sh_summary(fn, hirs):
    """Use live memory widths. Stack-relative traffic is not object evidence."""
    accesses, calls = [], []
    for block in fn.blocks.values():
        for v in block.values:
            if v.op in ("load", "store"):
                base, off = address(v.args[0])
                if base.op != "param" or base.args[0] == "r15":
                    continue
                width = {"int8_t": 1, "int16_t": 2, "int32_t": 4, "float": 4}[v.kind]
                kind = "float" if v.kind == "float" else "int"
                accesses.append(FieldAccess(fn.va, base.args[0], off, width, kind, v.op == "store"))
            if v.op != "call" or v.args[0].op != "const":
                continue
            target = v.args[0].args[0]
            if target not in hirs:
                continue
            # Each register bank has its own prefix. A callee may use only slot 1.
            params = hirs[target].param_regs
            banks = {False: iter(GPRS), True: iter(FPRS)}
            for arg in v.args[1:]:
                reg = next(banks[arg.kind == "float"])
                if reg not in params or reg in hirs[target].unused_params:
                    continue
                base, off = address(arg)
                if base.op == "param" and base.args[0] != "r15":
                    calls.append(CallFlow(fn.va, target, base.args[0], params.index(reg), off))
    summary = FuncSummary(fn.va, f"sub_{fn.va:X}", "sh4", 4, fn.param_regs,
                          tuple(accesses), tuple(calls), return_kind=fn.return_kind)
    if hasattr(summary, "param_types"):
        summary = replace(summary, param_types=tuple(map(_scalar, fn.param_regs)))
    return summary


def emit_one(va, hir, unified):
    """Isolate declarations per TU without re-inferring layouts or changing names."""
    sig = unified.signatures[va]
    if isinstance(hir, Sh4HirFunction):
        targets = hir.callees
        sig = replace(sig, params=tuple((reg, _scalar(reg) if typ == "uintptr_t" else typ)
                                        for reg, typ in sig.params))
    else:
        names = {s.name: addr for addr, s in unified.signatures.items()}
        targets = set(direct_calls(hir, names).values())
    callees = {addr: unified.signatures[addr] for addr in sorted(targets)
               if addr in unified.signatures}
    objects = tuple(obj for obj in unified.structs if va in obj.member_funcs)
    header = emit_unified_header(replace(unified, structs=objects, signatures={va: sig}))
    # A callee-only pointer type needs a file-scope tag, not a prototype-local one.
    tags = {typ.removesuffix(" *") for callee in callees.values() for _, typ in callee.params
            if typ.startswith("struct ") and typ.endswith(" *")}
    for tag in sorted(tags - {f"struct {obj.name}" for obj in objects}):
        header += f"{tag};\n"
    for addr, callee in callees.items():
        if addr != va:
            args = ", ".join(f"{typ} {name}" for name, typ in callee.params)
            header += f"extern {callee.return_type} {callee.name}({args or 'void'});\n"
    fields = {(var, f.offset): (f"field_0x{f.offset:02X}", "bytes" if f.has_overlap else f.kind)
              for (owner, var), obj in unified.node_types.items() if owner == va for f in obj.fields}
    callee_names = {addr: callee.name for addr, callee in callees.items()}
    callee_sigs = {addr: tuple(typ for _, typ in callee.params) for addr, callee in callees.items()}
    source = emit_semantic_c(hir, field_map=fields, param_types=dict(sig.params),
                             callee_names=callee_names, return_type=sig.return_type,
                             callee_sigs=callee_sigs)
    return header, source, frozenset((sig.name, *callee_names.values()))


def benchmark(rows, inputs, compiler, *, pe=False, c11=None):
    """Measure every selected VA including refusals. No replacement sampling."""
    roots = {row["va"] for row in rows}
    helpers = sorted(inputs.keys() - roots)
    helper_rows = [dict(va=va, front_ms=0) for va in helpers]
    graph = [*rows, *helper_rows]
    identifiers = {}
    for row in graph:
        row["attempt_ms"] = row["front_ms"] + row.get("helper_ms", 0)
        va = row["va"]
        row["lifted"] = va in inputs
        if pe and row["lifted"]:
            start = perf_counter()
            try:
                identifiers[va] = function_name(inputs[va])
            except ValueError as exc:
                row["refusal"] = f"summary ValueError: {exc}"
            row["attempt_ms"] += elapsed(start)
    counts = Counter(identifiers.values())
    names = {name: va for va, name in identifiers.items() if counts[name] == 1}
    summaries = []
    for row in graph:
        va = row["va"]
        if not row["lifted"]:
            continue
        hir = inputs[va]
        if pe and va in roots:
            headers = "#include <stdint.h>\n#include <stddef.h>\n#include <math.h>\n"
            row["raw"] = measure(hir, headers, compiler, c11, row["front_ms"])
        if pe and va not in identifiers:
            continue
        start = perf_counter()
        try:
            if pe:
                calls = {name: target for name, target in direct_calls(hir, names).items()
                         if target in identifiers}
                targets = set(calls.values())
                summary = extract(va, identifiers[va], hir, calls)
            else:
                targets = hir.callees
                summary = sh_summary(hir, inputs)
            row["helpers"] = sorted(targets.intersection(helpers))
            # A bad observation must not prevent benchmarking the rest of the graph.
            if any(a.offset < 0 for a in summary.accesses) or summary.vcalls:
                unify_subgraph([summary])
            summaries.append(summary)
            row["flows"] = len(summary.calls)
        except (ValueError, KeyError, IndexError, TypeError, RecursionError) as exc:
            row["refusal"] = f"summary {type(exc).__name__}: {exc}"
        row["attempt_ms"] += elapsed(start)
    start = perf_counter()
    unified = unify_subgraph(summaries)
    helper_ms = sum(row["attempt_ms"] for row in helper_rows)
    share = (elapsed(start) + helper_ms) / max(1, len(roots.intersection(unified.signatures)))
    for row in rows:
        va = row["va"]
        if va not in unified.signatures:
            continue
        row["attempt_ms"] += share
        start = perf_counter()
        try:
            header, source, declared = emit_one(va, inputs[va], unified)
        except (ValueError, KeyError, IndexError, TypeError, RecursionError) as exc:
            row["refusal"] = f"emit {type(exc).__name__}: {exc}"
            row["attempt_ms"] += elapsed(start)
            continue
        row["cold"] = measure(source, header, compiler, c11, row["attempt_ms"] + elapsed(start),
                              declared_symbols=declared)
        row["attempt_ms"] = row["cold"]["total_ms"]
    summary = {k: aggregate([r for r in rows if r["stratum"] == k], unified.structs)
               for k in STRATA}
    summary["all"] = aggregate(rows, unified.structs, graph_vas=inputs)
    return dict(rows=rows, helper_vas=helpers, summary=summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    sh = modes.add_parser("sh4")
    win = modes.add_parser("pe")
    for sub in (sh, win):
        sub.add_argument("--binary", type=assert_clean_room_path, required=True)
    for name in ("bodies", "ledger"):
        sh.add_argument("--" + name, type=assert_clean_room_path, required=True)
    for name in ("base", "end"):
        sh.add_argument("--" + name, type=lambda v: int(v, 0), required=True)
    win.add_argument("--zword", type=Path, required=True)
    win.add_argument("--max-callees", type=int, default=150)
    args = parser.parse_args()
    cl = find_visual_cpp()
    pe = args.mode == "pe"
    if cl and not pe:
        cl = cl.parent.parent / "x86" / cl.name
    if not cl or not cl.is_file():
        parser.error("MSVC missing for target pointer width")
    if pe:
        extents = pe_extents(args.binary)
        rows = stratified_sample(extents)
        inputs = decompile(args.binary, args.zword, rows, max_callees=args.max_callees, extents=extents)
    else:
        data = args.binary.read_bytes()
        groups = body_ranges(args.bodies.read_text().splitlines(), args.base, args.end, len(data))
        rows = stratified_sample((va, sum(hi-lo for lo, hi in spans)) for va, spans in groups.items())
        inputs = lift_rows(rows, groups, data, args.base, json.loads(args.ledger.read_text(encoding="utf8")))
    c11 = msvc_strict_compiler(cl, ("/W4", "/WX", "/TC", "/c", "/std:c11"))
    report = benchmark(rows, inputs, msvc_strict_compiler(cl), pe=pe, c11=c11)
    print(json.dumps(report, allow_nan=False))


if __name__ == "__main__":
    main()
