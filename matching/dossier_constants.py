"""Suggest header expressions for finite IEEE-754 constants without compiling anything."""
from __future__ import annotations

import math
import struct
from bisect import bisect_left
from collections.abc import Iterable, Mapping
from typing import Literal

Width = Literal[32, 64]
Target = float | tuple[float, Width]
_FORMATS = {32: struct.Struct(">f"), 64: struct.Struct(">d")}


def _round(value: float, width: Width) -> float:
    if width == 64:
        return value
    try:
        return _FORMATS[32].unpack(_FORMATS[32].pack(value))[0]
    except OverflowError:
        return math.copysign(math.inf, value)


def _ordinal(value: float, width: Width) -> int:
    """Consecutive integers in float order, with distinct negative and positive zero."""
    bits = int.from_bytes(_FORMATS[width].pack(value), "big")
    sign = 1 << (width - 1)
    return sign - 1 - bits if bits & sign else bits


def _headers(header_consts: Mapping[str, float] | Iterable[float], width: Width) -> list[tuple[float, str]]:
    items = header_consts.items() if isinstance(header_consts, Mapping) else (
        (repr(value), value) for value in header_consts
    )
    result = []
    for name, value in items:
        try:
            number = _round(float(value), width)
        except OverflowError:
            continue
        if math.isfinite(number):
            result.append((number, str(name)))
    return sorted(result)


def _expressions(headers: list[tuple[float, str]], width: Width, target: float):
    """Search for b near the inverse of each operation instead of enumerating all pairs."""
    values = [n for n, _ in headers]
    scale = _round(_round(math.pi, width) / 180.0, width)
    one = "1.0f" if width == 32 else "1.0"
    half = "180.0f" if width == 32 else "180.0"
    for a, name in headers:
        yield a, name
        yield -a, f"-{name}"
        yield a * a, f"{name} * {name}"
        if a:
            yield 1.0 / a, f"{one} / {name}"
        yield a * scale, f"{name} * (pi / {half})"
        for op, wanted in (("+", target - a), ("-", a - target)):
            at = bisect_left(values, wanted)
            for b, other in headers[max(0, at - 1):at + 1]:
                if name != other:
                    yield a + b if op == "+" else a - b, f"{name} {op} {other}"


def explain_constants(
    target_consts: Iterable[Target] | Mapping[str, Target],
    header_consts: Mapping[str, float] | Iterable[float],
) -> list[str]:
    """Explain each target by exact or 1–4 ULP matches, closest first.

    Inputs are decoded numbers. Use (value, 32) or (value, 64) for a known storage width.
    A bare number is tried as double and, if exactly representable, also as single.
    Header names are retained when given. Evaluate with each precision before rounding
    to storage width, so the hints distinguish intermediate from final rounding.
    """
    if not isinstance(header_consts, Mapping):
        header_consts = tuple(header_consts)
    tables = {width: _headers(header_consts, width) for width in (32, 64)}
    items = target_consts.items() if isinstance(target_consts, Mapping) else (
        ("", value) for value in target_consts
    )
    result = []
    for label, target in items:
        if isinstance(target, tuple):
            value, width = target
            if width not in _FORMATS:
                raise ValueError("constant width must be 32 or 64")
            widths = (width,)
        else:
            value = float(target)
            widths = (32, 64) if _round(value, 32) == value else (64,)
        for storage in widths:
            wanted = _round(float(value), storage)
            if not math.isfinite(wanted):
                continue
            key = _ordinal(wanted, storage)
            best = {}
            for precision, table in tables.items():
                for raw, expr in _expressions(table, precision, wanted):
                    candidate = _round(_round(raw, precision), storage)
                    if not math.isfinite(candidate):
                        continue
                    distance = abs(_ordinal(candidate, storage) - key)
                    if distance > 4:
                        continue
                    rank = (distance, precision != storage, len(expr), expr)
                    if expr not in best or rank < best[expr][0]:
                        best[expr] = rank, precision
            for (distance, _, _, expr), precision in sorted(best.values())[:6]:
                accuracy = "exact" if not distance else f"{distance} ULP"
                name = f"{label} " if label else ""
                result.append(f"{name}{wanted!r} (float{storage}) ~ {expr} [float{precision}, {accuracy}]")
    return result
