"""Predict x86 COFF storage for referenced, zero-filled definitions in a single TU."""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, replace


def c1_bss_key(name: str, *, function: str = "", block_index: int = 1) -> int:
    """VC7 C1 identifier bucket. C block statics enter under their decorated name."""
    if function:
        if not 1 <= block_index <= 9:
            raise ValueError("expected a single-digit block index")
        name = f"?{name}@?{block_index}??{function}@@9@9"
    data = name.encode("ascii")
    state = 0xB170A1BF
    stop = len(data) & ~3
    # The tail is mixed one byte at a time, never as a zero-padded word.
    for i in range(0, stop, 4):
        state = (state + int.from_bytes(data[i:i + 4], "little")) * 1025 & 0xFFFFFFFF
        state ^= state >> 6
    for byte in data[stop:]:
        state = (state + byte) * 1025 & 0xFFFFFFFF
        state ^= state >> 6
    state = state * 1664525 + 1013904223
    return (state ^ (state >> 16)) & 1023


@dataclass(frozen=True)
class BssDecl:
    """In declaration order. Supply first_mention when references precede definitions
    or VC7 C++ local statics are used out of order. size and alignment are bytes.
    """
    name: str
    size: int = 4
    static: bool = True
    zero: bool = False
    function: str = ""
    block_index: int = 1
    alignment: int = 1
    first_mention: int | None = None
    decorated_name: str = ""  # VC6 C++ block static, including function and type

    @property
    def key(self) -> int:
        return c1_bss_key(self.name, function=self.function, block_index=self.block_index)


@dataclass(frozen=True)
class PredictedBssLayout:
    order: tuple[str, ...]
    offsets: dict[str, int]
    common: tuple[str, ...]
    comdat: tuple[str, ...]
    keys: dict[str, int]


def _major(compiler: str) -> int:
    match = re.match(r"msvc(6|7|14)(?:\.|$)", compiler.lower())
    if not match:
        raise ValueError(f"unsupported .bss ordering for {compiler}")
    return int(match[1])


def _vc6_key(decl: BssDecl, c_mode: bool) -> int:
    name = decl.name
    if decl.function:
        if c_mode:
            name = f"?{name}@?{decl.block_index}??{decl.function}@@9@9"
        elif decl.decorated_name:
            name = decl.decorated_name.removeprefix("_")
        else:
            raise ValueError("VC6 C++ block static requires its decorated name")
    state = 0
    for byte in name.encode("ascii"):
        state = (state * 4 + (state >> 4) + byte) & 0xFFFFFFFF
    return (state ^ (state >> 16)) & 1023


def predict_msvc_bss_order(decls: Sequence[BssDecl], *, compiler: str, c_mode: bool,
                           pch: bool) -> PredictedBssLayout:
    """COMMON has no address order. Each COMDAT starts at zero in its own section."""
    major = _major(compiler)
    shared, common, comdat, keys = [], [], [], {}
    seen = set()
    for index, decl in enumerate(decls):
        name = decl.name
        if name in seen or not name:
            raise ValueError("declaration names must be unique and nonempty")
        seen.add(name)
        if decl.size < 1 or decl.alignment < 1 or decl.alignment & (decl.alignment - 1):
            raise ValueError("expected a positive size and power-of-two alignment")
        mention = index if decl.first_mention is None else decl.first_mention
        if decl.function and not decl.static:
            raise ValueError("automatic locals do not have static storage")
        if c_mode and not decl.static and not decl.zero:
            common.append(name)
            continue
        if decl.function and not c_mode and major != 6:
            comdat.append((-mention if major == 7 else index, name))
            continue
        if major == 14:
            # /TP emits external definitions first, then internal definitions.
            rank = (int(not c_mode and decl.static), index)
        elif decl.zero:
            rank = (1024, index)
        elif major == 7:
            keys[name] = decl.key
            rank = (keys[name], -index)
        elif pch:
            rank = (0, -mention)
        else:
            keys[name] = _vc6_key(decl, c_mode)
            rank = (keys[name], -index)
        shared.append((rank, index, decl))

    offsets, cursor, gaps = {}, 0, []
    for _, _, decl in sorted(shared):
        if decl.size == 8:
            # Assume a scalar unless the caller supplies an aggregate's alignment.
            align = 8 if decl.alignment == 1 else decl.alignment
        else:
            align = max(decl.alignment, 8 if decl.size >= 64 else min(4, 1 << (decl.size - 1).bit_length()))
        # VC14 fills alignment holes with later definitions that fit.
        for i, (start, end) in enumerate(gaps):
            if start % align == 0 and start + decl.size <= end:
                offsets[decl.name] = start
                gaps[i] = (start + decl.size, end)
                break
        else:
            start = (cursor + align - 1) & -align
            if major == 14 and start != cursor:
                gaps.append((cursor, start))
            offsets[decl.name] = start
            cursor = start + decl.size
    offsets = dict(sorted(offsets.items(), key=lambda item: item[1]))
    return PredictedBssLayout(tuple(offsets), offsets, tuple(common),
                              tuple(name for _, name in sorted(comdat)), keys)


@dataclass(frozen=True)
class BssOrderDiagnosis:
    predicted: PredictedBssLayout
    matches: bool
    proposals: tuple[str, ...]
    constraints: dict[str, tuple[int, int]]


def diagnose_bss_order_mismatch(decls: Sequence[BssDecl], target_order: Sequence[str], *,
                                compiler: str, c_mode: bool, pch: bool) -> BssOrderDiagnosis:
    """Compare the shared .bss only. Recheck each proposed change against the whole order.
    Linkage changes require independent symbol evidence before applying them.
    """
    def predict(items):
        return predict_msvc_bss_order(items, compiler=compiler, c_mode=c_mode, pch=pch)

    layout = predict(decls)
    target = tuple(target_order)
    if len(set(target)) != len(target):
        raise ValueError("duplicate target symbol")
    if layout.order == target:
        return BssOrderDiagnosis(layout, True, (), {})
    proposals, constraints = [], {}
    if set(target) - {d.name for d in decls}:
        raise ValueError("unknown target symbol")
    for i, decl in enumerate(decls):
        for field, action in (("zero", "remove = 0" if decl.zero else "add = 0"),
                              ("static", "make external" if decl.static else "make static")):
            if field == "static" and decl.function:
                continue
            trial = list(decls)
            trial[i] = replace(decl, **{field: not getattr(decl, field)})
            if predict(trial).order == target:
                proposals.append(f"{decl.name}: {action}")
    # VC7 has one boundary between the hash buckets and the written zero list.
    # Try all boundaries without permuting identifiers or inventing declarations.
    if _major(compiler) == 7 and set(target) == set(layout.order):
        splits = []
        for boundary in range(len(target) + 1):
            zeros = set(target[boundary:])
            edits = [d for d in decls if d.name in layout.offsets and d.zero != (d.name in zeros)]
            if len(edits) < 2:
                continue
            changed = {d.name for d in edits}
            trial = [replace(d, zero=not d.zero) if d.name in changed else d for d in decls]
            if predict(trial).order == target:
                actions = [f"{d.name}: {'remove' if d.zero else 'add'} = 0" for d in edits]
                splits.append((len(actions), ", ".join(actions)))
        if splits and not proposals:
            proposals.append(min(splits)[1])
    keys = layout.keys
    hashed = [n for n in target if n in keys]
    indices = {d.name: i for i, d in enumerate(decls)}
    for i, name in enumerate(hashed):
        left = hashed[i - 1] if i else None
        right = hashed[i + 1] if i + 1 < len(hashed) else None
        lo = keys[left] + (indices[left] < indices[name]) if left else 0
        hi = keys[right] - (indices[name] < indices[right]) if right else 1023
        if lo <= hi and not lo <= keys[name] <= hi:
            constraints[name] = (lo, hi)
    if set(target) == set(layout.order):
        wrong = [a for a, b in zip(layout.order, target) if a != b]
        if len(wrong) == 2:
            a, b = wrong
            if keys.get(a) == keys.get(b):
                trial = list(decls)
                i, j = indices[a], indices[b]
                trial[i], trial[j] = trial[j], trial[i]
                if predict(trial).order == target:
                    proposals.append(f"swap declarations of {a} and {b}")
    return BssOrderDiagnosis(layout, False, tuple(proposals), constraints)
