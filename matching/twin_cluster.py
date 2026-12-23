"""Group one function's copies across target builds into the three twin classes.

- identical_twin: the same bytes once linker fields are masked, with matching relocation targets.
- compiler_variant_twin: two known compilers, the same control flow, constants and references.
- patch_delta: anything else; the source needs a version guard.
"""
from __future__ import annotations

import difflib
import os
import re
from dataclasses import dataclass, field
from itertools import combinations
from typing import Iterable, Literal, Mapping

from arch import get_adapter
from core.codec import Record
from core.filelock import write_json
from core.schema import RelocSite, SliceRecord

CLUSTERS_SCHEMA = "decompile-pipeline-clusters/1"
TwinClass = Literal["identical_twin", "compiler_variant_twin", "patch_delta"]
_WORST = {"identical_twin": 0, "compiler_variant_twin": 1, "patch_delta": 2}
SIMILARITY_FLOOR = 0.75

# Names that only say where something is, or that a compiler numbered; they differ between builds.
_PLACE_NAME = re.compile(r"^(?:(?:lbl|fn|sub|data|bss|FUN|DAT|LAB|jumptable|switchdata|unk)_|0x|\$|_\$)")
# The mangled name of a string literal that is a source file's path; the group is the file name.
_SOURCE_PATH = re.compile(r"^\?\?_C@.*?(?:\?2|@)((?:(?!\?2)[^@])+\?4(?:cpp|c|h|inl)\?\$AA@)$")
_PLACE_KINDS = frozenset({"address", "code", "outside", "unexpanded"})
_FLOW = re.compile(r"^(?:j\w+|call|ret\w*|loop\w*|b|bl|blr|bctr\w*|b(?:eq|ne|lt|gt|le|ge|dnz)\w*)$")
_NUMBER = re.compile(r"(?<![\w])-?(?:0x[0-9a-f]+|\d+)(?![\w])")
_REGISTER = re.compile(r"\b(?:e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p|r\d+|f\d+|st\(\d\))\b")
_STACK = re.compile(r"\b(?:e?sp|e?bp|rsp|r1)\b")


@dataclass(frozen=True)
class TwinCluster(Record):
    symbol_id: str
    klass: TwinClass
    builds: tuple[str, ...]
    variants: tuple[tuple[str, ...], ...]  # builds whose code is identical, one group per version
    similarity: float  # the least alike pair of versions
    reason: str
    compilers: dict[str, str] = field(default_factory=dict)


Names = Mapping[int, str]  # what a build has at an address


def _identity(site: RelocSite, seen: dict[str, int], names: Names) -> tuple:
    """What a relocation refers to, told the same way whichever build it comes from. A linked
    program gives only the target's address; `names` says what is there."""
    if site.target_kind == "self":
        return ("self",)
    name, kind = site.target_name, site.target_kind
    if kind == "address" and (known := names.get(int(name, 16))):
        name, kind = known, "named"
    if found := _SOURCE_PATH.match(name):  # `__FILE__`: the checkout folder differs, not the file
        return ("file", found[1].casefold())
    if not (kind in _PLACE_KINDS or _PLACE_NAME.match(name)):
        # A name is the identity, whether this build's split object defines it or imports it.
        return ("name", name)
    if site.target_const_bytes_b64 is not None:
        nested = _relocation_shape(site.target_relocs, names)
        return ("bytes", site.target_const_bytes_b64, nested)
    return ("place", seen.setdefault(name, len(seen)))


def _relocation_shape(relocs: Iterable[RelocSite], names: Names) -> tuple:
    seen: dict[str, int] = {}
    return tuple((s.offset, s.kind, s.addend, _identity(s, seen, names)) for s in relocs)


def _same_relocations(one: tuple, other: tuple) -> bool:
    """Equal, where a target that one build has not named yet matches what the other calls it."""
    if len(one) != len(other):
        return False
    for (*site, target), (*site_2, target_2) in zip(one, other):
        unnamed = (target[0] == "place") + (target_2[0] == "place")
        if site != site_2 or (target != target_2 and unnamed != 1):
            return False
    return True


@dataclass(frozen=True)
class _Shape:
    masked: tuple[str, bytes]
    relocations: tuple
    lines: tuple[str, ...]
    flow: tuple[str, ...]
    constants: frozenset[str]
    references: frozenset
    unnamed: int

    def identical_to(self, other: _Shape) -> bool:
        same = self.masked == other.masked
        return same and _same_relocations(self.relocations, other.relocations)


def _shape(record: SliceRecord, names: Names) -> _Shape:
    adapter = get_adapter(record.arch)
    masked = adapter.mask_relocs(record.raw_bytes, record.relocs)
    masked = masked[: record.size - record.alignment_nops]
    lines, flow, constants = [], [], set()
    for insn in adapter.disasm(masked):
        operands = insn.op_str
        if _FLOW.match(insn.mnemonic):
            flow.append(insn.mnemonic)
            operands = "" if _NUMBER.fullmatch(operands.strip()) else operands
        else:
            for part in operands.split(","):
                if not _STACK.search(part):
                    constants |= {n for n in _NUMBER.findall(part) if n not in ("0", "1")}
        lines.append(f"{insn.mnemonic} {_REGISTER.sub('r', operands)}".strip())
    shape = _relocation_shape(record.relocs, names)
    targets = [target for *_, target in shape]
    references = frozenset(t for t in targets if t[0] in ("name", "bytes", "file"))
    return _Shape(
        masked=(record.arch, masked),
        relocations=shape,
        lines=tuple(lines),
        flow=tuple(flow),
        constants=frozenset(constants),
        references=references,
        unnamed=sum(target[0] == "place" for target in targets),
    )


def _compare(
    one: _Shape, other: _Shape, compilers: tuple[str | None, str | None], floor: float
) -> tuple[TwinClass, float, str]:
    """Two versions that are not identical."""
    similarity = difflib.SequenceMatcher(None, one.lines, other.lines, autojunk=False).ratio()
    differences = []
    if one.flow != other.flow:
        differences.append("control flow differs")
    if one.constants != other.constants:
        odd = sorted(one.constants ^ other.constants)[:4]
        differences.append(f"constants differ ({', '.join(odd)})")
    missing, extra = one.references - other.references, other.references - one.references
    if len(missing) > other.unnamed or len(extra) > one.unnamed:
        differences.append("referenced symbols or data differ")
    if similarity < floor:
        differences.append(f"similarity {similarity:.2f} is below {floor:.2f}")
    if differences:
        return "patch_delta", similarity, "; ".join(differences)
    first, second = compilers
    if not first or not second or first == second:
        why = "one compiler" if first and second else "no compiler evidence"
        return "patch_delta", similarity, f"code differs with {why}"
    return "compiler_variant_twin", similarity, f"{first} and {second} share flow and references"


def cluster_twins(
    records: Iterable[SliceRecord],
    *,
    compilers: Mapping[str, str] | None = None,
    names: Mapping[str, Names] | None = None,
    similarity_floor: float = SIMILARITY_FLOOR,
) -> list[TwinCluster]:
    """One cluster for each symbol present in two or more builds, in symbol order.

    `compilers` maps a build to its compiler, and wins over a record's own fingerprint.
    `names` gives each linked build's names by address, so that calls of two functions differ.
    """
    by_symbol: dict[str, dict[str, SliceRecord]] = {}
    for record in records:
        builds = by_symbol.setdefault(record.symbol_id, {})
        if record.build_id in builds:
            raise ValueError(f"{record.symbol_id} appears twice in build {record.build_id}")
        builds[record.build_id] = record
    clusters = []
    for symbol in sorted(by_symbol):
        builds = by_symbol[symbol]
        if len(builds) < 2:
            continue
        used = {
            build: name
            for build in sorted(builds)
            if (name := (compilers or {}).get(build) or builds[build].compiler_fingerprint)
        }
        versions: list[tuple[_Shape, list[str]]] = []
        for build in sorted(builds):
            shape = _shape(builds[build], (names or {}).get(build, {}))
            for seen, group in versions:
                if seen.identical_to(shape):
                    group.append(build)
                    break
            else:
                versions.append((shape, [build]))
        klass, similarity, reason = "identical_twin", 1.0, "masked bytes and references match"
        for (one, first), (other, second) in combinations(versions, 2):
            pair = (used.get(first[0]), used.get(second[0]))
            found, ratio, why = _compare(one, other, pair, similarity_floor)
            similarity = min(similarity, ratio)
            if _WORST[found] > _WORST[klass]:
                klass, reason = found, f"{first[0]} and {second[0]}: {why}"
        clusters.append(
            TwinCluster(
                symbol_id=symbol,
                klass=klass,
                builds=tuple(sorted(builds)),
                variants=tuple(tuple(group) for _, group in versions),
                similarity=round(similarity, 4),
                reason=reason,
                compilers=used,
            )
        )
    return clusters


def write_clusters(path: str | os.PathLike[str], clusters: Iterable[TwinCluster]) -> None:
    """`clusters.json`, the same for the same input."""
    ordered = sorted(clusters, key=lambda cluster: cluster.symbol_id)
    counts = {klass: sum(c.klass == klass for c in ordered) for klass in _WORST}
    rows = [cluster.to_json() for cluster in ordered]
    write_json(path, {"schema": CLUSTERS_SCHEMA, "counts": counts, "clusters": rows})
