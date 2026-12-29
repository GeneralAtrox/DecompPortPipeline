"""Artifact-backed, half-open translation unit boundaries."""
from __future__ import annotations

import json
from dataclasses import KW_ONLY, asdict, dataclass

PROVENANCE_KINDS = frozenset({"pdb_dbi", "linker_map", "dtk_splits", "sh_manifest"})


class ProvenanceError(ValueError):
    """The evidence cannot establish a translation unit."""


def _check(*, texts=(), numbers=(), flags=()):
    if any(not isinstance(v, str) or not v.strip() for v in texts):
        raise ProvenanceError("expected non-empty name or identifier")
    if any(type(v) is not int or v < 0 for v in numbers):
        raise ProvenanceError("expected non-negative integer address or size")
    if any(type(v) is not bool for v in flags):
        raise ProvenanceError("expected boolean flags")


@dataclass(frozen=True, slots=True)
class TuSectionSpan:
    section: str
    start_va: int
    end_va: int
    _: KW_ONLY
    readonly: bool = False
    bss: bool = False
    executable: bool = False

    def __post_init__(self):
        _check(texts=(self.section,), numbers=(self.start_va, self.end_va),
               flags=(self.readonly, self.bss, self.executable))
        if self.end_va < self.start_va:
            raise ProvenanceError(f"reversed {self.section} span")


@dataclass(frozen=True, slots=True)
class TuFunction:
    name: str
    va: int
    size: int
    section: str = ".text"
    _: KW_ONLY
    is_static: bool = False

    def __post_init__(self):
        _check(texts=(self.name, self.section), numbers=(self.va, self.size), flags=(self.is_static,))
        if not self.size:
            raise ProvenanceError(f"{self.name} needs a positive function size")


@dataclass(frozen=True, slots=True)
class TuDataItem:
    name: str
    va: int
    size: int
    section: str
    _: KW_ONLY
    readonly: bool = False
    bss: bool = False
    is_static: bool = False

    def __post_init__(self):
        _check(texts=(self.name, self.section), numbers=(self.va, self.size),
               flags=(self.readonly, self.bss, self.is_static))


@dataclass(frozen=True, slots=True)
class ProvenTu:
    unit_id: str
    provenance: str
    source_artifact: str
    arch: str
    sections: tuple[TuSectionSpan, ...]
    functions: tuple[TuFunction, ...]
    data_items: tuple[TuDataItem, ...] = ()
    _: KW_ONLY
    image_base: int = 0

    def __post_init__(self):
        _check(texts=(self.unit_id, self.source_artifact, self.arch, self.provenance),
               numbers=(self.image_base,))
        if self.provenance not in PROVENANCE_KINDS:
            raise ProvenanceError(f"unsupported provenance {self.provenance!r}")
        for entries, cls in ((self.sections, TuSectionSpan), (self.functions, TuFunction),
                             (self.data_items, TuDataItem)):
            if not isinstance(entries, tuple) or any(not isinstance(e, cls) for e in entries):
                raise ProvenanceError(f"expected a tuple of {cls.__name__}")
        if not self.functions:
            raise ProvenanceError("no functions")
        if len({f.va for f in self.functions}) != len(self.functions):
            raise ProvenanceError("duplicate function VA")
        groups = [self.functions]
        groups.extend([d for d in self.data_items if d.section == name]
                      for name in {d.section for d in self.data_items})
        for group in groups:
            ordered = sorted(group, key=lambda item: (item.va, item.size))
            for prev, curr in zip(ordered, ordered[1:]):
                if prev.va + prev.size > curr.va:
                    raise ProvenanceError(f"overlapping symbols {prev.name} and {curr.name}")
        end = 0
        for span in sorted(self.sections, key=lambda s: s.start_va):
            if span.start_va == span.end_va:
                continue
            if span.start_va < end:
                raise ProvenanceError(f"overlapping section at {span.start_va:#x}")
            end = span.end_va
        for item in (*self.functions, *self.data_items):
            if not any(s.section == item.section and s.start_va <= item.va
                       and item.va + item.size <= s.end_va for s in self.sections):
                raise ProvenanceError(f"{item.name} outside {item.section} in {self.unit_id}")

    @property
    def ordered_functions(self) -> tuple[TuFunction, ...]:
        return tuple(sorted(self.functions, key=lambda f: f.va))

    def function_by_name(self, name: str) -> TuFunction | None:
        return _named(self.functions, name)

    def function_at(self, va: int) -> TuFunction | None:
        return next((f for f in self.functions if f.va == va), None)

    def data_by_name(self, name: str) -> TuDataItem | None:
        return _named(self.data_items, name)

    def owns_va(self, va: int) -> bool:
        return any(s.start_va <= va < s.end_va for s in self.sections)

    def to_json(self) -> dict:
        row = asdict(self)
        for key in ("sections", "functions", "data_items"):
            row[key] = list(row[key])
        return row

    @classmethod
    def from_json(cls, value: dict | str) -> ProvenTu:
        try:
            row = json.loads(value) if isinstance(value, str) else dict(value)
            row.setdefault("data_items", [])
            for key, entry in (("sections", TuSectionSpan), ("functions", TuFunction),
                               ("data_items", TuDataItem)):
                if not isinstance(row[key], (list, tuple)):
                    raise ProvenanceError(f"invalid {key}")
                row[key] = tuple(entry(**item) for item in row[key])
            return cls(**row)
        except (TypeError, ValueError, KeyError, AttributeError) as error:
            raise ProvenanceError(str(error)) from error


def _named(entries, name):
    found = [item for item in entries if item.name == name]
    if len(found) > 1:
        raise ProvenanceError(f"ambiguous name {name}")
    return next(iter(found), None)
