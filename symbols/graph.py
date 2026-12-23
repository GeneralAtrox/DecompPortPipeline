"""Every name claimed for every symbol, and which claim counts.

Five streams supply names. A stronger stream always wins over a weaker one, whatever their
confidence. Within a stream the more confident claim wins, and two equally confident claims for
different names leave the symbol without one: a wrong name costs more than a missing one.
"""
from __future__ import annotations

import os
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Iterable, Iterator, get_args, get_type_hints

from core.codec import Record, SchemaError, require
from core.filelock import atomic_update_json, read_json
from core.schema import ProvenanceRecord

GRAPH_SCHEMA = "symbol-graph/1"
STREAMS: tuple[str, ...] = get_args(get_type_hints(ProvenanceRecord)["stream"])
_RANK = {stream: rank for rank, stream in enumerate(STREAMS)}

# Names that tools make from an address, a stack slot or an offset. `fn_1_2A40` is one from a
# relocatable module. The number must hold a digit or be long, so `data_face` stays a real name, or
# be in capitals, as IDA writes `sub_ABCDEF`. Data also has real names with a number, such as
# `D_1234`, `word_16` and `byte_2000`: there an address has six digits, or four with a letter in IDA.
_ADDRESS = (
    r"(?:\d{1,3}_)?(?:0x)?"
    r"(?:(?=[0-9A-Fa-f]*\d|[0-9A-Fa-f]{8})[0-9A-Fa-f]{2,16}|[0-9A-F]{5,16})"
)
_LONG_ADDRESS = (
    r"(?:0x[0-9A-Fa-f]{2,16}"
    r"|(?=[0-9A-Fa-f]*\d|[0-9A-Fa-f]{8}|[0-9A-F]{6})[0-9A-Fa-f]{6,16})"
)
_IDA_ADDRESS = rf"(?:{_LONG_ADDRESS}|(?=[0-9A-F]*[A-F])(?=[0-9A-F]*\d)[0-9A-F]{{4,5}}|[A-F]{{5}})"
_PLACEHOLDER = re.compile(
    r"(?<![A-Za-z0-9_])_*(?:(?:thunk|j|nullsub)_+)*(?:"
    rf"(?:fn|sub|func|lbl|gap|data|off|flt|dbl|loc|unk|jpt|jumptable)_{_ADDRESS}"
    rf"|(?:D|jtbl)_{_LONG_ADDRESS}|(?:byte|word|dword|qword|xmmword|stru|asc)_{_IDA_ADDRESS}"
    rf"|(?:DAT|FUN|LAB|PTR|SUB|UNK|PTR_\w+|switchD)_{_ADDRESS}"
    r"|(?:nullsub|unknown_libname)_\d+|caseD_[0-9A-Fa-f]+"  # these are numbered
    r"|field_?0x[0-9A-Fa-f]+|field_[0-9A-Fa-f]*\d[0-9A-Fa-f]*|param_(?:\d+|N)"
    r"|(?:local|arg)_[0-9A-Fa-f]*\d[0-9A-Fa-f]*|\w+_vfunc\d+"
    r")(?![A-Za-z0-9])"
)


def is_placeholder(name: str) -> bool:
    """True for a made-up name, plain or inside a mangled or qualified one."""
    return not name.strip() or bool(_PLACEHOLDER.search(name))


@dataclass(frozen=True)
class Conflict(Record):
    """A claim that did not count. `kept` is None where an equal claim left the symbol unnamed."""

    build_id: str
    symbol_id: str
    kept: str | None
    kept_stream: str
    refused: str
    refused_stream: str


@dataclass(frozen=True)
class _GraphFile(Record):
    schema: str
    claims: tuple[ProvenanceRecord, ...] = ()
    conflicts: tuple[Conflict, ...] = ()  # for readers; worked out again from the claims

    def __post_init__(self) -> None:
        require(self.schema == GRAPH_SCHEMA, f"schema must be {GRAPH_SCHEMA!r}")


Key = tuple[str, str]


class SymbolGraph:
    """Claims by (build, symbol). A placeholder is never accepted as a claim."""

    def __init__(self, claims: Iterable[ProvenanceRecord] = ()) -> None:
        self._claims: dict[Key, dict[tuple[str, str, str], ProvenanceRecord]] = defaultdict(dict)
        self.refused_placeholders = 0
        for claim in claims:
            self.add(claim)

    def __len__(self) -> int:
        return len(self._claims)

    def add(self, claim: ProvenanceRecord) -> bool:
        """Record a claim; a repeated one keeps the higher confidence. False for a placeholder."""
        require(claim.stream in _RANK, f"unknown stream {claim.stream!r}")
        if is_placeholder(claim.name):
            self.refused_placeholders += 1
            return False
        known = self._claims[claim.build_id, claim.symbol_id]
        key = claim.stream, claim.source, claim.name
        if key not in known or known[key].confidence < claim.confidence:
            known[key] = claim
        return True

    def claims(self, build_id: str, symbol_id: str) -> list[ProvenanceRecord]:
        """Strongest first, in an order that does not depend on when each was added."""
        known = self._claims.get((build_id, symbol_id), {})
        return sorted(
            known.values(), key=lambda c: (_RANK[c.stream], -c.confidence, c.name, c.source)
        )

    def resolve(self, build_id: str, symbol_id: str) -> ProvenanceRecord | None:
        """The claim that counts, with the confidence of all claims together; None if there is
        none or the strongest ones disagree."""
        claims = self.claims(build_id, symbol_id)
        if not claims:
            return None
        best = claims[0]
        if any(_ties(best, other) for other in claims):
            return None
        return ProvenanceRecord(
            best.build_id,
            best.symbol_id,
            best.name,
            best.stream,
            best.source,
            _confidence(best, claims),
            best.evidence,
        )

    def name(self, build_id: str, symbol_id: str) -> str | None:
        found = self.resolve(build_id, symbol_id)
        return found.name if found else None

    def resolved(self, build_id: str | None = None) -> Iterator[ProvenanceRecord]:
        for build, symbol in sorted(self._claims):
            if build_id in (None, build) and (found := self.resolve(build, symbol)):
                yield found

    def conflicts(self, build_id: str | None = None) -> list[Conflict]:
        """Every claim for a name other than the one that counts."""
        found = []
        for build, symbol in sorted(self._claims):
            if build_id not in (None, build):
                continue
            claims = self.claims(build, symbol)
            kept = self.name(build, symbol)
            found += [
                Conflict(build, symbol, kept, claims[0].stream, claim.name, claim.stream)
                for claim in claims
                if claim.name != kept
            ]
        return found

    def check_zero_placeholders(
        self, build_id: str, symbols: Iterable[tuple[str, str]]
    ) -> list[str]:
        """The symbols that still have no real name. `symbols` lists every symbol of the build as
        (id, the name it has now); an empty result is the pass."""
        missing = []
        for symbol_id, current in symbols:
            if is_placeholder(self.name(build_id, symbol_id) or current):
                missing.append(symbol_id)
        return missing

    # --- persistence --------------------------------------------------------------------------

    def save(self, path: str | os.PathLike[str]) -> SymbolGraph:
        """Add this graph's claims to the file, under its lock, and return what it then holds.
        Another process may have written other claims since this graph was loaded."""
        merged = SymbolGraph()

        def update(content: Any) -> Any:
            if content is not None:
                for claim in _GraphFile.from_json(content, os.fspath(path)).claims:
                    merged._keep(claim, path)
            for claim in self._all():
                merged.add(claim)
            return merged.to_json()

        atomic_update_json(path, update)
        return merged

    def to_json(self) -> Any:
        """The content of a graph file, which `load` reads back."""
        return _GraphFile(GRAPH_SCHEMA, tuple(self._all()), tuple(self.conflicts())).to_json()

    @classmethod
    def load(cls, path: str | os.PathLike[str]) -> SymbolGraph:
        content = read_json(path)
        graph = cls()
        if content is not None:
            for claim in _GraphFile.from_json(content, os.fspath(path)).claims:
                graph._keep(claim, path)
        return graph

    def _keep(self, claim: ProvenanceRecord, path: str | os.PathLike[str]) -> None:
        if not self.add(claim):
            raise SchemaError(f"{path}: {claim.symbol_id} claims the placeholder {claim.name!r}")

    def _all(self) -> Iterator[ProvenanceRecord]:
        for key in sorted(self._claims):
            yield from self.claims(*key)


def _ties(best: ProvenanceRecord, other: ProvenanceRecord) -> bool:
    same_rank = (other.stream, other.confidence) == (best.stream, best.confidence)
    return same_rank and other.name != best.name


def _confidence(best: ProvenanceRecord, claims: list[ProvenanceRecord]) -> float:
    """Sources that agree raise it; one that disagrees lowers it by up to half."""
    doubt, against = 1.0, 0.0
    for claim in claims:
        if claim.name == best.name:
            doubt *= 1.0 - claim.confidence
        else:
            against = max(against, claim.confidence)
    return round((1.0 - doubt) * (1.0 - against / 2), 4)
