"""What a workspace says about itself, for `dp.py audit` and the status monitor.

Everything is only read. A workspace may be at any stage, so a file that is not there yet is
`absent` and one that can't be read is `damaged`; neither stops the rest.

The proof mode of a function is worked out as a wave does it: from the project's default, and from
the compiler gaps that `ingest.json` has for the function's unit in each target program. A unit that
Mode B was proven for has its blocker in `state/mode_b.json`; that counts for the functions that it
lists, and only if the record itself is sound.
"""
from __future__ import annotations

import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path, PurePosixPath
from typing import Any, get_args

from core.cleanroom import CleanRoomViolation, assert_clean_room_path
from core.wave.failure_reason import blocker_of
from core.filelock import read_json
from core.headers.requests import QueuedRequest, list_requests, queue_path
from core.onboard.onboard import INGEST_SCHEMA
from core.onboard.onboard import OUTPUT as ONBOARD
from core.onboard.headers import HEADERS_SCHEMA
from core.onboard.symbols import SYMBOLS_SCHEMA
from core.wave.orch_support import ledger_path, read_ledger
from core.wave.orch_types import LedgerEntry, WaveLedger
from core.onboard.prepare import INDEX_SCHEMA
from core.onboard.prepare import OUTPUT as PREPARED
from core.schema import Mode, ProjectConfig, load_project
from core.stamp import slug
from matching.twin_cluster import CLUSTERS_SCHEMA
from modes.mode_b.records import ModeBRecord, read_mode_b, record_of, records_path
from modes.mode_c.records import ModeCRecord, read_mode_c
from modes.mode_c.records import records_path as mode_c_records_path
from symbols.graph import GRAPH_SCHEMA

MODES: tuple[str, ...] = get_args(Mode)  # from the strongest proof to the weakest
PROJECT_FILE = "project.json"
DOCUMENTS = {
    "ingest": (ONBOARD / "ingest.json", INGEST_SCHEMA),
    "symbols": (ONBOARD / "symbols.json", SYMBOLS_SCHEMA),
    "provenance": (ONBOARD / "provenance.json", GRAPH_SCHEMA),
    "headers": (ONBOARD / "headers.json", HEADERS_SCHEMA),
    "clusters": (PREPARED / "clusters.json", CLUSTERS_SCHEMA),
    "packets": (PREPARED / "index.json", INDEX_SCHEMA),
}


def rows(document: Any, key: str) -> list[dict]:
    """The objects of a list, without what is none; empty if there is no such list."""
    found = document.get(key) if isinstance(document, dict) else None
    return [row for row in found if isinstance(row, dict)] if isinstance(found, list) else []


def table(document: Any, key: str) -> dict:
    found = document.get(key) if isinstance(document, dict) else None
    return found if isinstance(found, dict) else {}


@dataclass(frozen=True)
class Placement:
    """The mode a function can be proven in. `blockers` say what keeps it from Mode A."""

    mode: str
    unit: str = ""
    blockers: tuple[str, ...] = ()


@dataclass
class WorkspaceFacts:
    root: Path
    project: ProjectConfig | None = None
    documents: dict[str, dict] = field(default_factory=dict)
    states: dict[str, str] = field(default_factory=dict)  # `ok`, `absent` or `damaged: why`
    ledger: WaveLedger = field(default_factory=WaveLedger)
    requests: tuple[QueuedRequest, ...] = ()
    mode_b: dict[str, ModeBRecord] = field(default_factory=dict)  # by unit
    mode_c: dict[str, ModeCRecord] = field(default_factory=dict)  # by fn_id

    @property
    def name(self) -> str:
        return self.project.name if self.project else self.root.name

    @cached_property
    def build_names(self) -> frozenset[str]:
        """What a verdict may call a build of the project. If it has several programs, a wave
        names the one that holds the function, as `onboard` does."""
        found = set()
        part_builds = set()
        for build in self.project.builds if self.project else ():
            found.add(build.id)
            if len(build.binaries) > 1:
                found |= {f"{build.id}/{spec.name}" for spec in build.binaries}
            if build.format == "ps2" and build.function_inputs is not None:
                part_builds.add(build.id)
        for row in rows(self.documents.get("ingest"), "binaries"):
            build_id, key = str(row.get("build") or ""), str(row.get("key") or "")
            if build_id in part_builds and re.fullmatch(rf"{re.escape(build_id)}/\d+", key):
                found.add(key)
        return frozenset(found)

    @cached_property
    def targets(self) -> list[dict]:
        """The target programs of `ingest.json`."""
        found = rows(self.documents.get("ingest"), "binaries")
        return [binary for binary in found if binary.get("role") == "target"]

    @cached_property
    def names(self) -> dict[str, frozenset[str]]:
        """The functions and data that each program has a name for."""
        builds = table(self.documents.get("symbols"), "builds")
        return {
            key: frozenset(str(row.get("name")) for row in rows(build, "names"))
            for key, build in builds.items()
        }

    @cached_property
    def _packet_units(self) -> dict[str, str]:
        found = rows(self.documents.get("packets"), "functions")
        return {str(row.get("name")): str(row.get("unit") or "") for row in found}

    @cached_property
    def _packet_folders(self) -> dict[str, str]:
        """The unit's folder by the function's. `index.json` has only the last run's functions,
        while the packets of all runs stay on the disk."""
        found = {}
        try:
            for unit in os.scandir(self.root / PREPARED / "units"):
                if unit.is_dir(follow_symlinks=False):
                    found |= {name: unit.name for name in os.listdir(unit.path)}
        except OSError:
            pass  # no packets, or a run is replacing them
        return found

    @cached_property
    def _units_by_folder(self) -> dict[str, str]:
        names = {name for binary in self.targets for name in table(binary, "units")}
        names |= {name for binary in self.targets for name in table(binary, "declared")}
        return {slug(name): name for name in names}

    def unit_of(self, function: str) -> str:
        if unit := self._packet_units.get(function):
            return unit
        folder = self._packet_folders.get(slug(function), "")
        return self._units_by_folder.get(folder, "")

    def record_problems(self, unit: str, record: ModeBRecord) -> list[str]:
        """Why a record of `state/mode_b.json` proves nothing; empty for a sound one."""
        found = [record.problem] if record.problem else []
        if not _is_same_unit(unit, record.provenance.unit):
            found.append(f"its blocker is that of {record.provenance.unit!r}")
        if unknown := sorted(record.functions.keys() - self.build_names):
            found.append(f"the project has no build {', '.join(unknown)}")
        listed = {name for names in record.functions.values() for name in names}
        if not listed or not all(map(str.strip, listed)):
            found.append("it names no function that was exact")
        for name in sorted(listed):
            if (home := self.unit_of(name)) and not _is_same_unit(unit, home):
                found.append(f"{name} is of {home}")
            elif not record.provenance.covers(name):
                found.append(f"its blocker does not cover {name}")
        return found

    def _proven_record(self, function: str, unit: str) -> ModeBRecord | None:
        """The sound record that lists the function. One of its unit alone says nothing of it."""
        record = record_of(unit, self.mode_b)
        if record is None or not any(function in names for names in record.functions.values()):
            return None
        home = next(name for name, one in self.mode_b.items() if one is record)
        return None if self.record_problems(home, record) else record

    def is_proven_mode_b(self, function: str, entry: LedgerEntry) -> bool:
        """Whether Mode B was accepted for this function in every build that the match closes."""
        record = self._proven_record(function, self.unit_of(function))
        return record is not None and bool(entry.closed_builds) and all(
            function in record.functions.get(build, ()) for build in entry.closed_builds
        )  # fmt: skip

    def placement(self, function: str, entry: LedgerEntry | None = None) -> Placement:
        unit = self.unit_of(function)
        holding = [b for b in self.targets if function in self.names.get(str(b.get("key")), ())]
        holding = holding or [b for b in self.targets if unit and unit in table(b, "units")]
        caps, blockers = [], []
        for binary in holding or self.targets:
            for verdict in _verdicts(binary, unit):
                if (cap := verdict.get("mode_cap")) in MODES:
                    caps.append(cap)
                    blockers.append(str(verdict.get("compiler_gap_reason") or "").strip())
        if entry is not None and entry.outcome == "MODE_B_CAPPED":
            caps.append("mode_b")
            blockers.append(blocker_of(entry.reason))
        if (record := self._proven_record(function, unit)) is not None:
            caps.append("mode_b")
            blockers.append(record.blocker)
        if entry is not None and entry.outcome == "MODE_C_ACCEPTED" or function in self.mode_c:
            caps.append("mode_c")
        default = self.project.default_mode if self.project else MODES[0]
        mode = max([default, *caps], key=MODES.index)
        return Placement(mode, unit, tuple(dict.fromkeys(filter(None, blockers))))


def _is_same_unit(one: str, other: str) -> bool:
    """Whether two paths name one unit, either of which may be the shorter."""
    left, right = (
        PurePosixPath(unit.replace("\\", "/").casefold()).with_suffix("").parts if unit.strip("/\\. ") else ()
        for unit in (one, other)
    )
    shorter = min(len(left), len(right))
    return shorter > 0 and left[-shorter:] == right[-shorter:]


def _verdicts(binary: dict, unit: str) -> Iterator[dict]:
    """What caps a unit, by the rule of `core.prepare`: the project's word and the fingerprint."""
    declared, units = table(binary, "declared"), table(binary, "units")
    for found in (
        declared.get(unit) or declared.get("*"), units.get(unit) or binary.get("fingerprint"),
    ):  # fmt: skip
        if isinstance(found, dict):
            yield found


def project_file(workspace: str | os.PathLike[str]) -> Path:
    """The `project.json` of a workspace that is given by its folder or by that file."""
    path = assert_clean_room_path(workspace)
    return path / PROJECT_FILE if path.is_dir() else path


def read_facts(
    workspace: str | os.PathLike[str], *, documents: tuple[str, ...] = tuple(DOCUMENTS)
) -> WorkspaceFacts:
    """A clean-room violation is raised, never noted."""
    path = project_file(workspace)
    facts = WorkspaceFacts(path.parent)

    def attempt(name: str, file: Path, read) -> Any:
        if not file.is_file():
            facts.states[name] = "absent"
            return None
        assert_clean_room_path(file)
        try:
            found = read()
        except CleanRoomViolation:
            raise
        except (OSError, ValueError, RecursionError) as error:
            facts.states[name] = f"damaged: {error}"
            return None
        facts.states[name] = "ok"
        return found

    def document(name: str) -> Any:
        file, schema = DOCUMENTS[name]
        found = read_json(facts.root / file)
        if not isinstance(found, dict) or found.get("schema") != schema:
            raise ValueError(f"{file.name} is no {schema}")
        return found

    root = facts.root
    facts.project = attempt("project", path, lambda: load_project(path))
    for name in documents:
        found = attempt(name, root / DOCUMENTS[name][0], lambda: document(name))
        if found is not None:
            facts.documents[name] = found
    facts.ledger = attempt("ledger", ledger_path(root), lambda: read_ledger(root)) or WaveLedger()
    facts.mode_b = attempt("mode_b", records_path(root), lambda: read_mode_b(root)) or {}
    facts.mode_c = attempt("mode_c", mode_c_records_path(root), lambda: read_mode_c(root)) or {}
    facts.requests = attempt("requests", queue_path(root), lambda: list_requests(root)) or ()
    return facts
