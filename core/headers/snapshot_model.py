"""What a snapshot of headers says about itself in its manifest."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from core.codec import Record, require

PLAIN_NAME = re.compile(r"[A-Za-z0-9][\w.-]*")


class SnapshotError(RuntimeError):
    """A snapshot is missing, damaged or can't be made."""


@dataclass(frozen=True)
class FrozenFile(Record):
    path: str  # below the snapshot's folder
    sha256: str
    size: int


@dataclass(frozen=True)
class HeaderRoot(Record):
    name: str  # of its folder below `headers`
    origin: str  # where the headers were copied from
    is_system: bool = False  # the compiler's or the system's, not the project's own


@dataclass(frozen=True)
class FrozenPch(Record):
    build_id: str
    compiler_profile: str
    pch: FrozenFile
    companions: tuple[FrozenFile, ...]
    pch_header: str
    cflags: tuple[str, ...]
    compiler_stamp: str
    origin: Literal["compiled", "prebuilt"]


@dataclass(frozen=True)
class Snapshot(Record):
    schema: Literal["header-snapshot/1"]
    wave_id: str
    content_id: str  # hash of what follows, without the time
    header_roots: tuple[HeaderRoot, ...]
    header_count: int
    header_tree_sha256: str
    pch: tuple[FrozenPch, ...]
    created_utc: str
    loose_headers: tuple[str, ...] = ()  # they include what is not there, and may not appear

    def __post_init__(self) -> None:
        require(bool(PLAIN_NAME.fullmatch(self.wave_id)), f"wave_id {self.wave_id!r} is no plain name")
        keys = [(entry.build_id, entry.compiler_profile) for entry in self.pch]
        require(len(keys) == len(set(keys)), "two PCHs for one build and compiler profile")

    def computed_id(self) -> str:
        data = self.to_json()
        for name in ("content_id", "wave_id", "created_utc"):
            del data[name]
        text = json.dumps(data, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def entry(self, build_id: str, compiler_stamp: str) -> FrozenPch:
        for entry in self.pch:
            if (entry.build_id, entry.compiler_stamp) == (build_id, compiler_stamp):
                return entry
        raise SnapshotError(f"wave {self.wave_id} has no PCH of {build_id} by this compiler")

    def places(self, folder: Path) -> dict[Path, Path]:
        """Where each folder of headers has its copy."""
        return {Path(r.origin): folder / "headers" / r.name for r in self.header_roots}

    def project_folders(self, folder: Path) -> list[Path]:
        """The copies of the project's own headers."""
        return [folder / "headers" / r.name for r in self.header_roots if not r.is_system]
