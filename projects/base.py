"""What a project adapter gives the pipeline, and the records that it gives it in.

`core` and `matching` know no project. Whatever is true of one game only, such as its compilers,
its house style or its lint tools, is said by an adapter in this folder.
"""
from __future__ import annotations

import hashlib
import os
import statistics
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

from core.cleanroom import assert_clean_room_path
from core.schema import ProjectConfig
from modes.mode_a_lint import LintPolicy

type Folder = str | os.PathLike[str]
MODE_B = "mode_b"
_HASH_LISTS = ("*.sha1", "*.sha", "config/*.sha1", "config/*.sha")
ADAPTERS = ("bw1_adapter", "generic_dtk", "generic_msvc", "generic_splat")


class AdapterError(ValueError):
    """The workspace is not what the adapter takes it for."""


@dataclass(frozen=True)
class AdapterUnit:
    """One translation unit. `source` is its path from the workspace. A `mode_cap` says that no
    source can match it here, for the reason in `compiler_gap_reason`."""

    name: str
    source: str
    module: str = ""
    matching: bool = False  # as the project itself says
    builds: tuple[str, ...] = ()
    options: tuple[str, ...] = ()  # how it differs from the usual compile
    mode_cap: str | None = None
    compiler_gap_reason: str = ""


@dataclass(frozen=True)
class StyleCard:
    """The house style, in lines for the dossier's `## Idioms & Golden Neighbors`."""

    lines: tuple[str, ...]

    def render(self) -> str:
        return "\n".join(self.lines)


@dataclass(frozen=True)
class GateCheck:
    """One tool's verdict. `passed` is None where it could not be run, which `detail` explains."""

    name: str
    passed: bool | None
    detail: str = ""
    seconds: float = 0.0


@dataclass(frozen=True)
class LinkGateResult:
    """`relinked` tells whether the binaries were linked again for this gate. If not, `sha1` speaks
    of the binaries that stand there, and says nothing of sources changed since."""

    adapter: str
    sha1: Mapping[str, bool]
    checks: tuple[GateCheck, ...] = ()
    relinked: bool = False
    detail: str = ""

    @property
    def failed(self) -> tuple[str, ...]:
        wrong = [name for name, same in self.sha1.items() if not same]
        return (*wrong, *(check.name for check in self.checks if check.passed is False))

    @property
    def passed(self) -> bool:
        return bool(self.sha1) and not self.failed


@dataclass(frozen=True)
class ProvenFunction:
    """What the wave found for one function. `expected` was written down before the wave ran."""

    fn_id: str
    stratum: str
    outcome: str
    match_ratio: float
    size: int
    seconds: float  # its unit's compile in every build, and its own verify
    verify_ms: tuple[float, ...] = ()
    output_tokens: int = 0
    expected: str = ""
    reason: str = ""

    @property
    def is_match(self) -> bool:
        return self.outcome.startswith("MATCHED")


def percentile(values: Sequence[float], share: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * share))]


@dataclass(frozen=True)
class ProvingWaveResult:
    ground: str
    functions: tuple[ProvenFunction, ...]
    wall_s: float
    pch_rebuilds: int = 0
    facts: Mapping[str, object] = field(default_factory=dict)  # what only this ground measures

    @property
    def matched(self) -> tuple[ProvenFunction, ...]:
        return tuple(function for function in self.functions if function.is_match)

    @property
    def surprises(self) -> tuple[ProvenFunction, ...]:
        """Those that ended other than was expected."""
        return tuple(f for f in self.functions if f.expected and not f.outcome.startswith(f.expected))

    def metrics(self) -> dict[str, object]:
        times = [f.seconds for f in self.matched]
        verify = [ms for f in self.functions for ms in f.verify_ms]
        outcomes: dict[str, int] = {}
        for function in self.functions:
            outcomes[function.outcome] = outcomes.get(function.outcome, 0) + 1
        return {
            "functions": len(self.functions),
            "outcomes": dict(sorted(outcomes.items())),
            "surprises": len(self.surprises),
            "pch_rebuilds": self.pch_rebuilds,
            "output_tokens": sum(f.output_tokens for f in self.functions),
            "capped_tokens": sum(f.output_tokens for f in self.functions if f.outcome == "MODE_B_CAPPED"),
            "median_s_per_match": round(statistics.median(times), 3) if times else None,
            "max_s_per_match": round(max(times), 3) if times else None,
            "verify_ms_p50": round(percentile(verify, 0.5), 3),
            "verify_ms_p95": round(percentile(verify, 0.95), 3),
            "verify_ms_max": round(max(verify), 3) if verify else None,
            "wall_s": round(self.wall_s, 2),
            **self.facts,
        }


@runtime_checkable
class ProjectAdapter(Protocol):
    """Every method only reads the workspace."""

    adapter_id: str

    def discover_project(self, workspace: Folder) -> ProjectConfig: ...

    def list_units(self, workspace: Folder) -> list[AdapterUnit]: ...

    def authorized_files(self, workspace: Folder) -> set[str]:
        """The source files that the project may have, as paths from the workspace. A worker or a
        wave must not invent any other."""

    def style_card(self) -> str: ...

    def run_link_gate(self, workspace: Folder) -> LinkGateResult: ...

    def check_sha1(self, workspace: Folder) -> dict[str, bool]:
        """Whether each binary is the one that the project's own list of hashes names."""

    def preflight_mode_caps(self, workspace: Folder) -> dict[str, tuple[str, str]]:
        """unit -> (mode, reason), for the units that no source can match with what is here."""

    def lint_policy(self) -> LintPolicy:
        """What Mode A's lint allows this project beyond the common rules."""


def get_adapter(name: str) -> ProjectAdapter:
    """The adapter that a project.json names. The adapters use this module, so each is imported
    here, and only if it is asked for."""
    match name:
        case "bw1_adapter":
            from projects.bw1_adapter import Bw1Adapter

            return Bw1Adapter()
        case "generic_dtk":
            from projects.generic_dtk import DtkAdapter

            return DtkAdapter()
        case "generic_msvc":
            from projects.generic_msvc import MsvcAdapter

            return MsvcAdapter()
        case "generic_splat":
            from projects.generic_splat import SplatAdapter

            return SplatAdapter()
    raise AdapterError(f"no adapter {name!r}; there are {', '.join(ADAPTERS)}")


# --- what the adapters share -------------------------------------------------------------------


def workspace_path(workspace: Folder) -> Path:
    """The workspace as a full path that is no clean-room repository."""
    path = assert_clean_room_path(workspace)
    if not path.is_dir():
        raise AdapterError(f"no such workspace: {path}")
    return path


def read_input(path: Path) -> str:
    try:
        return assert_clean_room_path(path).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise AdapterError(f"the workspace has no {path}") from None


def sha1_of(path: Path) -> str | None:
    """The file's SHA-1, or None if there is no such file."""
    try:
        with open(assert_clean_room_path(path), "rb") as handle:
            return hashlib.file_digest(handle, "sha1").hexdigest()
    except FileNotFoundError:
        return None


def read_sha1_list(text: str) -> dict[str, str]:
    """{path: hash} of a list as `sha1sum` writes it."""
    found = {}
    for line in text.splitlines():
        digest, _, name = line.strip().partition(" ")
        if len(digest) == 40 and name.strip(" *"):
            found[name.strip(" *").replace("\\", "/")] = digest.lower()
    return found


def read_hash_lists(root: Path) -> dict[str, str]:
    """{path from the root: hash} of every such list at the top of a project or in its `config`."""
    paths = (path for pattern in _HASH_LISTS for path in sorted(root.glob(pattern)))
    return {name: digest for path in paths for name, digest in read_sha1_list(read_input(path)).items()}
