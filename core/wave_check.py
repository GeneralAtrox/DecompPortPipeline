"""What a source scores in every build of one function: compiled alone and compared with the linked
game. The host and the sandbox's `check.py` run the same code here.

Nothing here reads or writes the verdict memo. The keys of an exact match are handed back, and only
the orchestrator records them.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

from arch import ArchError
from core.cleanroom import CleanRoomViolation, assert_clean_room_path
from core.header_snapshot import assert_intact
from core.object_audit import extra_definition
from core.onboard import DREAMCAST_BASE
from core.sandbox import CheckResult
from core.sandbox_guard import source_escape
from core.schema import SliceRecord
from core.sealed_text import SealedText, TamperError
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from core.worker_expansion import expansion_refusal
from core.worker_policy import STRICT, SourcePolicy, policy_refusal
from formats import BinaryImage, FormatError, load_binary, load_object
from matching.doctor_evidence import Evidence
from matching.fast_verify import VerifyReport, verify_object_against_target
from matching.linked_target import LinkedTarget
from matching.multi_ver import (
    CompileError,
    CompileJob,
    CompilerUnavailable,
    Toolchain,
    run_compiler,
)
from matching.subtier_6d import BuildInput
from matching.variant_compile import CompilerBackend, MatchGoal, check_source
from symbols.function_starts import flat_image

CHECK_SPEC = "check_spec.json"
_DETAIL_LINES = 40


@dataclass(frozen=True)
class Program:
    """A linked program and the addresses of every name known in it."""

    path: Path
    format: str  # `flat` has no headers to read
    symbols: dict[str, tuple[int, ...]]
    key: str  # the binary's name in the project, which its reports carry

    def target(self) -> LinkedTarget:
        return self._linked

    @cached_property
    def _linked(self) -> LinkedTarget:
        assert_clean_room_path(self.path)
        image: BinaryImage
        if self.format == "flat":
            image = flat_image(self.path.read_bytes(), DREAMCAST_BASE, "sh4", self.key)
        else:
            image = load_binary(self.path, self.key)
        return LinkedTarget(image, {name: set(vas) for name, vas in self.symbols.items()})


@dataclass(frozen=True)
class Build:
    """One build's compile of one function, and where that function is in its program.

    `job.target` is the function as cut from the program; it is what the verdict key is made of.
    `policy` is what the source may hold.
    """

    job: CompileJob
    program: Program
    va: int
    size: int
    policy: SourcePolicy = STRICT
    headers: tuple[Path, ...] = ()  # hashed files and folders that it may read

    @property
    def symbol(self) -> str:
        return self.job.target.symbol_id

    def key(self, source: bytes) -> str:
        """The verdict's key: that of the job, and what the policy lets through."""
        stamp = f"{self.job.header_stamp}{self.policy.stamp}"
        job = dataclasses.replace(self.job, header_stamp=stamp, sole_function=True)
        return job.key(source)

    def goal(self) -> MatchGoal:
        return MatchGoal(self.program.target(), self.symbol, va=self.va, size=self.size)

    def input(self, temp_root: str = DEFAULT_SHORT_ROOT) -> BuildInput:
        """The same build as Subtier 6D takes it."""
        job = self.job
        backend = CompilerBackend(
            job.toolchain, job.flags, job.source_name, job.env, job.working_dir,
            job.support_files, job.timeout_s, temp_root, sealed_files=job.sealed_files,
        )  # fmt: skip
        return BuildInput(job.build_id, backend, self.goal())

    def to_json(self) -> dict:
        job = self.job
        return {
            "binaries": [str(path) for path in job.toolchain.binaries],
            "flags": list(job.flags),
            "header_stamp": job.header_stamp,
            "target": job.target.to_json(),
            "source_name": job.source_name,
            "env": dict(job.env),
            "working_dir": str(job.working_dir) if job.working_dir else None,
            "support_files": [str(path) for path in job.support_files],
            "timeout_s": job.timeout_s,
            "sealed_files": {text.name: text.sha256 for text in job.sealed_files},
            "policy": self.policy.to_json(),
            "headers": [str(path) for path in self.headers],
            "program": str(self.program.path),
            "format": self.program.format,
            "key": self.program.key,
            "va": self.va,
            "size": self.size,
        }

    @classmethod
    def from_json(cls, data: dict, symbols: dict[str, tuple[int, ...]], folder: Path) -> Build:
        """The sealed files are those beside the spec in `folder`."""
        sealed = data["sealed_files"].items()
        job = CompileJob(
            Toolchain(tuple(map(Path, data["binaries"]))),
            tuple(data["flags"]),
            data["header_stamp"],
            SliceRecord.from_json(data["target"]),
            data["source_name"],
            data["env"],
            Path(data["working_dir"]) if data["working_dir"] else None,
            tuple(map(Path, data["support_files"])),
            data["timeout_s"],
            tuple(SealedText(name, (folder / name).read_bytes(), sha) for name, sha in sealed),
        )
        policy = SourcePolicy.from_json(data["policy"])
        program = Program(Path(data["program"]), data["format"], symbols, data["key"])
        return cls(job, program, data["va"], data["size"], policy, tuple(map(Path, data["headers"])))


def spec_text(builds: Sequence[Build], snapshot: Path | None = None) -> str:
    """What `check.py` needs to run the same check: a sealed file of the sandbox, beside it."""
    spec = {
        "builds": [build.to_json() for build in builds],
        "symbols": [build.program.symbols for build in builds],
        "snapshot": str(snapshot) if snapshot else None,
    }
    return json.dumps(spec)


def read_spec(folder: Path) -> tuple[list[Build], Path | None]:
    spec = json.loads((folder / CHECK_SPEC).read_text(encoding="utf-8"))
    builds = [
        Build.from_json(data, {name: tuple(vas) for name, vas in symbols.items()}, folder)
        for data, symbols in zip(spec["builds"], spec["symbols"])
    ]
    return builds, Path(spec["snapshot"]) if spec["snapshot"] else None


def _one(
    build: Build, source: bytes, temp_root: str
) -> tuple[str, VerifyReport | None, str, bool]:
    """(verdict key, comparison, why there is none, whether that is only the host's trouble). An
    exact match also needs an object with nothing invented in it, and macros that hide nothing."""
    try:
        key = build.key(source)
        with short_temp_dir(f"wave {key}", temp_root) as folder:
            unit = load_object(run_compiler(build.job, source, folder), build.job.build_id)
            report = verify_object_against_target(
                build.program.target(), unit, build.symbol, va=build.va, size=build.size
            )
            if extra := extra_definition(unit, build.symbol):
                raise CompileError(f"the source also defines {extra}")
            if report.verified:
                if hidden := expansion_refusal(
                    build.job, source, folder, build.policy, headers=build.headers, unit=unit,
                    symbol=build.symbol,
                ):  # fmt: skip
                    raise CompileError(f"not accepted: {hidden}")
                for text in build.job.sealed_files:
                    text.verify(folder)
    except TamperError:
        raise
    except (CompileError, FormatError, ArchError, OSError) as error:
        is_transient = isinstance(error, (CompilerUnavailable, OSError))
        return "", None, str(error), is_transient and not isinstance(error, CleanRoomViolation)
    return key, report, "", False


def check_builds(
    builds: Sequence[Build],
    source: bytes,
    *,
    snapshot: Path | None = None,
    workers: int = 8,
    temp_root: str = DEFAULT_SHORT_ROOT,
) -> CheckResult:
    """The worst build's ratio; verified only if every build is exact. With a `snapshot` it has to
    be what its manifest says before and after."""
    if not builds:
        raise ValueError("no build of this function has a compiler on this machine")
    if (reason := source_escape(source)) is not None:
        raise CompileError(f"not compiled: {reason}")
    for policy in {build.policy for build in builds}:
        if (reason := policy_refusal(source, policy)) is not None:
            raise CompileError(f"not compiled: {reason}")
    try:
        check_source(source.decode("utf-8", "surrogateescape"))
    except CleanRoomViolation as error:
        raise CompileError(f"not compiled: {error}") from error
    if snapshot:
        assert_intact(snapshot, "before the compile")
    with ThreadPoolExecutor(max(1, min(workers, len(builds)))) as pool:
        found = list(pool.map(lambda build: _one(build, source, temp_root), builds))
    if snapshot:
        assert_intact(snapshot, "after the compile")
    reports = [report for _, report, _, _ in found]
    verified = all(report is not None and report.verified for report in reports)
    detail = []
    for build, (_, report, error, _) in zip(builds, found):
        if report is None:
            detail.append(f"{build.job.build_id}: {error}")
        elif not report.verified:
            detail.append(f"{build.job.build_id}: {report.match_ratio:.2%} match")
            detail += [*report.reloc_mismatches, *report.diff_lines][:_DETAIL_LINES]
    return CheckResult(
        min(1.0 if r and r.verified else r.match_ratio if r else 0.0 for r in reports),
        verified,
        all(
            r is not None and r.compiled_size == r.target_size
            and (r.verified or Evidence(r).same_opcodes)
            for r in reports
        ),  # fmt: skip
        tuple(build.job.build_id for build in builds),
        tuple((key, report) for key, report, _, _ in found) if verified else (),
        "\n".join(detail),
        # One build that was compiled and differs is an answer, whatever became of the others.
        not verified and all(is_transient or r and r.verified for _, r, _, is_transient in found),
    )


def names_digest(symbols: dict[str, tuple[int, ...]]) -> str:
    """The names decide what a linked reference is, so they belong in the verdict key."""
    return hashlib.sha256(json.dumps(sorted(symbols.items())).encode()).hexdigest()


def run_check_script(script_path: str) -> int:
    """`python -B check.py`, in a sandbox: checks `work.cpp` with what is sealed beside it, and
    knows no folder of the host's to write to. 0 for a match."""
    folder = Path(script_path).resolve().parent
    source = (folder / "work.cpp").read_bytes()
    builds, snapshot = read_spec(folder)
    try:
        result = check_builds(builds, source, snapshot=snapshot)
    except CompileError as error:
        print(f"MISMATCH 0.00%: {error}")
        return 1
    print(f"{'MATCH' if result.verified else 'MISMATCH'} {result.match_ratio:.2%}")
    if result.detail:
        print(result.detail)
    return 0 if result.verified else 1
