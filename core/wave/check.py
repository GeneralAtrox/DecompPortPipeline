"""Host and sandbox compile a function and compare it with every linked build.
Only the orchestrator records returned exact matches in the verdict memo.
"""
from __future__ import annotations

import dataclasses
import hashlib
import json
import re
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path

from arch import ArchError
from core.cleanroom import CleanRoomViolation, assert_clean_room_path
from core.headers.snapshot import assert_intact
from core.headers.sources import header_files, read_text
from core.worker.object_audit import extra_definition
from core.onboard.flat_binary import load_flat_program
from core.worker.sandbox import CheckResult
from core.worker.sandbox_guard import source_escape
from core.schema import SliceRecord
from core.worker.sealed_text import SealedText, TamperError
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from core.cxx.unit_lines import aligned_to_compile
from core.wave.lint_gate import apply_lint_gate
from core.wave.stamp import stamped_hash
from core.worker.expansion import expansion_refusal, left_out_before
from core.worker.policy import STRICT, SourcePolicy, policy_refusal
from formats import BinaryImage, FormatError, ObjectUnit, load_binary, load_object
from formats.base import SymbolDef
from matching.alignment import fit_hunks, head_and_tail
from matching.doctor.evidence import Evidence
from matching.fast_verify import VerifyReport, verify_object_against_target
from matching.linked_target import LinkedTarget
from matching.multi_ver import CompileError, CompileJob, CompilerUnavailable, Toolchain, run_compiler
from matching.doctor.subtier_6d import BuildInput
from matching.variant_compile import CompilerBackend, MatchGoal, check_source
from modes.mode_a.lint_shared_consts import index_header_constants

CHECK_SPEC = "check_spec.json"
_DETAIL_BYTES = 5600  # of all builds together, so that a worker's 6,000 characters hold it
_LEAST_BYTES = 1000  # for one build, however many differ
_LINE = 300
_BASELINES = 8  # objects of one unit from before, each with other line numbers
_FORCED = re.compile(r"[-/]FI|-(?:include|prefix)(?![\w-])")  # a header that every source gets
_LINKED = re.compile(r"(?<=0x)[0-9a-f]{5,}|(?<=_)[0-9a-f]{8,16}(?![0-9a-z])", re.IGNORECASE)
_MEMORY = re.compile(r"(?<=\[0x)[0-9a-f]{5,}|(?<=call 0x)[0-9a-f]+", re.IGNORECASE)


@dataclass(frozen=True)
class Program:
    """A linked program and the addresses of every name known in it."""

    path: Path
    format: str  # `flat` has no headers to read
    symbols: dict[str, tuple[int, ...]]
    key: str  # the binary's name in the project, which its reports carry

    indexed: bool = False
    part: str = ""
    originals: tuple[tuple[str, str], ...] = ()
    base_va: int | None = None
    gaps: tuple[str, ...] = ()
    arch: str = "sh4_le"

    def target(self) -> LinkedTarget:
        return self._linked

    @cached_property
    def _linked(self) -> LinkedTarget:
        assert_clean_room_path(self.path)
        image: BinaryImage
        if self.format == "flat":
            image = load_flat_program(self.path, self.key, self.base_va, self.gaps, self.arch)
        else:
            image = load_binary(self.path, self.key)
        return LinkedTarget(image, {name: set(vas) for name, vas in self.symbols.items()})


@dataclass(frozen=True)
class Build:
    """One build's compile of one function, and where that function is in its program.

    `job.target` is the function as cut from the program; it is what the verdict key is made of.
    `policy` is what the source may hold. Where the source is a whole unit with other functions,
    `baseline` is that unit before this one was filled in: all else has to stay as it is there.
    Without it the source may define nothing but the function.
    """

    job: CompileJob
    program: Program
    va: int
    size: int
    policy: SourcePolicy = STRICT
    headers: tuple[Path, ...] = ()  # hashed files and folders that it may read
    baseline: bytes | None = None
    _before: dict[bytes, ObjectUnit] = field(default_factory=dict, init=False, repr=False, compare=False)

    @property
    def symbol(self) -> str:
        return self.job.target.symbol_id

    def key(self, source: bytes) -> str:
        """The verdict's key: that of the job, and what the policy and the baseline let through."""
        stamp, is_alone = f"{self.job.header_stamp}{self.policy.stamp}", self.baseline is None
        if not is_alone:
            stamp += f" in the unit {hashlib.sha256(self.baseline).hexdigest()}"
        job = dataclasses.replace(self.job, header_stamp=stamp, sole_function=is_alone)
        return job.key(source)

    def unit_before(self, source: bytes, folder: Path) -> ObjectUnit | None:
        """The object of the baseline, if there is one, with the line numbers of `source`. The first
        call for such numbers compiles it in `folder`."""
        if self.baseline is None:
            return None
        text = aligned_to_compile(self.baseline, source, self.job, folder)
        if (unit := self._before.get(text)) is None:
            try:
                path = run_compiler(self.job, text, folder)
            except CompileError as error:
                raise type(error)(f"the unit as it was before: {error}") from error
            if len(self._before) >= _BASELINES:
                self._before.clear()
            unit = self._before[text] = load_object(path, self.job.build_id)
        return unit

    def extra(
        self, unit: ObjectUnit, before: ObjectUnit | None,
        left_out: Callable[[SymbolDef], bool] | None, temp_root: str,
    ) -> str | None:  # fmt: skip
        """What the object `unit` defines besides the function, or None. A header that the flags
        force on every source may hold such: MSVC 6 starts up the `ctype<>::id` of its library in
        each file that has <locale>. What an empty source also gives is not the source's own."""
        extra = extra_definition(unit, self.symbol, before, left_out)
        if extra is None or before or not any(map(_FORCED.match, self.job.flags)):
            return extra
        if (alone := self._before.get(b"")) is None:
            with short_temp_dir(f"headers {self.job.build_id} {self.symbol}", temp_root) as folder:
                alone = load_object(run_compiler(self.job, b"", folder), self.job.build_id)
            self._before[b""] = alone
        return extra_definition(unit, self.symbol, alone)

    def goal(self) -> MatchGoal:
        return MatchGoal(self.program.target(), self.symbol, self.va, self.size, self.program.indexed)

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
            "license_file": job.toolchain.ps2_license_file,
            "indexed": self.program.indexed, "part": self.program.part, "originals": self.program.originals,
            "binaries": [str(path) for path in job.toolchain.binaries],
            "flags": list(job.flags),
            "header_stamp": job.header_stamp,
            "target": job.target.to_json(),
            "source_name": job.source_name,
            "source_token": job.source_token, "cl_dir": job.cl_dir,
            "env": dict(job.env),
            "working_dir": str(job.working_dir) if job.working_dir else None,
            "support_files": [str(path) for path in job.support_files],
            "timeout_s": job.timeout_s,
            "sealed_files": {text.name: text.sha256 for text in job.sealed_files},
            "policy": self.policy.to_json(),
            "headers": [str(path) for path in self.headers],
            "baseline": None if self.baseline is None else self.baseline.decode("utf-8", "surrogateescape"),
            "program": str(self.program.path), "format": self.program.format, "key": self.program.key,
            "base_va": self.program.base_va, "gaps": list(self.program.gaps), "arch": self.program.arch,
            "va": self.va, "size": self.size,
        }

    @classmethod
    def from_json(cls, data: dict, symbols: dict[str, tuple[int, ...]], folder: Path) -> Build:
        """The sealed files are those beside the spec in `folder`."""
        sealed = data["sealed_files"].items()
        job = CompileJob(
            Toolchain(tuple(map(Path, data["binaries"])), ps2_license_file=data.get("license_file")),
            tuple(data["flags"]),
            data["header_stamp"],
            SliceRecord.from_json(data["target"]),
            data["source_name"],
            data["env"],
            Path(data["working_dir"]) if data["working_dir"] else None,
            tuple(map(Path, data["support_files"])),
            data["timeout_s"],
            tuple(SealedText(name, (folder / name).read_bytes(), sha) for name, sha in sealed),
            source_token=data.get("source_token"), cl_dir=data.get("cl_dir"),
        )
        policy = SourcePolicy.from_json(data["policy"])
        program = Program(
            Path(data["program"]), data["format"], symbols, data["key"],
            data.get("indexed", False), data.get("part", ""), tuple(map(tuple, data.get("originals", ()))),
            data.get("base_va"), tuple(data.get("gaps", ())), data.get("arch", "sh4_le"),
        )
        before = data["baseline"]
        return cls(
            job, program, data["va"], data["size"], policy, tuple(map(Path, data["headers"])),
            None if before is None else before.encode("utf-8", "surrogateescape"),
        )  # fmt: skip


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
            before = build.unit_before(source, folder)
            unit = load_object(run_compiler(build.job, source, folder), build.job.build_id)
            symbol = build.goal().compiled_name(unit) if build.program.indexed else build.symbol
            report = verify_object_against_target(build.program.target(), unit, symbol,
                                                  target_symbol=build.symbol, va=build.va, size=build.size)
            if build.program.part:
                from core.onboard.indexed_inputs import confirm_ee
                report = confirm_ee(build, unit, symbol, report)
            if symbol != build.symbol:
                report = dataclasses.replace(report, symbol_id=build.symbol)
                job = dataclasses.replace(build.job, target=dataclasses.replace(build.job.target, symbol_id=symbol))
                build = dataclasses.replace(build, job=job)
            left_out = before and left_out_before(
                build.job, build.baseline, source, folder, build.headers
            )
            if extra := build.extra(unit, before, left_out, temp_root):
                raise CompileError(f"the source also defines {extra}")
            if report.verified:
                if build.program.part or (build.program.indexed and not build.policy.review_lint):
                    from core.onboard.indexed_inputs import check_indexed_source
                    check_indexed_source(build, source)
                if hidden := expansion_refusal(
                    build.job, source, folder, build.policy, headers=build.headers, unit=unit,
                    symbol=build.symbol, baseline_source=build.baseline, baseline_unit=before,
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


def _messages(report: VerifyReport) -> list[str]:
    """What is wrong with references, without those that were read at places that moved."""
    limit = report.shifted_at
    return [
        text for text in report.reloc_mismatches
        if limit is None or not text.startswith("0x") or int(text.partition(":")[0], 16) < limit
    ]  # fmt: skip


def _signature(report: VerifyReport) -> tuple[str, ...]:
    """The differences without the addresses that each build has of its own. A number is one of them
    where the line gives the name of what it leads to, reads memory there or calls it."""

    def plain(side: str) -> str:
        code, mark, name = side.partition("<")
        short = _MEMORY.sub("?", code)
        if mark and short == code:
            short = _LINKED.sub("?", code)
        return f"{short}{mark}{_LINKED.sub('?', name)}".strip()

    messages = [_LINKED.sub("?", text) for text in _messages(report)]
    return (*messages, "", *(" | ".join(map(plain, s.split(" | "))) for s in report.diff_lines))


def describe(found: Sequence[tuple[str, VerifyReport | None, str]]) -> str:
    """What a worker is told of (build, comparison, error): each different answer once, with every
    build that gave it, and with the same room for each."""
    groups: dict[object, list[tuple[str, VerifyReport | None, str]]] = {}
    for row in found:
        _, report, error = row
        if report is None or not report.verified:
            groups.setdefault(error if report is None else _signature(report), []).append(row)
    room = max(_DETAIL_BYTES // max(len(groups), 1), _LEAST_BYTES)
    lines = []
    for (name, report, error), *others in groups.values():
        same = "error" if report is None else "diff"
        if others:
            name += f" (same {same} in {', '.join(other for other, *_ in others)})"
        if report is None:
            lines.append(f"{name}: {error}")
            continue
        lines.append(f"{name}: {report.match_ratio:.2%} match")
        messages, listing = (
            [text if len(text) <= _LINE else f"{text[:_LINE]}…" for text in part]
            for part in (_messages(report), report.diff_lines)
        )
        messages = head_and_tail(
            messages, room // 3, lambda cut: f"... [{len(cut)} more references differ]", 48
        )
        left = room - sum(len(text.encode("utf-8", "replace")) + 1 for text in messages)
        lines += [*messages, *fit_hunks(listing, left)]
    return "\n".join(lines)


def check_builds(
    builds: Sequence[Build], source: bytes, *, snapshot: Path | None = None,
    workers: int = 8, temp_root: str = DEFAULT_SHORT_ROOT,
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
        assert_intact(snapshot, "before the compile", digest=stamped_hash)
    with ThreadPoolExecutor(max(1, min(workers, len(builds)))) as pool:
        found = list(pool.map(lambda build: _one(build, source, temp_root), builds))
    if snapshot:
        assert_intact(snapshot, "after the compile", digest=stamped_hash)
    reports = [report for _, report, _, _ in found]
    worst = min((r for r in reports if r and not r.verified), key=lambda r: r.match_ratio, default=None)
    verified = all(report is not None and report.verified for report in reports)
    detail = describe([(b.job.build_id, r, err) for b, (_, r, err, _) in zip(builds, found)])
    result = CheckResult(
        min(1.0 if r and r.verified else r.match_ratio if r else 0.0 for r in reports),
        verified,
        all(r is not None and r.compiled_size == r.target_size and (r.verified or Evidence(r).same_opcodes) for r in reports),
        tuple(build.job.build_id for build in builds),
        tuple((key, report) for key, report, _, _ in found) if verified else (),
        detail,
        not verified and all(is_transient or r and r.verified for _, r, _, is_transient in found),
        any(is_transient for *_, is_transient in found),
        mismatch_class=worst.mismatch_class if worst else None,
        sem_excess=worst.sem_excess if worst else 0, compared=all(reports),
    )
    if not verified or not any(b.policy.review_lint for b in builds):
        return result
    build = builds[0]
    headers = [(f.name, f.data.decode("utf-8", "replace")) for f in build.job.sealed_files]
    for root in build.headers:
        for path in header_files(root) if root.is_dir() else (root,):
            if path.suffix.lower() in {".h", ".hh", ".hpp", ".hxx", ".inl"} and path.is_file():
                headers.append((path.as_posix(), read_text(assert_clean_room_path(path))))
    return apply_lint_gate(result, source, work_symbol=build.symbol, header_constants=index_header_constants(headers))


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
