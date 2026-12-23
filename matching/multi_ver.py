"""Compile one source for several builds of a game in parallel and verify each result.

Verdicts are content-addressed: jobs with the same key share one compile, and a PASS is remembered.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import cache, cached_property
from pathlib import Path
from typing import Callable, Iterable, Literal, Mapping, Sequence

import capstone

from arch import ArchError, get_adapter
from core.schema import RelocSite, SliceRecord
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import compiler_identity_stamp, hash_file, short_temp_dir, verdict_key
from core.verdict_memo import VerdictMemo
from formats import FormatError, load_object
from matching.fast_verify import VerifyReport, verify_slice
from matching.linked_target import SMALL_DATA_KIND
from matching.reloc_compare import is_compiler_made, is_real_name, normal_kind

REPO = Path(__file__).resolve().parent.parent
COMPILERS = frozenset({"cl.exe", "mwcceppc.exe", "wibo", "wibo.exe"})
_OUTPUT_TAIL = 2000


class CompileError(RuntimeError):
    """The compiler failed, ran too long or wrote no object."""


# --- compiling --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Toolchain:
    """A compiler identified by the content of its binaries. The first one is started.

    List every binary that affects the generated code: for MSVC `cl.exe`, `c1xx.dll`, `c2.dll`.
    """

    binaries: tuple[Path, ...]
    sdk_roots: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        name = Path(self.binaries[0]).name if self.binaries else ""
        if name.lower() not in COMPILERS:
            raise ValueError(f"{name!r} is not a known compiler; known: {sorted(COMPILERS)}")

    @cached_property
    def stamp(self) -> str:
        return compiler_identity_stamp(self.binaries, self.sdk_roots)


@dataclass(frozen=True)
class CompileJob:
    """How one build compiles the source, and the function it must match.

    In `flags`, `{src}`, `{obj}` and `{tmp}` stand for the source, the object and the temp folder.
    Every output has to go to `{tmp}`. `header_stamp` covers the PCH and all headers the compiler
    reads. `support_files` are copied into the temp folder first, such as the PDB beside a PCH.
    """

    toolchain: Toolchain
    flags: tuple[str, ...]
    header_stamp: str
    target: SliceRecord
    source_name: str = "work.cpp"
    env: Mapping[str, str] = field(default_factory=dict)
    working_dir: Path | None = None
    support_files: tuple[Path, ...] = ()
    timeout_s: float = 60.0

    @property
    def build_id(self) -> str:
        return self.target.build_id

    def key(self, source: bytes) -> str:
        """`verdict_key`, with everything else that can change the object put among the flags."""
        settings = [f"env {name}={value}" for name, value in sorted(self.env.items())]
        settings += [f"copy {path.name} {hash_file(path)}" for path in self.support_files]
        roots = [self.working_dir] if self.working_dir else []
        return verdict_key(
            compiler_stamp=self.toolchain.stamp,
            header_stamp=self.header_stamp,
            verifier_stamp=verifier_stamp(),
            flags=[*self.flags, f"source {self.source_name}", *settings],
            source=source,
            target=self.target,
            path_roots=roots,
        )


@cache
def verifier_stamp() -> str:
    """Content of the code that decides a verdict, so that changing it retires older ones."""
    digest = hashlib.sha256(f"capstone {capstone.__version__}".encode())
    files = [REPO / "core" / "schema.py"]
    for name in ("arch", "formats", "matching"):
        files += (REPO / name).glob("*.py")
    for path in sorted(files):
        digest.update(f"{path.relative_to(REPO).as_posix()} {hash_file(path)}\n".encode())
    return digest.hexdigest()


def run_compiler(job: CompileJob, source: bytes, folder: Path) -> Path:
    """Compile inside `folder`, a short temp folder, and return the object's path."""
    source_path, object_path = folder / job.source_name, folder / "work.obj"
    source_path.write_bytes(source)
    for path in job.support_files:
        shutil.copyfile(path, folder / path.name)
    places = {"{src}": source_path, "{obj}": object_path, "{tmp}": folder}
    command = [str(job.toolchain.binaries[0])]
    for flag in job.flags:
        for mark, path in places.items():
            flag = flag.replace(mark, str(path))
        command.append(flag)
    # Output goes to a file: a pipe held open by a helper process would outlive the time limit.
    log = folder / "compiler.log"
    with open(log, "wb") as output:
        try:
            result = subprocess.run(
                command,
                cwd=job.working_dir or folder,
                env={**os.environ, **job.env, "TMP": str(folder), "TEMP": str(folder)},
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=job.timeout_s,
                shell=False,
            )
        except subprocess.TimeoutExpired:
            raise CompileError(f"no result after {job.timeout_s:g} s") from None
        except OSError as error:
            raise CompileError(f"cannot start {command[0]}: {error}") from error
    if result.returncode or not object_path.is_file():
        text = log.read_bytes().decode("utf-8", "replace").strip()
        raise CompileError(f"exit code {result.returncode}: {text[-_OUTPUT_TAIL:]}")
    return object_path


# --- running ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class BuildOutcome:
    """`how` says what the verdict rests on: `compiled` here, `memo` for a remembered PASS, `twin`
    for a compile shared with an identical job, `error` when there was nothing to compare."""

    build_id: str
    how: Literal["compiled", "memo", "twin", "error"]
    verified: bool
    key: str
    report: VerifyReport | None = None
    error: str | None = None
    compile_ms: float = 0.0


Compiler = Callable[[CompileJob, bytes, Path], Path]


def verify_builds(
    source: bytes,
    jobs: Sequence[CompileJob],
    *,
    memo: VerdictMemo | None = None,
    workers: int = 8,
    temp_root: str | os.PathLike[str] = DEFAULT_SHORT_ROOT,
    compiler: Compiler = run_compiler,
) -> dict[str, BuildOutcome]:
    """Compile and verify every job. One build's failure does not stop the others.

    Twins, builds whose target, compiler, headers and flags are all the same, are compiled once.
    A build that differs in any of these is compiled itself, since the source may behave otherwise
    there: with `#ifdef VERSION`, for instance.
    """
    if len({job.build_id for job in jobs}) != len(jobs):
        raise ValueError("two jobs have the same build id")
    groups: dict[str, list[CompileJob]] = defaultdict(list)
    for job in jobs:
        groups[job.key(source)].append(job)

    def run(key: str) -> BuildOutcome:
        return _verify_one(source, groups[key][0], key, memo, temp_root, compiler)

    outcomes = {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(groups)))) as pool:
        for (key, group), first in zip(groups.items(), pool.map(run, groups)):
            outcomes[first.build_id] = first
            how = "twin" if first.how == "compiled" else first.how
            for job in group[1:]:
                outcomes[job.build_id] = BuildOutcome(
                    job.build_id, how, first.verified, key, first.report, first.error
                )
    return {job.build_id: outcomes[job.build_id] for job in jobs}


def _verify_one(
    source: bytes,
    job: CompileJob,
    key: str,
    memo: VerdictMemo | None,
    temp_root: str | os.PathLike[str],
    compiler: Compiler,
) -> BuildOutcome:
    if memo and memo.lookup(key):
        return BuildOutcome(job.build_id, "memo", True, key)
    started = time.perf_counter()
    try:
        with short_temp_dir(key, temp_root) as folder:
            unit = load_object(compiler(job, source, folder), job.build_id)
        compile_ms = (time.perf_counter() - started) * 1000
        report = verify_slice(job.target, unit.slice_symbol(job.target.symbol_id))
    except (CompileError, FormatError, ArchError) as error:
        return BuildOutcome(job.build_id, "error", False, key, error=str(error))
    if memo:
        memo.record(key, report)
    return BuildOutcome(
        job.build_id, "compiled", report.verified, key, report, compile_ms=compile_ms
    )


# --- twins ------------------------------------------------------------------------------------


@dataclass(frozen=True)
class TwinCluster:
    """Builds in which one function has the same code and refers to the same things (Class I)."""

    symbol_id: str
    digest: str
    members: tuple[SliceRecord, ...]

    @property
    def build_ids(self) -> tuple[str, ...]:
        return tuple(member.build_id for member in self.members)


def cluster_twins(slices_by_build: Mapping[str, Iterable[SliceRecord]]) -> list[TwinCluster]:
    """Group each function's slices by identical content, largest cluster first.

    A function with one cluster is the same in every build that has it, so one source matches them
    all. Functions belong together by `symbol_id`: small ones such as `return 0` are too alike to
    be paired by content.
    """
    groups: dict[tuple[str, str], list[SliceRecord]] = defaultdict(list)
    for build_id, records in slices_by_build.items():
        seen = set()
        for record in records:
            if record.build_id != build_id:
                raise ValueError(f"{record.symbol_id} is from {record.build_id}, not {build_id}")
            if record.symbol_id in seen:
                raise ValueError(f"{build_id} has two slices of {record.symbol_id}")
            seen.add(record.symbol_id)
            groups[record.symbol_id, twin_digest(record)].append(record)
    clusters = [TwinCluster(*key, tuple(members)) for key, members in groups.items()]
    return sorted(clusters, key=lambda c: (c.symbol_id, -len(c.members), c.build_ids))


def twin_digest(record: SliceRecord) -> str:
    """Equal for two builds only if it is proven that the function is the same in both."""
    adapter = get_adapter(record.arch)
    numbers: dict[str, int] = {}  # compiler-made names, numbered by first use

    def facts(site: RelocSite) -> list:
        start = adapter.reloc_field(site.kind, site.offset)[0]
        found = [start, normal_kind(site.kind), site.addend]
        if site.target_kind == "self":
            return [*found, "self"]
        content, name = site.target_const_bytes_b64, site.target_name
        nested = [facts(inner) for inner in site.target_relocs]
        if is_real_name(name) and site.target_kind not in ("outside", "address"):
            return [*found, "name", name, content, nested]
        if content and is_compiler_made(name):
            return [*found, "content", numbers.setdefault(name, len(numbers)), content, nested]
        # An address says nothing about another build, so this one stays on its own.
        return [*found, "only in", record.build_id, name, content, nested]

    code = record.raw_bytes
    registers = [
        code[(site.offset & ~3) + 1] & 31 for site in record.relocs if site.kind == SMALL_DATA_KIND
    ]
    masked = base64.b64encode(adapter.mask_relocs(code, record.relocs)).decode("ascii")
    parts = [record.arch, masked, registers, [facts(site) for site in record.relocs]]
    return hashlib.sha256(json.dumps(parts).encode("utf-8")).hexdigest()
