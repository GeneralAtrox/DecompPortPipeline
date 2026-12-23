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
from core.cleanroom import assert_clean_room_path
from core.schema import RelocSite, SliceRecord
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import compiler_identity_stamp, hash_file, short_temp_dir, verdict_key
from core.verdict_memo import VerdictMemo
from formats import FormatError, load_object
from matching.fast_verify import VerifyReport, verify_slice
from matching.linked_target import SMALL_DATA_KIND
from matching.reloc_compare import (
    is_compiler_made,
    is_real_name,
    is_writable_literal,
    normal_kind,
)

REPO = Path(__file__).resolve().parent.parent
COMPILERS = frozenset({"cl.exe", "icl.exe", "mwcceppc.exe"})
WRAPPERS = frozenset({"wibo", "wibo.exe", "wine", "wine64"})  # they run the program they are given
GAME_FOLDER = "orig"
# Variables that change what a compiler does without being in the verdict's key.
_COMPILER_VARIABLES = frozenset(
    {"CL", "_CL_", "INCLUDE", "EXTERNAL_INCLUDE", "LIBPATH", "MWCINCLUDES", "CL6_MAP"}
)
_OUTPUT_TAIL = 2000


class CompileError(RuntimeError):
    """The compiler failed, ran too long or wrote no object. The message has only the end of what
    it said, `output` all of it."""

    def __init__(self, message: str, output: str = "") -> None:
        super().__init__(message)
        self.output = output


# --- compiling --------------------------------------------------------------------------------


@dataclass(frozen=True)
class Toolchain:
    """A compiler identified by the content of its binaries. The first one is started.

    List every binary that affects the generated code: for MSVC `cl.exe`, `c1xx.dll`, `c2.dll`.
    After a wrapper such as `wibo` comes the compiler that it runs. None of them may come from a
    game's `orig` folder or a clean-room repository.
    """

    binaries: tuple[Path, ...]
    sdk_roots: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        names = [Path(path).name for path in self.binaries]
        wrapped = bool(names) and names[0].lower() in WRAPPERS
        compiler = names[wrapped] if len(names) > wrapped else ""
        if compiler.lower() not in COMPILERS:
            raise ValueError(f"{compiler!r} is not a known compiler; known: {sorted(COMPILERS)}")
        for path in self.binaries:
            for place in (assert_clean_room_path(path), Path(os.path.realpath(path))):
                if GAME_FOLDER in (part.rstrip(" .").casefold() for part in place.parts):
                    raise ValueError(f"{path} is in a game's {GAME_FOLDER} folder")

    @property
    def command(self) -> list[str]:
        """The program to start, and for a wrapper the compiler that it is to run."""
        wrapped = Path(self.binaries[0]).name.lower() in WRAPPERS
        return [str(path) for path in self.binaries[: 1 + wrapped]]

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


def compiler_environment(job: CompileJob, folder: Path) -> dict[str, str]:
    """The host's environment without what could change the compiler's flags or include paths.

    The job's own variables are in its key, so those may.
    """
    kept = {k: v for k, v in os.environ.items() if k.upper() not in _COMPILER_VARIABLES}
    return {**kept, **job.env, "TMP": str(folder), "TEMP": str(folder)}


def run_compiler(job: CompileJob, source: bytes, folder: Path) -> Path:
    """Compile inside `folder`, a short temp folder, and return the object's path."""
    source_path, object_path = folder / job.source_name, folder / "work.obj"
    source_path.write_bytes(source)
    for path in job.support_files:
        shutil.copyfile(path, folder / path.name)
    places = {"{src}": source_path, "{obj}": object_path, "{tmp}": folder}
    command = job.toolchain.command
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
                env=compiler_environment(job, folder),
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
        raise CompileError(f"exit code {result.returncode}: {text[-_OUTPUT_TAIL:]}", text)
    return object_path


# --- running ----------------------------------------------------------------------------------


@dataclass(frozen=True)
class BuildOutcome:
    """`how` says what the verdict rests on: `compiled` here, `memo` for a remembered PASS, `twin`
    for a compile shared with an identical job, `error` when there was nothing to compare.
    `overhead_ms` is what the pipeline itself took beside the compiler. The builds run at once and
    wait for each other's turn in Python, so `overhead_cpu_ms`, the processor time of this build's
    own thread, says what the work costs. Windows counts it in steps of about 16 ms."""

    build_id: str
    how: Literal["compiled", "memo", "twin", "error"]
    verified: bool
    key: str
    report: VerifyReport | None = None
    error: str | None = None
    compile_ms: float = 0.0
    overhead_ms: float = 0.0
    overhead_cpu_ms: float = 0.0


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
    outcomes = {}
    for job in jobs:
        try:
            groups[job.key(source)].append(job)
        except OSError as error:  # a compiler or support file that cannot be read
            outcomes[job.build_id] = BuildOutcome(
                job.build_id, "error", False, "", error=str(error)
            )

    def run(key: str) -> BuildOutcome:
        return _verify_one(source, groups[key][0], key, memo, temp_root, compiler)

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
    started, started_cpu = time.perf_counter(), time.thread_time()
    try:
        if memo and memo.lookup(key):
            return BuildOutcome(job.build_id, "memo", True, key)
        with short_temp_dir(key, temp_root) as folder:
            before, before_cpu = time.perf_counter(), time.thread_time()
            path = compiler(job, source, folder)
            compile_s = time.perf_counter() - before
            compile_cpu_s = time.thread_time() - before_cpu
            unit = load_object(path, job.build_id)
        report = verify_slice(job.target, unit.slice_symbol(job.target.symbol_id))
    # OSError includes a lock that someone else holds for too long.
    except (CompileError, FormatError, ArchError, OSError) as error:
        return BuildOutcome(job.build_id, "error", False, key, error=str(error))
    not_kept = None
    if memo:
        try:
            memo.record(key, report)
        except OSError as error:  # the verdict stands, but the next run compiles again
            not_kept = f"verdict not remembered: {error}"
    return BuildOutcome(
        job.build_id,
        "compiled",
        report.verified,
        key,
        report,
        not_kept,
        compile_ms=compile_s * 1000,
        overhead_ms=(time.perf_counter() - started - compile_s) * 1000,
        overhead_cpu_ms=(time.thread_time() - started_cpu - compile_cpu_s) * 1000,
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
        literal = site.target_kind != "data" or is_writable_literal(name)
        if content and is_compiler_made(name) and literal:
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
