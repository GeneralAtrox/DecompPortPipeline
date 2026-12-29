"""Compile one source for several builds of a game in parallel and verify each result.

Verdicts are content-addressed: jobs with the same key share one compile, and a PASS is remembered.
"""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import cache, cached_property
from pathlib import Path
from typing import Callable, Literal, Mapping, Sequence

import capstone

from core.worker.sandbox_exec import SandboxExec
from arch import ArchError
from core.cleanroom import assert_clean_room_path
from core.worker.object_audit import extra_definition
from core.run_scope import compiler_timeout
from core.schema import SliceRecord
from core.worker.sealed_text import SealedText, TamperError
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import compiler_identity_stamp, hash_file, short_temp_dir, verdict_key
from core.wave.verdict_memo import VerdictMemo
from formats import FormatError, load_object
from matching.fast_verify import VerifyReport, verify_slice

REPO = Path(__file__).resolve().parent.parent
COMPILERS = frozenset({"cl.exe", "icl.exe", "mwcceppc.exe", "mwccps2.exe", "mwccmips.exe", "shc.exe", "gcc.exe"})
WRAPPERS = frozenset({"wibo", "wibo.exe", "wine", "wine64"})  # they run the program they are given
GAME_FOLDER = "orig"
# Variables that change what a compiler does without being in the verdict's key.
_COMPILER_VARIABLES = frozenset(
    {"CL", "_CL_", "INCLUDE", "EXTERNAL_INCLUDE", "LIBPATH", "MWCINCLUDES", "CL6_MAP"}
)
_OUTPUT_TAIL = 2000
# The files of `core` that decide what counts as a match.
_JUDGES = (
    "schema", "cxx/c_phases", "worker/object_audit", "worker/sealed_text", "wave/check",
    "worker/expansion", "worker/policy", "cxx/source_definitions", "worker/windows_names",
    "wave/headers", "headers/escape", "cxx/definition_scan", "cxx/declarators", "cxx/head_tokens",
    "cxx/head_angles", "cxx/symbol_scopes", "cxx/unit_text", "wave/unit_lock", "cxx/unit_lines",
    "headers/opened", "cxx/overloads", "cxx/open_types", "cxx/symbol_types", "cxx/written_types",
    "cxx/written_scopes", "cxx/written_names", "cxx/written_heads", "cxx/written_numbers",
    "cxx/written_parts", "cxx/written_places", "cxx/special_types", "cxx/tied_types",
    "wave/lint_gate", "wave/symbol_bind",
)  # fmt: skip


class CompileError(RuntimeError):
    """The compiler failed, ran too long or wrote no object. The message has only the end of what
    it said, `output` all of it."""

    def __init__(self, message: str, output: str = "") -> None:
        super().__init__(message)
        self.output = output


class CompilerUnavailable(CompileError):
    """The compiler ran too long, crashed or could not be started. That says nothing of the source:
    the same compile may go through the next time."""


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
    ps2_license_file: str | None = None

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

    In `flags`, `{src}`, `{obj}` and `{tmp}` stand for the source, the object and the temp folder;
    in the values of `env`, `{src}` and `{tmp}` do.
    Every output has to go to `{tmp}`. `header_stamp` covers the PCH and all headers the compiler
    reads. `support_files` are copied into the temp folder first, such as the PDB beside a PCH.
    `sealed_files` are written there from the host's memory, and must be the same afterwards.
    """

    toolchain: Toolchain
    flags: tuple[str, ...]
    header_stamp: str
    target: SliceRecord
    source_name: str = "work.cpp"
    env: Mapping[str, str] = field(default_factory=dict)
    working_dir: Path | None = None
    support_files: tuple[Path, ...] = ()
    timeout_s: float = field(default_factory=compiler_timeout)
    sealed_files: tuple[SealedText, ...] = ()
    sole_function: bool = False  # the object may define nothing else: see `object_audit`
    source_token: str | None = None  # literal {src} token for exact __FILE__ (no /FC)
    cl_dir: str | None = None  # relative staging cwd inside {tmp} for source_token

    @property
    def build_id(self) -> str:
        return self.target.build_id

    def key(self, source: bytes) -> str:
        """`verdict_key`, with everything else that can change the object put among the flags."""
        settings = [f"env {name}={value}" for name, value in sorted(self.env.items())]
        settings += [f"copy {path.name} {hash_file(path)}" for path in self.support_files]
        settings += [f"copy {text.name} {text.sha256}" for text in self.sealed_files]
        settings += ["one function"] if self.sole_function else []
        settings += [f"token {self.source_token}"] if self.source_token else []
        settings += [f"cl_dir {self.cl_dir}"] if self.cl_dir else []
        flags = [*self.flags, *_implicit_pdb_flag(self), f"source {self.source_name}", *settings]
        roots = [self.working_dir] if self.working_dir else []
        return verdict_key(
            compiler_stamp=self.toolchain.stamp,
            header_stamp=self.header_stamp,
            verifier_stamp=verifier_stamp(),
            flags=flags,
            source=source,
            target=self.target,
            path_roots=roots,
        )


@cache
def verifier_stamp() -> str:
    """Content of the code that decides a verdict, so that changing it retires older ones."""
    digest = hashlib.sha256(f"capstone {capstone.__version__}".encode())
    files = [REPO / "core" / f"{name}.py" for name in _JUDGES]
    for name in ("arch", "formats", "matching"):
        files += (REPO / name).rglob("*.py")
    for path in sorted(files):
        digest.update(f"{path.relative_to(REPO).as_posix()} {hash_file(path)}\n".encode())
    return digest.hexdigest()


def compiler_environment(job: CompileJob, folder: Path) -> dict[str, str]:
    """The host's environment without what could change the compiler's flags or include paths.

    The job's own variables are in its key, so those may. `{src}` and `{tmp}` in them stand for the
    same as in the flags, so that a key does not depend on where the job happens to run.
    """
    kept = {k: v for k, v in os.environ.items() if k.upper() not in _COMPILER_VARIABLES}
    own = {
        name: value.replace("{src}", str(folder / job.source_name)).replace("{tmp}", str(folder))
        for name, value in job.env.items()
    }
    if job.toolchain.ps2_license_file:
        kept.setdefault("LM_LICENSE_FILE", job.toolchain.ps2_license_file)
    return {**kept, **own, "TMP": str(folder), "TEMP": str(folder)}


def is_crash(code: int) -> bool:
    """Whether a program was ended from outside or by a fault: a status of Windows, or a signal.
    Codes from 0xE0000000 are a program's own: MSVC 6 gives 0xE0005031 for a fatal error in a
    source, such as an include that is not there."""
    return code < 0 or 0xC0000000 <= code < 0xE0000000


def stage_source(folder: Path, name: str, source: bytes) -> Path:
    """Stage a source under its configured relative name for compilation or preprocessing."""
    path = folder / name
    if path.parent != folder:
        if not path.resolve().is_relative_to(folder.resolve()):
            raise CompileError(f"source outside staging folder: {name}")
        path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source)
    return path


def _implicit_pdb_flag(job: CompileJob) -> tuple[str, ...]:
    """Isolate VC 7.1 per-invocation PDB writes so parallel compiles never share vc71.pdb."""
    bins = getattr(getattr(job, "toolchain", None), "binaries", ())
    if (any(p.name.lower() == "mspdb71.dll" for p in bins)
            and not any(f.startswith(("/Fd", "-Fd")) for f in job.flags)):
        return (r"/Fd{tmp}\vc71.pdb",)
    return ()


def _stage_literal(folder: Path, token: str, cl_dir: str | None, source: bytes) -> tuple[Path, Path]:
    """Stage `source` inside `folder` so `cwd = run_dir` compiles literal `token` without `/FC`."""
    if not token or ":" in token or token.startswith(("/", "\\")):
        raise CompileError(f"source_token must be a relative path: {token!r}")
    if cl_dir is not None and (":" in cl_dir or cl_dir.startswith(("/", "\\"))):
        raise CompileError(f"cl_dir must be a relative path: {cl_dir!r}")
    root = folder.resolve()
    if cl_dir is not None:
        run_dir = folder / cl_dir
    else:
        up = sum(1 for part in token.replace("\\", "/").split("/") if part == "..")
        run_dir = folder.joinpath(*(f"d{i}" for i in range(up))) if up else folder
    if not run_dir.resolve().is_relative_to(root):
        raise CompileError(f"cl_dir escapes staging folder: {cl_dir!r}")
    run_dir.mkdir(parents=True, exist_ok=True)
    path = run_dir / token
    if not path.resolve().is_relative_to(root):
        raise CompileError(f"source_token escapes staging folder: {token!r}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source)
    return path, run_dir


def run_compiler(job: CompileJob, source: bytes, folder: Path) -> Path:
    """Compile inside `folder`, a short temp folder, and return the object's path."""
    token = getattr(job, "source_token", None)
    if token is not None:
        if any(f.upper() in ("/FC", "-FC") for f in job.flags):
            raise CompileError("/FC cannot be combined with literal source_token")
        source_path, run_dir = _stage_literal(folder, token, getattr(job, "cl_dir", None), source)
        src_arg: str | Path = token
    else:
        source_path, run_dir = stage_source(folder, job.source_name, source), job.working_dir or folder
        src_arg = source_path
    object_path = folder / "work.obj"
    for path in job.support_files:
        shutil.copyfile(path, folder / path.name)
    sealed = getattr(job, "sealed_files", ())  # the compilers of headers have none
    for text in sealed:
        text.write(folder)
    places = {"{src}": src_arg, "{obj}": object_path, "{tmp}": folder}
    command = job.toolchain.command
    if token is not None and sealed and source_path.parent != folder:
        is_msvc = Path(command[-1]).name.lower() in ("cl.exe", "icl.exe")
        command.append(f"{'/I' if is_msvc else '-I'}{folder}")
    for flag in (*job.flags, *_implicit_pdb_flag(job)):
        for mark, path in places.items():
            flag = flag.replace(mark, str(path))
        command.append(flag)
    # Output goes to a file: a pipe held open by a helper process would outlive the time limit.
    log = folder / "compiler.log"
    with open(log, "wb") as output:
        try:
            result = SandboxExec.run(
                command,
                cwd=run_dir,
                env=compiler_environment(job, folder),
                stdin=subprocess.DEVNULL,
                stdout=output,
                stderr=subprocess.STDOUT,
                timeout=job.timeout_s,
            )
        except subprocess.TimeoutExpired:
            raise CompilerUnavailable(f"no result after {job.timeout_s:g} s") from None
        except OSError as error:
            raise CompilerUnavailable(f"cannot start {command[0]}: {error}") from error
    for text in sealed:
        text.verify(folder)
    if sealed and source_path.read_bytes() != source:
        raise TamperError(f"{job.source_name} was changed while it was compiled")
    if is_crash(result.returncode):
        raise CompilerUnavailable(f"it crashed: exit code {result.returncode:#x}")
    if result.returncode or not object_path.is_file():
        text = log.read_bytes().decode("utf-8", "replace").strip()
        if "license" in text.lower() and Path(job.toolchain.command[-1]).name.lower() in ("mwccps2.exe", "mwccmips.exe"):
            raise CompilerUnavailable("PS2 compiler licence unavailable", text)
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
        if job.sole_function and (extra := extra_definition(unit, job.target.symbol_id)):
            raise CompileError(f"the source also defines {extra}")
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
