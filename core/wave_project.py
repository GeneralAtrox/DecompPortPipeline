"""What a wave of a project is made of, and the orchestrator's hooks for it.

The functions and their starters are those that `dp.py prepare` wrote. Each is compiled for every
target build that names it and has its compiler here. Stage 6C needs a model to be connected; none
is from the command line, so a function goes from 6A straight to 6D.
"""
from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from compilers.catalogue import CATALOGUE
from compilers.registry import CompilerRegistry, load_registry
from compilers.clues import covers
from core.cleanroom import assert_clean_room_path
from core.codec import require
from core.config import load_config
from core.filelock import read_json
from core.header_compile import flag_defines, redirect
from core.header_snapshot import assert_intact, frozen, load_snapshot, snapshot_root
from core.onboard import ingest, open_workspace
from core.orch_types import Candidate, FunctionTask, Hooks, Prepared
from core.prepare import INDEX_SCHEMA, OUTPUT, _verdict, slug
from core.prepare_inputs import current_symbols, load_programs
from core.prepare_types import Types, type_roots
from core.sandbox import CheckResult
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import hash_tree
from core.wave_check import Build, Program, check_builds, names_digest, write_spec
from matching.multi_ver import CompileError, CompileJob, Toolchain
from matching.subtier_6d import proposals

REPO = Path(__file__).resolve().parents[1]
WAVE_OUTPUT = Path(".work", "wave")
_CHECK_SCRIPT = """\
# Run as: python -B check.py
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, {repo!r})
from core.wave_check import run_check_script

sys.exit(run_check_script({spec!r}, __file__))
"""


@dataclass(frozen=True)
class FunctionSpec:
    """One function of a wave. The first build is the one that 6D searches in."""

    task: FunctionTask
    builds: tuple[Build, ...]
    starter: str
    dossier: str
    lean_context: str
    arch: str
    compiler: str
    folder: Path  # the host's own, for `lean_context.h` and the check's spec
    snapshot: Path | None = None


def check_script(spec: Path) -> str:
    return _CHECK_SCRIPT.format(repo=str(REPO), spec=str(spec))


def wave_hooks(
    specs: Mapping[str, FunctionSpec], *, temp_root: str = DEFAULT_SHORT_ROOT, worker=None
) -> Hooks:
    """The hooks of `core.orch` over these functions; `worker` is Subtier 6C's, if one is there."""
    workers = load_config(REPO / "config.json").worker_limits.get("compile", 4)

    def with_lean(spec: FunctionSpec) -> list[Build]:
        lean = spec.folder / "lean_context.h"
        return [
            dataclasses.replace(
                b, job=dataclasses.replace(b.job, support_files=(*b.job.support_files, lean))
            )
            for b in spec.builds
        ]

    def prepare(task: FunctionTask) -> Prepared:
        spec = specs[task.fn_id]
        spec.folder.mkdir(parents=True, exist_ok=True)
        (spec.folder / "lean_context.h").write_text(spec.lean_context, encoding="utf-8")
        write_spec(spec.folder / "check_spec.json", with_lean(spec), spec.snapshot)
        script = check_script(spec.folder / "check_spec.json")
        return Prepared(spec.starter, spec.dossier, spec.lean_context, script)

    def check(task: FunctionTask, source: bytes) -> CheckResult:
        spec = specs[task.fn_id]
        return check_builds(
            with_lean(spec), source, snapshot=spec.snapshot, workers=workers, temp_root=temp_root
        )

    def subtier_6d(task: FunctionTask, source: bytes, checked: CheckResult) -> Candidate | None:
        spec = specs[task.fn_id]
        inputs = [build.input(temp_root) for build in with_lean(spec)]
        text = source.decode("utf-8", "surrogateescape")
        best = None
        for proposal in proposals(text, inputs, arch=spec.arch, compiler=spec.compiler):
            data = proposal.encode("utf-8", "surrogateescape")
            try:
                found = Candidate(data, check(task, data))
            except CompileError:
                continue
            if found.check.verified:
                return found
            if best is None or found.check.match_ratio > best.check.match_ratio:
                best = found
        return best

    return Hooks(prepare, check, worker=worker, subtier_6d=subtier_6d)


def compile_flags(flags: tuple[str, ...], family: str) -> tuple[str, ...]:
    """The build's flags with what makes them compile one source to one object, and no more."""
    found = list(flags)
    compile_only, out = ("-c", ["-o", "{obj}"]) if family == "mwcc" else ("/c", ["/Fo{obj}"])
    if not {"/c", "-c"} & set(found):
        found.append(compile_only)
    if "{src}" not in found:
        found.append("{src}")
    if not any("{obj}" in flag for flag in found):
        found += out
    return tuple(found)


def toolchain_of(registry: CompilerRegistry, compiler: str) -> Toolchain | None:
    """A compiler of this machine for an id or a family such as `mwcc_2.4.x`."""
    for name in CATALOGUE:
        if name == compiler or covers(compiler, name):
            if found := registry.resolve(name).toolchain:
                return found
    return None


def _wanted(row: dict, unit: str | None) -> bool:
    if unit is None:
        return True
    names = (row["unit"], Path(row["unit"]).stem, row["name"])
    return unit.casefold() in (name.casefold() for name in names)


def load_wave(
    project_json: str | Path, unit: str | None = None, wave_id: str | None = None
) -> tuple[Path, dict[str, FunctionSpec], list[str]]:
    """The workspace, the functions to run and what was left out."""
    workspace = open_workspace(project_json)
    prepared = assert_clean_room_path(workspace.root / OUTPUT)
    index = read_json(prepared / "index.json", None)
    require(
        isinstance(index, dict) and index.get("schema") == INDEX_SCHEMA,
        "there are no packets: run `dp.py prepare --project` first",
    )
    ingested, _ = ingest(workspace)
    require(index["ingest_key"] == ingested["key"], "the packets are out of date: run prepare again")
    warnings: list[str] = []
    programs = load_programs(workspace, current_symbols(workspace, ingested["key"]), warnings)
    registry = load_registry(workspace.root)
    roots, frozen_wave = type_roots(workspace, wave_id, warnings)
    snapshot = snapshot_root(workspace.root) / wave_id if wave_id else None
    if snapshot:
        assert_intact(snapshot, "before the wave")
    targets = [p for p in programs if p.binary.build.role == "target"]
    targets.sort(key=lambda p: p.binary.build.id != workspace.project.primary_build)
    linked, stamps = {}, {}
    for program in targets:
        names: dict[str, set[int]] = {}
        for va, name in program.names.items():
            names.setdefault(name, set()).add(va)
        symbols = {name: tuple(sorted(vas)) for name, vas in names.items()}
        key = program.binary.key
        linked[key] = Program(program.binary.path, program.binary.build.format, symbols, key)
        stamps[key] = f"{hashlib.sha256(program.binary.data).hexdigest()} {names_digest(symbols)}"
    headers = " ".join(hash_tree(root) for root in roots) or "no headers"
    primary = next(b for b in workspace.project.builds if b.id == workspace.project.primary_build)
    types = Types(roots, flag_defines(primary.base_cflags))
    rows = [row for row in index["functions"] if _wanted(row, unit)]
    require(bool(rows), f"no prepared function belongs to unit {unit!r}")
    names_in_wave = {row["name"] for row in rows}
    specs: dict[str, FunctionSpec] = {}
    for row in rows:
        name = row["name"]
        builds, seen, caps, callees, compilers = [], set(), set(), set(), []
        for program in targets:
            build = program.binary.build
            function = program.functions.get(name)
            if function is None or build.id in seen:
                continue
            seen.add(build.id)
            compiler, mode_cap = _verdict(ingested, function)
            caps.add(mode_cap)
            callees |= {
                program.names.get(va)
                for va, callers in program.callers.items()
                if name in callers
            }
            family = compiler.partition("_")[0].rstrip("0123456789.")
            toolchain = toolchain_of(registry, compiler)
            if toolchain is None:
                warnings.append(f"{build.id}: no compiler {compiler} here for {name}")
                continue
            job = CompileJob(
                toolchain, compile_flags(build.base_cflags, family),
                f"{headers} {stamps[program.binary.key]}", function.record,
                working_dir=workspace.root,
            )  # fmt: skip
            if snapshot:
                frozen_at = load_snapshot(snapshot)
                if any(flag.startswith("/Fp") for flag in job.flags):
                    job = frozen(snapshot, frozen_at, job)
                else:
                    job = redirect(job, frozen_at.places(snapshot))
                job = dataclasses.replace(
                    job, header_stamp=f"{frozen_at.content_id} {stamps[program.binary.key]}"
                )
            builds.append(
                Build(job, linked[program.binary.key], function.va, len(function.record.raw_bytes))
            )
            compilers.append((build.arch, compiler))
        task = FunctionTask(
            name, tuple(sorted(n for n in callees if n in names_in_wave and n != name)),
            mode_cap="mode_b" if "mode_b" in caps else None, unit=row["unit"],
        )  # fmt: skip
        arch, compiler = compilers[0] if compilers else ("", "")
        specs[name] = FunctionSpec(
            task, tuple(builds),
            (prepared / row["starter"]).read_text(encoding="utf-8"),
            (prepared / row["dossier"]).read_text(encoding="utf-8"),
            "".join(f"{line}\n" for line in types.of(name)) or "// no types are known\n",
            arch, compiler, workspace.root / WAVE_OUTPUT / slug(name), snapshot,
        )  # fmt: skip
    if frozen_wave and not wave_id:
        warnings.append(f"types from {frozen_wave}; give --wave to compile against it")
    return workspace.root, specs, list(dict.fromkeys(warnings))
