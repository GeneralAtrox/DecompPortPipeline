"""Wave hooks seal the check spec and lean_context.h from host memory for every target build."""
from __future__ import annotations

import dataclasses
import hashlib
from collections.abc import Collection, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from compilers.catalogue import CATALOGUE
from compilers.registry import CompilerRegistry, load_registry
from compilers.clues import covers
from core.cleanroom import assert_clean_room_path
from core.codec import require
from core.config import load_config
from core.wave.failure_reason import NO_BUILD
from core.wave.profile import WaveProfile, resolve_profile
from core.filelock import read_json
from core.onboard.onboard import ingest, open_workspace
from core.wave.orch_attempts import refusal
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import read_ledger
from core.wave.orch_types import Candidate, FunctionTask, Hooks, Prepared
from core.onboard.prepare import INDEX_SCHEMA, OUTPUT, _verdict
from core.onboard.prepare_inputs import current_symbols, load_programs, matches_unit, unit_manifest
from core.wave.project_headers import compile_flags, resolve_headers
from core.worker.sandbox import CheckResult
from core.schema import SliceRecord
from core.worker.sealed_text import SealedText
from core.short_root import DEFAULT_SHORT_ROOT
from core.wave.check import CHECK_SPEC, Build, Program, check_builds, names_digest, spec_text
from core.wave.headers import Hashed, HeaderWatch, assert_unchanged
from core.wave.symbol_bind import merge_cleanroom_symbols
from core.worker.policy import SourcePolicy
from matching.dossier import full_listing
from matching.multi_ver import CompileError, CompileJob, Toolchain
from matching.doctor.tiebreak_solver import BuildProbe, inline_sealed
from matching.doctor.subtier_6d import doctor_round, proposals
from projects.worker_adapter import TARGET_LISTING

REPO = Path(__file__).resolve().parents[2]
_CHECK_SCRIPT = """\
# Run as: python -B check.py
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, {repo!r})
from core.wave.check import run_check_script

sys.exit(run_check_script(__file__))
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
    snapshot: Path | None = None
    header_roots: Hashed = ()  # what is read live, and the hash that is in the verdict's key
    # The function that the dossier shows, and the names of its program; else the first build's.
    shown: tuple[SliceRecord, Mapping[int, str]] | None = None
    reference: str = ""

    def listing(self) -> str:
        """Every instruction of the function, in the lines of the dossier's disassembly."""
        if self.shown:
            record, names = self.shown
        elif self.builds:
            first = self.builds[0]
            record = first.job.target
            names = {va: name for name, vas in first.program.symbols.items() for va in vas}
        else:
            return ""
        return full_listing(record.arch, record.raw_bytes, record.va, names)

    def sealed_builds(self) -> tuple[Build, ...]:
        """The builds as they are compiled: under the function's policy, and with the
        `lean_context.h` that the host has in memory. No copy of it on the disk is ever read."""
        lean = SealedText.of("lean_context.h", self.lean_context)
        return tuple(dataclasses.replace(b, policy=self.task.policy,
                                         job=dataclasses.replace(b.job, sealed_files=(lean,)))
                     for b in self.builds)

    def assert_headers(self) -> None:
        """Raise TamperError if a header changed since the wave began."""
        assert_unchanged(self.header_roots, self.snapshot)


class _PacketText:
    """A disk-backed FunctionSpec field. Preloading tasks needs no packet I/O."""

    def __set_name__(self, owner, name):
        self.name = name

    def __set__(self, spec, value):
        vars(spec)[self.name] = value

    def __get__(self, spec, owner):
        if spec is None:
            return self
        value = vars(spec)[self.name]
        if isinstance(value, Path):
            value = assert_clean_room_path(value).read_text(encoding="utf-8")
            vars(spec)[self.name] = value
        return value


class _DiskSpec(FunctionSpec):
    starter, dossier, reference = _PacketText(), _PacketText(), _PacketText()


class WaveSpecs(dict[str, FunctionSpec]):
    """Prepared functions sharing the same resolved profile."""

    def __init__(self, profile: WaveProfile):
        super().__init__()
        self.profile = profile


def wave_hooks(
    specs: Mapping[str, FunctionSpec], *, temp_root: str = DEFAULT_SHORT_ROOT, worker=None, metrics=None,
    trajectory_log: Path | None = None, workspace: Path | None = None,
) -> Hooks:
    """The hooks of `core.wave.orch` over these functions; `worker` is Subtier 6C's, if one is there."""
    workers = load_config(REPO / "config.json").worker_limits.get("compile", 4)
    sealed = {name: spec.sealed_builds() for name, spec in specs.items()}
    watch = HeaderWatch()

    def prepare(task: FunctionTask) -> Prepared:
        spec = specs[task.fn_id]
        support = {CHECK_SPEC: spec_text(sealed[task.fn_id], spec.snapshot)}
        if listing := spec.listing():
            support[TARGET_LISTING] = listing
        if spec.reference:
            support["reference.asm"] = spec.reference
        script = _CHECK_SCRIPT.format(repo=str(REPO))
        return Prepared(spec.starter, spec.dossier, spec.lean_context, script, support)

    def check(task: FunctionTask, source: bytes) -> CheckResult:
        spec = specs[task.fn_id]
        if not spec.builds:
            return CheckResult(0.0, detail=NO_BUILD)
        found = check_builds(sealed[task.fn_id], source, snapshot=spec.snapshot,
                             workers=workers, temp_root=temp_root)
        if metrics is not None and source == spec.starter.encode("utf-8"):
            metrics.setdefault(task.fn_id, {})["starter_compared"] = found.compared
        if found.verified:
            spec.assert_headers()
        return found

    def verdict_keys(task: FunctionTask, source: bytes) -> dict[str, str]:
        specs[task.fn_id].assert_headers()
        return {build.job.build_id: build.key(source) for build in sealed[task.fn_id]}

    def scope_keys(task: FunctionTask) -> dict[str, str]:
        spec = specs[task.fn_id]
        watch.look(spec.header_roots, spec.snapshot)
        return {build.job.build_id: build.key(b"") for build in sealed[task.fn_id]}

    def tried(task: FunctionTask, text: str, closed_by: str) -> Candidate | None:
        data = text.encode("utf-8", "surrogateescape")
        try:
            return Candidate(data, check(task, data), closed_by)
        except CompileError:
            return None

    def doctor(task: FunctionTask, source: bytes, checked: CheckResult) -> Candidate | None:
        spec = specs[task.fn_id]
        text = source.decode("utf-8", "surrogateescape")
        first = sealed[task.fn_id][0].input(temp_root)
        found = doctor_round(text, first, arch=spec.arch, compiler=spec.compiler)
        return tried(task, found.source, found.closed_by) if found else None

    def siblings(task, build_ids):
        if not workspace or not task.unit:
            return
        sources = MatchedSources(workspace)
        for name, entry in read_ledger(workspace).functions.items():
            if not entry.is_match or name == task.fn_id or name not in specs:
                continue
            other = specs[name].task
            if other.unit != task.unit:
                continue
            path = assert_clean_room_path(sources.workspace / entry.matched_source_path)
            data = sources.load(entry) if path.resolve().is_relative_to(sources.folder.resolve()) else None
            for build in sealed[name]:
                if build.job.build_id in build_ids:
                    b = build.input(temp_root)
                    if data and not refusal(data, other):
                        text = inline_sealed(data.decode("utf-8", "surrogateescape"), b.backend)
                        yield BuildProbe(b.build_id, 0, b.backend, b.goal, text)
                    else:
                        yield b.build_id, b.goal

    def subtier_6d(task: FunctionTask, source: bytes, checked: CheckResult) -> Candidate | None:
        spec = specs[task.fn_id]
        inputs = [build.input(temp_root) for build in sealed[task.fn_id]]
        if not inputs:
            return None
        text = source.decode("utf-8", "surrogateescape")
        best = None
        if metrics is not None:
            metrics.setdefault(task.fn_id, {})["entered_6d"] = True
        for proposal in proposals(
            text, inputs, arch=spec.arch, compiler=spec.compiler, unit=task.unit,
            sibling_goals=siblings(task, {b.build_id for b in inputs}),
        ):
            if metrics is not None and proposal.invocations:
                metrics[task.fn_id].update(variants=proposal.variants, compiler_runs=proposal.invocations)
            found = tried(task, proposal.source, proposal.closed_by)
            if found is None:
                continue
            if proposal.request is not None and not found.check.verified:
                return dataclasses.replace(found, padding=proposal.padding, request=proposal.request)
            if found.check.verified:
                return found
            if best is None or found.check.match_ratio > best.check.match_ratio:
                best = found
        return best

    on_transition = None
    if trajectory_log is not None:
        from core.wave.trajectory_hook import make_transition_hook

        on_transition = make_transition_hook(specs, trajectory_log, workspace or Path.cwd())
    return Hooks(
        prepare, check, worker=worker, subtier_6d=subtier_6d, doctor=doctor,
        verdict_keys=verdict_keys, scope_keys=scope_keys, confirm_headers=watch.confirm,
        on_transition=on_transition,
    )  # fmt: skip


def toolchain_of(registry: CompilerRegistry, compiler: str) -> Toolchain | None:
    """A compiler of this machine for an id or a family such as `mwcc_2.4.x`."""
    for name in CATALOGUE:
        if name == compiler or covers(compiler, name):
            if found := registry.resolve(name).toolchain:
                return found
    return None


def _wanted(row: dict, unit: str | None) -> bool:
    return unit is None or unit.casefold() == row["name"].casefold() or matches_unit(row["name"], row["unit"], unit)


def _indexes(prepared: Path, unit: str | None) -> Iterator[dict]:
    """Newest first, preferring the full index on a tie."""
    paths = [prepared / "index.json", *([unit_manifest(prepared, unit)] if unit else [])]
    times = {p: p.stat().st_mtime_ns for p in paths if p.exists()}
    for path in sorted(times, key=times.get, reverse=True):
        try:
            index = read_json(path)
        except ValueError:
            continue
        if isinstance(index, dict) and index.get("schema") == INDEX_SCHEMA and isinstance(index.get("functions"), list) and index["functions"]:
            yield index


def load_wave(
    project_json: str | Path, unit: str | None = None, wave_id: str | None = None, *,
    allow_asm: Collection[str] = (), allow_tuning: bool = False, allow_tu_local_inline: bool = False,
    strict_pragmas: bool = False, review_lint: bool = False,
    include_dirs: Collection[str | Path] = (), symbols_txt: Collection[str | Path] = (),
    source_token: str | None = None, cl_dir: str | None = None,
) -> tuple[Path, WaveSpecs, list[str]]:  # fmt: skip
    """Return workspace, wave specs and warnings for the requested unit or project."""
    workspace = open_workspace(project_json)
    prepared = assert_clean_room_path(workspace.root / OUTPUT)
    indexes = _indexes(prepared, unit)
    index = next(indexes, None)
    require(index is not None, "there are no packets: run `dp.py prepare --project` first")
    ingested, _ = ingest(workspace)
    symbols = None
    while index is not None:
        if index.get("ingest_key") == ingested["key"]:
            if symbols is None:
                symbols = current_symbols(workspace, ingested["key"])
            if index.get("sdk_key", "") == symbols.get("sdk_key", ""):
                break
        index = next(indexes, None)
    require(symbols is not None, "the packets are out of date: run prepare again")
    require(index is not None, "SDK changed: run prepare again")
    warnings: list[str] = []
    rows = [row for row in index["functions"] if _wanted(row, unit)]
    require(bool(rows), f"no prepared function belongs to unit {unit!r}")
    names_in_wave = {row["name"] for row in rows}
    programs = load_programs(workspace, symbols, warnings, targets=names_in_wave)
    registry = load_registry(workspace.root)
    targets = [p for p in programs if p.binary.build.role == "target"]
    targets.sort(key=lambda p: p.binary.build.id != workspace.project.primary_build)
    linked, stamps, outgoing, tools = {}, {}, {}, {}
    specs = WaveSpecs(resolve_profile(load_config(REPO / "config.json"), workspace.project))
    all_syms_txt = (*specs.profile.symbols_txt, *symbols_txt)
    headers, snapshot, types = resolve_headers(workspace, wave_id, warnings, include_dirs)
    for program in targets:
        names: dict[str, set[int]] = {}
        visible = [program]
        if program.binary.part and not program.binary.primary:
            visible += [p for p in targets if p.binary.build == program.binary.build and p.binary.primary]
        for owner in visible:
            for va, name in owner.names.items():
                names.setdefault(name, set()).add(va)
        binary = program.binary
        compiler_id = binary.build.default_compiler or ""
        sym_family = CATALOGUE[compiler_id].family if compiler_id in CATALOGUE else ""
        symbols = merge_cleanroom_symbols(
            names, symbols_txt=all_syms_txt, pe_tables=getattr(binary, "pe_tables", None),
            arch=binary.build.arch, family=sym_family,
        )
        key = binary.key
        by_caller: dict[str, set[str]] = {}
        for va, callers in program.callers.items():
            callee = next((p.names[va] for p in visible if va in p.names), None)
            if callee is not None:
                for caller in callers:
                    by_caller.setdefault(caller, set()).add(callee)
        outgoing[key] = by_caller
        originals = ()
        if binary.part:
            from core.onboard.indexed_inputs import original_files
            originals = original_files(workspace.root, binary.build)
        base_va = binary.spec.base_va
        base_va = int(base_va, 0) if isinstance(base_va, str) else base_va
        linked[key] = Program(binary.path, binary.build.format, symbols, key,
                              binary.indexed is not None, binary.part, originals,
                              base_va, binary.spec.gaps, binary.build.arch)
        stamps[key] = f"{hashlib.sha256(binary.data).hexdigest()} {names_digest(symbols)}"
        if binary.build.format == "flat":
            stamps[key] += f" flat:{base_va}:{','.join(binary.spec.gaps)}"
        if originals:
            stamps[key] += f" {binary.part} " + " ".join(digest for _, digest in originals)
    unknown = sorted(set(allow_asm) - names_in_wave)
    require(not unknown, f"no such function to allow assembler in: {', '.join(unknown)}")
    technique = specs.profile.technique
    for position, row in enumerate(rows):
        name = row["name"]
        builds, seen, caps, callees, compilers, missing = [], set(), set(), set(), [], []
        hashed: dict[Path, str] = {}
        shown = None
        for program in targets:
            build = program.binary.build
            function = program.functions.get(name)
            if function is None or build.id in seen:
                continue
            seen.add(build.id)
            shown = shown or (function.record, program.names)  # the primary build comes first
            compiler, mode_cap = _verdict(ingested, function)
            caps.add(mode_cap)
            callees.update(outgoing[program.binary.key].get(name, ()))
            family = compiler.partition("_")[0].rstrip("0123456789.")
            if compiler in CATALOGUE:
                family = CATALOGUE[compiler].family
            if compiler not in tools:
                tools[compiler] = toolchain_of(registry, compiler)
            toolchain = tools[compiler]
            if toolchain is None:
                warnings.append(f"{build.id}: no compiler {compiler} here for {name}")
                missing.append(build.id)
                continue
            job = CompileJob(
                toolchain, compile_flags(headers.flags_for(build, toolchain, family), family),
                "not sealed yet", function.record, working_dir=workspace.root,
                source_token=source_token or row.get("source_token"),
                cl_dir=cl_dir if cl_dir is not None else row.get("cl_dir"),
            )  # fmt: skip
            job, live = headers.seal(job, stamps[program.binary.key], build.id)
            hashed |= dict(live)
            builds.append(Build(
                job, linked[program.binary.key], function.va, len(function.record.raw_bytes),
                headers=headers.folders(live),
            ))  # fmt: skip
            compilers.append((build.arch, compiler))
        caps.add(specs.profile.mode)
        code_bytes = len(shown[0].raw_bytes) if shown else 0
        use_strict = strict_pragmas or specs.profile.strict_pragmas
        use_lint = review_lint or specs.profile.review_lint
        task = FunctionTask(
            name, tuple(sorted(n for n in callees if n in names_in_wave and n != name)),
            mode_cap=next((m for m in ("mode_c", "mode_b") if m in caps), None), unit=row["unit"],
            missing_builds=tuple(missing), header_wave_id=types.header_id, technique_stamp=technique,
            prepare_rank=position if index.get("ordering") == "function-map/1" else None,
            code_bytes=code_bytes,
            policy=SourcePolicy(name in allow_asm, allow_tuning, allow_tu_local_inline, use_strict, use_lint),
        )  # fmt: skip
        arch, compiler = compilers[0] if compilers else ("", "")
        specs[name] = _DiskSpec(
            task, tuple(builds),
            prepared / row["starter"], prepared / row["dossier"],
            "".join(f"{line}\n" for line in types.of(name)) or "// no types are known\n",
            arch, compiler, snapshot, tuple(hashed.items()), shown,
            prepared / row["reference"] if row.get("reference") else "",
        )  # fmt: skip
    return workspace.root, specs, list(dict.fromkeys(warnings))
