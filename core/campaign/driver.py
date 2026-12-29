"""Run bounded waves and publish only an independently verified whole translation unit."""
from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.filelock import atomic_write_bytes
from core.ram_brake import RamBrake, RamBrakeTimeoutError
from core.stamp import short_temp_dir
from core.schema import load_project, project_path
from core.tu.data_synth import c_mode, synthesize_tu_data
from core.tu.inputs import check_inputs
from core.tu.model import ProvenTu
from core.tu.preamble import StitchInput, _parameters, _prototype, assemble_tu_source, parse_fragment
from core.tu.stitch import TuStitchReport, load_matched_ledger_sources, stitch_proven_tu
from core.tu.verify import TuSymbolVerdict, TuVerifyReport, verify_tu_object
from core.wave.lint_gate import check_source_lint
from core.wave.orch import Orchestrator
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import ledger_path, read_ledger
from core.wave.orch_types import FunctionTask, WaveReport
from core.wave.profile import escalate_task
from core.worker.policy import STRICT, SourcePolicy, policy_refusal
from core.worker.sandbox_guard import source_escape
from formats import FormatError, load_object
from matching.linked_target import LinkedTarget
from matching.multi_ver import CompileError, CompileJob, run_compiler


@dataclass(frozen=True)
class CampaignConfig:
    max_waves: int = 4
    max_tu_repairs: int = 2
    escalate_reasoning: bool = False
    auto_stitch: bool = True
    synthesize_data: bool = True
    review_lint: bool = False
    strict_pragmas: bool = False
    address_build_tag: str = ""
    allow_asm: tuple[str, ...] = ()
    allow_tu_local_inline: bool = False
    include_dirs: tuple[Path, ...] = ()
    symbols_txt: tuple[Path, ...] = ()
    ram_brake_pct: int = 85
    trajectory_log: Path | None = None
    worker_stamp: str = ""

    def __post_init__(self):
        if self.max_waves < 1 or not 0 <= self.max_tu_repairs <= 2:
            raise ValueError("expected positive max_waves and 0..2 TU repairs")


@dataclass(frozen=True)
class WaveRoundSummary:
    wave_id: str
    matched: int
    new_matches: int
    promoted_snapshot: str = ""
    escalated: tuple[str, ...] = ()

    def to_json(self):
        return asdict(self)


@dataclass(frozen=True)
class CampaignReport:
    waves: tuple[WaveRoundSummary, ...] = ()
    stitch_report: TuStitchReport | None = None
    tu_repairs_attempted: int = 0
    stitched_verified: bool = False
    stopped_reason: str = ""
    output_path: str = ""
    reasons: tuple[str, ...] = ()

    def to_json(self):
        return asdict(self)


@dataclass(frozen=True)
class WaveInputs:
    """One snapshot's host-owned jobs, in proven VA order."""
    tasks: tuple[FunctionTask, ...]
    orchestrator: Orchestrator | None
    wave_id: str
    target: LinkedTarget
    job: CompileJob
    headers: tuple[Path, ...] = ()
    indexed: bool = False
    policy: SourcePolicy = STRICT
    confirm: Callable[[], None] | None = None
    matched_dir: Path | None = None


@dataclass(frozen=True)
class CampaignHooks:
    prepare: Callable[[str | None, RamBrake], WaveInputs]
    promote: Callable[[str], str | None]


@dataclass(frozen=True)
class RepairRequest:
    source: str
    failing: tuple[TuSymbolVerdict, ...]
    verify_report: TuVerifyReport
    attempt: int


def _deduplicate(inputs, reason):
    """Drop only equivalent movable prototypes. Retain a declaration for every call."""
    match = re.match(r"odr_extern (\w+) in ", reason)
    if not match:
        return None
    result, seen, dropped = [], set(), False
    for part in inputs:
        parsed = parse_fragment(part.fn_id, part.va, part.source)
        keep = []
        for decl in parsed.preamble_decls:
            text = decl.normalized.removeprefix("extern ")
            if decl.kind == "extern" and decl.name == match[1] and (proto := _prototype(text)):
                if "=" in text or not proto[2][1:-1].strip():
                    return None
                key = text[:proto.start(2)], tuple(_parameters(proto)), text[proto.end(2):]
                if key in seen:
                    dropped = True
                    continue
                seen.add(key)
            keep.append(decl.text)
        source = "\n".join([*(i.raw for i in parsed.includes), *keep, parsed.body])
        result.append(replace(part, source=source))
    return result if dropped and len(seen) == 1 else None


def _judge_repair(previous, text, tu, target, job, policy, headers, indexed):
    source = text.encode()
    result = replace(previous, stitched_source=text, stitched_sha256=hashlib.sha256(source).hexdigest(),
                     verify_report=None, includes=(), hoisted_decls=())
    try:
        parsed = assemble_tu_source((StitchInput(tu.unit_id, 0, text),),
                                    language="c" if c_mode(job) else "cpp")
        result = replace(result, includes=parsed.includes, hoisted_decls=parsed.hoisted_decls)
        if why := source_escape(source) or policy_refusal(source, policy):
            return replace(result, reasons=(why,))
        if policy.review_lint and (hits := check_source_lint(text)):
            return replace(result, reasons=(f"review lint: {len(hits)} hits",))
        check_inputs(job, source, headers)
        with short_temp_dir("tu-repair") as folder:
            obj = load_object(run_compiler(job, source, folder), job.build_id)
        proof = verify_tu_object(tu, target, obj, source=source, job=job, policy=policy,
                                 headers=headers, indexed=indexed, review_lint=policy.review_lint)
        return replace(result, stitched_verified=proof.verified, verify_report=proof, reasons=proof.reasons)
    except (CompileError, FormatError, ValueError, OSError) as error:
        return replace(result, reasons=(getattr(error, "output", "") or str(error),))


def _probe(request):
    # Keep original definition order. Suppress inlining of already-correct siblings.
    text = request.source
    for fn in request.verify_report.functions:
        if fn.verified:
            name = re.escape(fn.name.removeprefix("_"))
            text = re.sub(rf"(?m)^(?!__declspec)([\w *]+?\b{name}\s*\([^;{{}}]*\)\s*\{{)",
                          r"__declspec(noinline) \1", text)
    return text if text != request.source else None


def _finish(report, tu, root, inputs, mapping, cfg, output, worker, brake):
    parts, reasons = load_matched_ledger_sources(root, tu, fn_id_map=mapping,
                                                 matched_dir=inputs.matched_dir)
    if reasons:
        return replace(report, stopped_reason="open_functions", reasons=tuple(reasons))
    if not cfg.auto_stitch:
        return replace(report, stopped_reason="matched")
    brake.admit()
    target, job, headers = inputs.target, inputs.job, inputs.headers
    policy = replace(inputs.policy, strict_pragmas=cfg.strict_pragmas or inputs.policy.strict_pragmas,
                     review_lint=cfg.review_lint or inputs.policy.review_lint)
    if tu.data_items and cfg.synthesize_data:
        data = synthesize_tu_data(tu, target)
        if data.refused:
            return replace(report, stopped_reason="data_refused", reasons=data.refused)
        parts[0] = replace(parts[0], source=data.for_job(job) + parts[0].source)

    def stitch(fragments):
        return stitch_proven_tu(tu, target, job, fragments=fragments, headers=headers,
                                policy=policy, indexed=inputs.indexed, review_lint=policy.review_lint,
                                address_build_tag=cfg.address_build_tag)

    if inputs.confirm:
        inputs.confirm()
    result = stitch(parts)
    attempts = 0
    while not result.stitched_verified and attempts < cfg.max_tu_repairs:
        proof = result.verify_report
        if proof is None:
            cleaned = _deduplicate(parts, next(iter(result.reasons), ""))
            if cleaned is None:
                break
            brake.admit()
            parts = cleaned
            result = stitch(parts)
        else:
            if proof.policy_reason or proof.lint_hits:
                break
            failed = tuple(v for v in (*proof.functions, *proof.data_items) if not v.verified)
            request = RepairRequest(result.stitched_source, failed, proof, attempts + 1)
            brake.admit()
            if worker is None and job.toolchain.binaries[0].name.lower() != "cl.exe":
                break
            candidate = (worker or _probe)(request)
            if not candidate:
                break
            result = _judge_repair(result, candidate, tu, target, job, policy, headers, inputs.indexed)
        attempts += 1
    verified = bool(result.verify_report and result.verify_report.verified and result.stitched_verified)
    if verified and inputs.confirm:
        inputs.confirm()
    if verified and output:
        atomic_write_bytes(assert_clean_room_path(output), result.stitched_source.encode())
        result = replace(result, output_path=str(output))
    stop = "verified" if verified else "max_tu_repairs" if attempts == cfg.max_tu_repairs else "stitch_failed"
    return CampaignReport(report.waves, result, attempts, verified, stop, result.output_path, result.reasons)


def _guard_output(root, output, project, matched_dir=None):
    if output is None:
        return
    destination = assert_clean_room_path(output).resolve()
    protected = [root / "state", root / "project.json", MatchedSources(root).folder]
    if matched_dir:
        protected.append(MatchedSources(root, matched_dir).folder)
    manifest = project_path(project) if project else assert_clean_room_path(root / "project.json")
    if manifest.is_file():
        protected.append(manifest)
        protected.extend(manifest.parent / name for name in load_project(manifest).header_roots)
    if any(destination.is_relative_to(path.resolve()) for path in protected):
        raise ValueError("cannot publish into campaign state, matched sources, headers or project metadata")


def run_tu_campaign(proven_tu: ProvenTu, linked_target: LinkedTarget | None = None,
                    job: CompileJob | None = None, *, workspace: Path | None = None,
                    project: Path | None = None, config: CampaignConfig = CampaignConfig(),
                    output_path: Path | None = None, hooks: CampaignHooks | None = None,
                    tu_repair_worker: Callable[[RepairRequest], str | None] | None = None,
                    worker=None, headers=()) -> CampaignReport:
    """Without project or hooks, close an existing exact ledger against a supplied target/job."""
    tu, cfg = proven_tu, config
    report = CampaignReport()
    if not isinstance(tu, ProvenTu):
        return replace(report, stopped_reason="unproven", reasons=("expected a ProvenTu",))
    try:
        for path in (tu.source_artifact, project, output_path, cfg.trajectory_log,
                     *headers, *cfg.include_dirs, *cfg.symbols_txt):
            if path is not None:
                assert_clean_room_path(path)
        brake = RamBrake(cfg.ram_brake_pct)
        if project and not hooks:
            from .cli import project_hooks
            workspace, hooks = project_hooks(project, workspace, tu, cfg, worker)
        if not workspace:
            raise ValueError("workspace required")
        root = assert_clean_room_path(workspace)
        assert_clean_room_path(ledger_path(root))
        _guard_output(root, output_path, project)
        if not hooks:
            if not linked_target or not job:
                raise ValueError("provide a project, campaign hooks or target and job")
            policy = SourcePolicy(allow_tu_local_inline=cfg.allow_tu_local_inline,
                                  allow_asm=all(f.name in cfg.allow_asm for f in tu.functions))
            inputs = WaveInputs((), None, "", linked_target, job, tuple(headers) + cfg.include_dirs,
                                policy=policy)
            return _finish(report, tu, root, inputs, None, cfg, output_path, tu_repair_worker, brake)

        inputs = active = None
        matched = set()
        escalating = spent = False
        for number in range(1, cfg.max_waves + 1):
            brake.admit()
            if inputs is None:
                inputs = hooks.prepare(active, brake)
                if inputs.matched_dir:
                    _guard_output(root, output_path, project, inputs.matched_dir)
                if active and active != inputs.wave_id:
                    raise ValueError("stale header snapshot")
                active = inputs.wave_id
            tasks = inputs.tasks
            if not inputs.orchestrator:
                raise ValueError("missing wave orchestrator")
            mapping = {fn.name: t.fn_id for fn, t in zip(tu.ordered_functions, tasks, strict=True)}
            ids = set(mapping.values())
            if len(ids) != len(tu.functions):
                raise ValueError("ambiguous TU function binding")
            if number == 1:
                matched = {k for k, v in read_ledger(root).functions.items()
                           if k in ids and v.outcome.startswith("MATCHED_")}
            escalated = ()
            if escalating:
                tasks = tuple(escalate_task(t, tier="reasoning") for t in tasks if t.fn_id not in matched)
                escalated = tuple(t.fn_id for t in tasks)
                spent = True
            wave: WaveReport = inputs.orchestrator.run_wave(tasks)
            closed = {t.fn_id for t in tasks if t.fn_id in wave.entries
                      and wave.entries[t.fn_id].outcome.startswith("MATCHED_")}
            if escalating:
                closed |= matched
            new = len(closed - matched)
            matched = closed
            promoted = None if wave.stopped else hooks.promote(active)
            advanced = promoted and promoted != active
            summary = WaveRoundSummary(active, len(closed), new, promoted or "", escalated)
            report = replace(report, waves=(*report.waves, summary))
            if wave.stopped:
                return replace(report, stopped_reason=wave.stopped)
            if advanced:
                active, inputs = promoted, None
                escalating = False
            elif matched == ids:
                return _finish(report, tu, root, inputs, mapping, cfg, output_path, tu_repair_worker, brake)
            elif escalating or not new:
                if spent or not cfg.escalate_reasoning:
                    return replace(report, stopped_reason="no_progress" if not new else "open_functions")
                escalating = True
            elif not spent and cfg.escalate_reasoning and number == cfg.max_waves - 1:
                escalating = True
        return replace(report, stopped_reason="max_waves")
    except RamBrakeTimeoutError as error:
        return replace(report, stopped_reason="ram_brake", reasons=(str(error),))
    except (ValueError, OSError, RuntimeError, KeyError) as error:
        return replace(report, stopped_reason="refused", reasons=(str(error),))
