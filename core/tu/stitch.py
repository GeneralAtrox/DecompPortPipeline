"""Reconstruct a proven translation unit and publish only a whole-object match."""
from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path, PureWindowsPath

from core.cleanroom import assert_clean_room_path
from core.filelock import atomic_write_bytes, read_json
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import short_temp_dir
from core.wave.lint_gate import check_source_lint
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import ledger_path as default_ledger
from core.wave.orch_types import LEDGER_SCHEMA, LedgerEntry
from core.worker.policy import STRICT, SourcePolicy, policy_refusal
from core.worker.sandbox_guard import source_escape
from formats import FormatError, load_object
from matching.linked_target import LinkedTarget
from matching.msvc_sym import msvc_cpp_keys
from matching.multi_ver import CompileError, CompileJob, run_compiler

from .inputs import check_inputs
from .model import ProvenTu
from .preamble import StitchConflictError, StitchInput, assemble_tu_source
from .verify import TuVerifyReport, verify_tu_object


@dataclass(frozen=True)
class TuStitchReport:
    unit_id: str
    provenance: str
    arch: str
    stitched_verified: bool
    ordered_fn_ids: tuple[str, ...]
    includes: tuple[str, ...]
    hoisted_decls: tuple[str, ...]
    stitched_sha256: str
    stitched_source: str
    verify_report: TuVerifyReport | None = None
    output_path: str = ""
    reasons: tuple[str, ...] = ()

    def to_json(self) -> dict:
        return asdict(self)


def _entries(path):
    data = read_json(assert_clean_room_path(path))
    if not isinstance(data, dict):
        raise ValueError(f"missing or invalid wave ledger: {path}")
    if data.get("schema", LEDGER_SCHEMA) != LEDGER_SCHEMA:
        raise ValueError("unsupported wave ledger schema")
    rows = data.get("functions", data.get("entries", data))
    if not isinstance(rows, dict):
        raise ValueError("invalid wave ledger entries")
    return rows


def _aliases(name, arch):
    if name.startswith("?"):
        return msvc_cpp_keys(name)
    if arch == "x86_32" and not name.startswith("cpp:"):
        return (name[1:] if name.startswith("_") else "_" + name,)
    return ()


def load_matched_ledger_sources(
    workspace: Path, proven_tu: ProvenTu, *, matched_dir: Path | None = None,
    ledger_path: Path | None = None, fn_id_map: Mapping[str, str] | None = None,
) -> tuple[list[StitchInput], list[str]]:
    try:
        assert_clean_room_path(workspace)
        rows = _entries(ledger_path or default_ledger(workspace))
    except (ValueError, OSError) as error:
        return [], [str(error)]
    sources = MatchedSources(workspace, matched_dir)
    aliases = defaultdict(set)
    for key in rows:
        for alias in _aliases(key, proven_tu.arch):
            aliases[alias].add(key)
    mapping = fn_id_map or {}
    inputs, reasons, used = [], [], set()
    for fn in proven_tu.ordered_functions:
        key = mapping.get(fn.name, fn.name)
        if key not in rows and fn.name not in mapping:
            candidates = aliases[key] | (set(_aliases(key, proven_tu.arch)) & rows.keys())
            if len(candidates) > 1:
                reasons.append(f"{fn.name}: ambiguous ledger aliases")
                continue
            key = next(iter(candidates), key)
        if key not in rows:
            reasons.append(f"{fn.name}: missing ledger entry {key}")
            continue
        if key in used:
            reasons.append(f"{fn.name}: reused ledger entry {key}")
            continue
        used.add(key)
        row = rows[key]
        outcome = row.get("outcome") if isinstance(row, dict) else None
        if not isinstance(outcome, str) or not outcome.startswith("MATCHED_"):
            reasons.append(f"{key}: outcome {outcome} is not MATCHED_*")
            continue
        try:
            entry = LedgerEntry.from_json(row)
            if not isinstance(entry.matched_source_path, str):
                raise ValueError("unsafe matched source path")
            relative = PureWindowsPath(entry.matched_source_path)
            if relative.anchor or ".." in relative.parts or not relative.parts:
                raise ValueError("unsafe matched source path")
            path = assert_clean_room_path(sources.workspace / entry.matched_source_path).resolve()
            if sources.workspace.resolve() not in path.parents or sources.folder.resolve() not in path.parents:
                raise ValueError("matched source outside workspace or matched directory")
            source = sources.load(entry)
            if source is None:
                reasons.append(f"{key}: missing matched source or source_sha256 mismatch")
                continue
            inputs.append(StitchInput(key, fn.va, source.decode("utf-8-sig")))
        except (ValueError, OSError) as error:
            reasons.append(f"{key}: {error}")
    return inputs, reasons


def stitch_proven_tu(
    proven_tu: ProvenTu, linked_target: LinkedTarget, job: CompileJob, *,
    workspace: Path | None = None, fragments: Sequence[StitchInput] | None = None,
    matched_dir: Path | None = None, ledger_path: Path | None = None,
    fn_id_map: Mapping[str, str] | None = None, policy: SourcePolicy = STRICT,
    headers: Sequence[Path] = (), temp_root: str = DEFAULT_SHORT_ROOT,
    indexed: bool = False, review_lint: bool = False, address_build_tag: str = "",
    allow_pragmas: frozenset[str] = frozenset(), output_path: Path | None = None,
) -> TuStitchReport:
    tu = proven_tu
    if not isinstance(tu, ProvenTu):
        return TuStitchReport("", "", "", False, (), (), (), "", "", reasons=("expected a ProvenTu",))
    report = TuStitchReport(tu.unit_id, tu.provenance, tu.arch, False, (), (), (), "", "")
    if "\n" in address_build_tag or "\r" in address_build_tag:
        return replace(report, reasons=("address build tag must fit on one line",))
    for path in (workspace, output_path, *headers):
        if path is not None:
            assert_clean_room_path(path)
    if fragments is None:
        if workspace is None:
            return replace(report, reasons=("workspace or fragments required",))
        fragments, reasons = load_matched_ledger_sources(
            workspace, tu, matched_dir=matched_dir, ledger_path=ledger_path, fn_id_map=fn_id_map,
        )
        if reasons:
            return replace(report, reasons=tuple(reasons))
    inputs = tuple(fragments)
    if (any(not isinstance(f, StitchInput) or type(f.va) is not int for f in inputs)
            or sorted(f.va for f in inputs) != [f.va for f in tu.ordered_functions]):
        return replace(report, reasons=("expected one fragment per proven function VA",))
    language = "c" if job.source_name.endswith(".c") else "cpp"
    for index, flag in enumerate(job.flags):
        if index and job.flags[index - 1] == "-x":
            flag = "-x" + flag
        if flag in ("/TC", "-TC", "-xc"):
            language = "c"
        elif flag in ("/TP", "-TP", "-xc++"):
            language = "cpp"
    try:
        stitched = assemble_tu_source(inputs, address_build_tag=address_build_tag,
                                      allow_pragmas=allow_pragmas, language=language)
    except StitchConflictError as error:
        return replace(report, reasons=(str(error),))
    source = stitched.text.encode("utf-8")
    report = replace(report, ordered_fn_ids=stitched.ordered_fn_ids, includes=stitched.includes,
                     hoisted_decls=stitched.hoisted_decls, stitched_source=stitched.text,
                     stitched_sha256=hashlib.sha256(source).hexdigest())
    review_lint = review_lint or policy.review_lint
    for text in [*(f.source for f in inputs), stitched.text]:
        data = text.encode("utf-8")
        if why := source_escape(data) or policy_refusal(data, policy):
            return replace(report, reasons=(why,))
        if review_lint and (hits := check_source_lint(text)):
            return replace(report, reasons=(f"review lint: {len(hits)} hits",))
    try:
        check_inputs(job, source, headers)
        with short_temp_dir("stitch", temp_root) as folder:
            unit = load_object(run_compiler(job, source, folder), job.build_id)
        verified = verify_tu_object(tu, linked_target, unit, source=source, job=job,
                                    policy=policy, headers=headers, temp_root=temp_root,
                                    indexed=indexed, review_lint=review_lint)
    except (CompileError, FormatError, OSError, ValueError) as error:
        detail = getattr(error, "output", "") or str(error)
        return replace(report, reasons=(f"{type(error).__name__}: {detail}",))
    if verified.verified and output_path is not None:
        atomic_write_bytes(assert_clean_room_path(output_path), source)
        report = replace(report, output_path=str(output_path))
    return replace(report, stitched_verified=bool(verified.verified), verify_report=verified,
                   reasons=verified.reasons)
