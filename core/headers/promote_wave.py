"""Host-side promotion of a wave's header requests, under the snapshot writer lock."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field, replace
from pathlib import Path

from compilers.registry import load_registry
from core.cxx.c_phases import code_readings
from core.cleanroom import assert_clean_room_path
from core.codec import decode_b64, require
from core.filelock import FileLock, atomic_write_bytes, read_json, write_json
from core.headers.access_decode import instruction
from core.headers.compile import flag_defines, redirect
from core.headers.declaration import ChangeRefused
from core.headers.parse import Macro, preprocess
from core.headers.promotion import Caller, PromotionProof
from core.headers.requests import BatchResult, apply_batch_canary, list_requests
from core.headers.snapshot import assert_intact, frozen, load_snapshot, snapshot_root
from core.onboard.headers import current_wave, freeze_headers, header_roots, pch_sources
from core.onboard.onboard import ingest, open_workspace
from core.onboard.prepare import OUTPUT
from core.onboard.prepare_types import Types
from core.wave.check import check_builds
from core.worker.sandbox import run_check
from core.worker.policy import SourcePolicy
from core.wave.orch_attempts import AttemptLedger
from core.wave.orch_matched import MatchedSources
from core.wave.orch_support import read_ledger
from core.wave.project import load_wave
from core.wave.project_headers import include_paths


def _prepared_specs(workspace, wave_id, extras, options):
    """A scoped prepare may leave only unit indexes. Include prior matches in other units."""
    folder = assert_clean_room_path(workspace.root / OUTPUT)
    units = [None] if (folder / "index.json").is_file() else []
    units.extend(read_json(path)["unit"] for path in sorted((folder / "units").glob("*.json")))
    require(bool(units), "no prepared functions, run prepare first")
    specs = {}
    for unit in units:
        _, group, _ = load_wave(workspace.project_path, unit, wave_id, include_dirs=extras, **options)
        specs.update(group)
    return specs


def harvest_callers(root, specs):
    """A missing or modified match invalidates the proof, never omit it silently."""
    entries = read_ledger(root).functions
    matched = MatchedSources(root)
    attempts = AttemptLedger(root)
    for name, entry in entries.items():
        if entry.is_match:
            require(name in specs, f"missing packet for matched caller {name}, prepare the full project")
    records = {}
    for record in attempts._records():
        if record.best_source_sha256 and not record.is_transient:
            records[record.fn_id, record.policy] = record
    best = {}
    for record in records.values():
        spec = specs.get(record.fn_id)
        if spec and (source := attempts._source_of(record, spec.task)):
            if record.fn_id not in best or record.best_ratio > best[record.fn_id][1]:
                best[record.fn_id] = source, record.best_ratio
    for name, spec in specs.items():
        entry = entries.get(name)
        closed = bool(entry and entry.is_match)
        if closed:
            assert_clean_room_path(root / entry.matched_source_path)
            policy = SourcePolicy(entry.allow_asm, entry.allow_tuning, entry.allow_tu_local_inline,
                                  entry.strict_pragmas, entry.review_lint)
            spec = specs[name] = replace(spec, task=replace(spec.task, policy=policy))
            source = matched.load(entry)
            require(bool(source), f"missing or changed matched caller {name}")
            require(bool(spec.builds) and not spec.task.missing_builds,
                    f"incomplete builds for matched caller {name}")
            require(set(entry.closed_builds) <= {b.job.build_id for b in spec.builds},
                    f"missing original target for matched caller {name}")
            ratio = 1.0
        elif name in best:
            source, ratio = best[name]
        else:
            continue
        yield Caller(name, source, tuple(b.job for b in spec.sealed_builds()), ratio, closed)


_UNEVALUATED = re.compile(r"\b(?:sizeof|(?:__builtin_)?offsetof|decltype|alignof|__alignof|noexcept|typeid)\b")


def _evaluated(text):
    """Blank balanced unevaluated operands, including nested casts and calls."""
    parts, start = [], 0
    for match in _UNEVALUATED.finditer(text):
        if match.start() < start:
            continue
        parts.append(text[start:match.start()])
        start = match.end()
        while start < len(text) and text[start].isspace():
            start += 1
        if text[start:start + 1] != "(":
            # Unparenthesized sizeof can consume an entire postfix expression.
            end = text.find(";", start)
            start = len(text) if end == -1 else end
            continue
        depth = 1
        start += 1
        while depth and start < len(text):
            depth += (text[start] == "(") - (text[start] == ")")
            start += 1
    return " 0 ".join([*parts, text[start:]])


def _uses_member(source, owner, member, defines):
    """Require a direct access on a typed receiver in every lexical reading."""
    if member.encode() not in source and b"\\" not in source and b"??/" not in source:
        return False
    target = re.escape(owner)
    declaration = re.compile(rf"\b{target}\b(?:\s*(?:const\b|volatile\b|[*&]))*\s*([A-Za-z_]\w*)")
    access = re.compile(rf"\b(\w+)\s*(?:->|\.)\s*{re.escape(member)}\b")
    for text in code_readings(source):
        if "#" in text:
            macros = {name: Macro(name, None, value) for name, value in defines.items()}
            active = preprocess(text, macros, lambda _: None)
            if member in active.macros or member in macros:
                return False
            text = active.code
        text = _evaluated(text)
        receivers = {m[1] for m in declaration.finditer(text)}
        if re.search(rf"\b{target}\s*::\s*\w+\s*\(", text):
            receivers.add("this")
        for match in access.finditer(text):
            if match[1] not in receivers:
                continue
            prefix = text[:match.start()].rstrip()
            if prefix.endswith((".", "->", "::")) or re.search(r"(?:&|\(\s*void\s*\))[\s(]*$", prefix):
                continue
            break
        else:
            return False
    return bool(source)


@dataclass(frozen=True, kw_only=True)
class WaveProof(PromotionProof):
    """Use the linked-image verifier and sealed context used by the next wave."""
    specs: dict
    defines: dict
    parent: Path
    pending: dict = field(default_factory=dict)
    members: dict = field(default_factory=dict)

    def evidence(self, request, edit, values):
        spec = self.specs.get(request.function)
        if spec is None:
            raise ChangeRefused(f"missing packet for {request.function}")
        for entry in request.evidence:
            va = int(entry.va, 16)
            if not any(b.job.build_id.split("/")[0] == entry.build_id
                       and b.va <= va < b.va + b.size for b in spec.builds):
                raise ChangeRefused(f"evidence outside {request.function} at {entry.build_id}:{entry.va}")
        ref = super().evidence(request, edit, values)
        # edit_header already parsed the proposed declarator, including arrays
        # and function pointers. Never guess the name from the final token.
        self.members[ref] = next(iter(edit.fields))
        return ref

    def _uses(self, source, ref):
        member = self.members.get(ref)
        return bool(member and _uses_member(source, ref[0], member, self.defines))

    def _candidates(self, wanted):
        # Always recheck published sources, even if their function has a pending edit.
        for caller in self.callers:
            if caller.matched:
                refs = {ref for name, ref in wanted if name == caller.function
                        and (name, *ref[:2]) not in self.pending and self._uses(caller.source, ref)}
                yield caller, refs, False
        best = {c.function: c for c in self.callers}
        for name, ref in wanted:
            key = name, *ref[:2]
            if key in self.pending:
                if not self._uses(self.pending[key], ref):
                    raise ChangeRefused(f"invalid member access for {name}")
                spec = self.specs.get(name)
                if not spec:
                    raise ChangeRefused(f"missing packet for {name}")
                jobs = tuple(b.job for b in spec.sealed_builds())
                baseline = best[name].ratio if name in best else 0.0
                yield Caller(name, self.pending[key], jobs, baseline), (ref,), True
        for caller in self.callers:
            if caller.matched:
                continue
            refs = set()
            for name, ref in wanted:
                if (caller.function, *ref[:2]) in self.pending:
                    continue
                if self._uses(caller.source, ref):
                    refs.add(ref)
            if refs:
                yield caller, refs, False

    def _trial(self, caller, trial, snapshot, types, deadline):
        name = caller.function
        spec = self.specs[name]
        left = deadline - time.perf_counter()
        if left <= 0 or not caller.jobs or spec.task.missing_builds:
            raise ChangeRefused("caller proof incomplete")
        context = "".join(f"{line}\n" for line in types.of(name)) or "// no types are known\n"
        builds = []
        for build in replace(spec, lean_context=context).sealed_builds():
            if build.symbol != name:
                raise ChangeRefused("caller does not own the supplied target")
            job = redirect(build.job, {self.parent: trial})
            job = frozen(trial, snapshot, job, job.build_id.split("/")[0])
            job = replace(job, timeout_s=min(job.timeout_s, left))
            builds.append(replace(build, job=job, headers=(trial / "headers",)))
        return run_check(lambda data: check_builds(builds, data, snapshot=trial), caller.source)

    def corroborate(self, trial, wanted, deadline):
        snapshot = load_snapshot(trial)
        types = Types(snapshot.project_folders(trial), self.defines)
        needed, improved = set(wanted), set()
        for caller, refs, pending in self._candidates(wanted):
            name = caller.function
            if not caller.matched and not pending and not any(r in refs for _, r in needed):
                continue
            result = self._trial(caller, trial, snapshot, types, deadline)
            if not result.is_complete:
                raise ChangeRefused("caller proof incomplete")
            if caller.matched and not result.verified:
                raise ChangeRefused(f"matched caller regressed: {name}")
            if pending and not result.verified and (
                not result.compared or result.match_ratio < caller.ratio or result.lint_rejected
            ):
                raise ChangeRefused(f"pending caller failed or regressed: {name}")
            if result.verified:
                needed.difference_update((name, ref) for ref in refs)
            if result.match_ratio > caller.ratio and not result.lint_rejected:
                improved.update((name, ref) for ref in refs)
        for name, ref in sorted(needed):
            if sum(r == ref for _, r in improved) < 2:
                raise ChangeRefused(f"caller proof missing for {name}")
        if time.perf_counter() >= deadline:
            raise ChangeRefused("caller proof timed out")


def _live_changes(workspace, parent, folder, snapshot):
    roots = header_roots(workspace)
    for origin, copy in snapshot.places(folder).items():
        for path in copy.rglob("*"):
            if not path.is_file():
                continue
            before = (parent / path.relative_to(folder)).read_bytes()
            after = path.read_bytes()
            if before == after:
                continue
            live = assert_clean_room_path(origin / path.relative_to(copy)).resolve()
            require(any(live.is_relative_to(root) for root in roots),
                    f"cannot write outside project header_roots: {live}")
            require(live.read_bytes() == before, f"live header differs from parent: {live}")
            yield live, before, after


def write_active_wave(workspace, parent, known, folder, apply_live=False):
    assert_intact(folder, "before publication")
    snapshot = load_snapshot(folder)
    content = dict(known, wave_id=snapshot.wave_id, promoted_from=parent.name,
                   header_count=snapshot.header_count, header_tree_sha256=snapshot.header_tree_sha256,
                   pch=[dict(build_id=e.build_id, compiler_id=e.compiler_profile,
                             sha256=e.pch.sha256, size=e.pch.size) for e in snapshot.pch])
    changes = list(_live_changes(workspace, parent, folder, snapshot)) if apply_live else []
    written = []
    try:
        for live, before, after in changes:
            atomic_write_bytes(live, after)
            written.append((live, before))
        write_json(workspace.output / "headers.json", content)
    except BaseException:
        for live, before in reversed(written):
            atomic_write_bytes(live, before)
        raise


def promote_wave(project, *, wave_id=None, include_dirs=(), apply_live=False, **options):
    workspace = open_workspace(project)
    root = workspace.root
    if not any(not i.request.synthetic_pad for i in list_requests(root, "queued")):
        return BatchResult(None)
    extras = include_paths(workspace, include_dirs)
    if not (workspace.output / "headers.json").exists():
        freeze_headers(workspace, ingest(workspace)[0]["key"], include_dirs=extras)
    with FileLock(snapshot_root(root) / "headers.lock"):
        parent, known = current_wave(workspace)
        require(parent is not None, "no intact active header snapshot")
        require(not wave_id or wave_id == parent.name, "promotion requires the active snapshot")
        extras = list(dict.fromkeys([*map(Path, known.get("shared_include_dirs", ())), *extras]))
        sources, skipped = pch_sources(workspace, header_roots(workspace), load_registry(root),
                                       include_dirs=extras)
        targets = {b.id for b in workspace.project.builds if b.role == "target"}
        missing = targets - {source.compiler.build_id for _, source in sources}
        require(not missing, f"missing header compiler for {sorted(missing)}: {skipped}")
        specs = _prepared_specs(workspace, parent.name, extras, options)
        images: dict[str, list] = {}
        for binary in workspace.binaries:
            if binary.build.id in targets and binary.image:
                images.setdefault(binary.build.id, []).append(binary.image)
        primary = next(b for b in workspace.project.builds if b.id == workspace.project.primary_build)
        pending = {}
        for item in list_requests(root, "staged"):
            req = item.request
            if item.pending_source_b64 is not None and req.byte_offset is not None:
                key = req.function, req.target_type, int(req.byte_offset, 16)
                pending[key] = decode_b64(item.pending_source_b64, req.request_id)
        proof = WaveProof(instruction(images), tuple(harvest_callers(root, specs)),
                          specs=specs, pending=pending, parent=parent,
                          defines=flag_defines(primary.base_cflags))

        def publish(folder):
            write_active_wave(workspace, parent, known, folder, apply_live)

        return apply_batch_canary(root, parent, [s for _, s in sources], proof=proof, publish=publish)
