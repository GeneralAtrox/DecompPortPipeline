"""Command registration and the workspace-backed campaign adapter."""
from __future__ import annotations

import json
import os
import sys
from contextlib import redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path

from core.wave.worker_cli import add_worker_args, build_worker, validate_worker_args, worker_stamp_suffix


def add_campaign_command(commands):
    parser = commands.add_parser("campaign", help="run bounded waves for a proven TU")
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--plant", action="store_true")
    for name in ("proven-tu", "dtk-splits", "map", "pdb", "sh-manifest"):
        sources.add_argument("--" + name, type=Path)
    for name in ("project", "workspace", "dtk-symbols", "output"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--arch")
    parser.add_argument("--image-base", type=lambda s: int(s, 0))
    parser.add_argument("--unit")
    parser.add_argument("--max-waves", type=int, default=4)
    parser.add_argument("--max-tu-repairs", type=int, default=2)
    parser.add_argument("--address-build-tag", default="")
    parser.add_argument("--ram-brake-pct", type=int, default=85)
    for name in ("include-dir", "symbols-txt", "allow-asm"):
        parser.add_argument("--" + name, action="append", default=[], type=str if name == "allow-asm" else Path)
    for name in ("escalate-reasoning", "no-auto-stitch", "strict-pragmas", "review-lint",
                 "allow-tu-local-inline", "no-synthesize-data", "json"):
        parser.add_argument("--" + name, action="store_true")
    add_worker_args(parser)
    return parser


def _bind(tu, specs):
    """Select one program covering all proven addresses, preserving primary-first order."""
    by_program = {}
    addresses = {f.va for f in tu.functions}
    for spec in specs.values():
        for index, build in enumerate(spec.builds):
            if build.va in addresses and build.job.target.arch == tu.arch:
                group = by_program.setdefault(build.program.key, {})
                group.setdefault(build.va, []).append((spec, index))
    for group in by_program.values():
        if group.keys() == addresses and all(len(v) == 1 for v in group.values()):
            return [group[f.va][0] for f in tu.ordered_functions]
    raise ValueError("no unambiguous prepared build covers this TU")


def _prefer_scoped_index(prepared, unit):
    """Break equal timestamps for both the initial check and load_wave's own newest-first read."""
    from core.cleanroom import assert_clean_room_path
    from core.onboard.prepare_inputs import unit_manifest

    if not unit:
        return
    scoped = assert_clean_room_path(unit_manifest(prepared, unit))
    full = assert_clean_room_path(prepared / "index.json")
    if scoped.is_file() and full.is_file():
        stamp = scoped.stat()
        if stamp.st_mtime_ns == full.stat().st_mtime_ns:
            os.utime(scoped, ns=(stamp.st_atime_ns, stamp.st_mtime_ns + 1_000_000))
            if scoped.stat().st_mtime_ns <= full.stat().st_mtime_ns:
                raise ValueError("cannot disambiguate prepared unit and full index")


def project_hooks(project, workspace, tu, cfg, worker=None):
    from core.cleanroom import assert_clean_room_path
    from core.headers.promote_wave import promote_wave
    from core.headers.requests import list_requests
    from core.schema import project_path
    from core.onboard.prepare import OUTPUT, run_prepare
    from core.wave.orch import Orchestrator
    from core.wave.project import _indexes, load_wave, wave_hooks
    from core.worker.policy import SourcePolicy
    from .driver import CampaignHooks, WaveInputs

    project = assert_clean_room_path(project_path(project))
    root = project.parent
    if workspace and assert_clean_room_path(workspace).resolve() != root.resolve():
        raise ValueError("workspace must be the project root containing the wave ledger")
    options = dict(include_dirs=cfg.include_dirs, symbols_txt=cfg.symbols_txt, allow_asm=cfg.allow_asm,
                   allow_tu_local_inline=cfg.allow_tu_local_inline, strict_pragmas=cfg.strict_pragmas,
                   review_lint=cfg.review_lint)

    def packets(active):
        # Preserve prepared starters on entry. A promotion always regenerates this unit.
        if active is None:
            prepared = assert_clean_room_path(root / OUTPUT)
            _prefer_scoped_index(prepared, tu.unit_id)
            index = next(_indexes(prepared, tu.unit_id), None)
            if index:
                try:
                    loaded = load_wave(project, tu.unit_id, **options)
                except ValueError:
                    pass  # stale ingest or SDK, prepare against current inputs
                else:
                    snapshot = next(iter(loaded[1].values())).snapshot
                    if index.get("wave_id") == (snapshot.name if snapshot else None):
                        return loaded
        with redirect_stdout(StringIO()):
            code = run_prepare(str(project), tu.unit_id, active, False, ghidra=False,
                               include_dirs=cfg.include_dirs)
        if code:
            raise ValueError(f"prepare failed for {tu.unit_id} (exit {code})")
        _prefer_scoped_index(assert_clean_room_path(root / OUTPUT), tu.unit_id)
        return load_wave(project, tu.unit_id, active, **options)

    def prepare(active, brake):
        _, specs, warnings = packets(active)
        try:
            selected = _bind(tu, specs)
        except ValueError as error:
            raise ValueError(" ".join([str(error), *warnings[:3]])) from error
        tasks = tuple(spec.task for spec, _ in selected)
        if worker and cfg.worker_stamp:
            tasks = tuple(replace(t, technique_stamp=f"{t.technique_stamp}/{cfg.worker_stamp}") for t in tasks)
        settings = specs.profile.settings
        orch = Orchestrator(
            wave_hooks(specs, worker=worker, trajectory_log=cfg.trajectory_log, workspace=root),
            root, settings, ram_brake=brake,
        )
        builds = [spec.sealed_builds()[i] for spec, i in selected]
        first = builds[0]
        job = first.job
        policy = SourcePolicy(
            allow_asm=all(t.policy.allow_asm for t in tasks),
            allow_tu_local_inline=all(t.policy.allow_tu_local_inline for t in tasks),
            strict_pragmas=any(t.policy.strict_pragmas for t in tasks),
            review_lint=any(t.policy.review_lint for t in tasks),
        )

        def confirm():
            for build in builds[1:]:
                if (job.toolchain.stamp != build.job.toolchain.stamp or job.flags != build.job.flags
                        or job.sealed_files != build.job.sealed_files):
                    raise ValueError("inconsistent TU compiler, flags or sealed context")
            for spec, _ in selected:
                spec.assert_headers()

        snapshot = selected[0][0].snapshot
        return WaveInputs(tasks, orch, snapshot.name if snapshot else "", first.program.target(),
                          job, first.headers, first.program.indexed, policy, confirm,
                          Path(settings.matched_dir) if settings.matched_dir else None)

    def promote(active):
        if any(not row.request.synthetic_pad for row in list_requests(root, "queued")):
            batch = promote_wave(project, wave_id=active or None, **options)
            return batch.snapshot.name if batch.snapshot else None

    return root, CampaignHooks(prepare, promote)


def run_campaign(args, parser):
    try:
        if args.plant:
            from core.run_scope import plant_run
            from core.wave.cli import _rows, _show_plants
            from core.worker.patch_trajectories_plants import run_patch_trajectory_plants
            from .campaign_plants import run_campaign_plants

            patch_report = run_patch_trajectory_plants()
            with plant_run():
                report = run_campaign_plants()
            return _show_plants("campaign", _rows({"campaign": report, "patch/traj": patch_report}), args.json)
        from core.tu.cli import _unit
        from .driver import CampaignConfig, run_tu_campaign

        validate_worker_args(args, parser)
        project = args.project or (args.workspace and args.workspace / "project.json")
        if not project:
            raise ValueError("provide --project or --workspace")
        worker = build_worker(args)
        cfg = CampaignConfig(
            max_waves=args.max_waves, max_tu_repairs=args.max_tu_repairs,
            escalate_reasoning=args.escalate_reasoning, auto_stitch=not args.no_auto_stitch,
            synthesize_data=not args.no_synthesize_data, review_lint=args.review_lint,
            strict_pragmas=args.strict_pragmas, address_build_tag=args.address_build_tag,
            allow_asm=tuple(args.allow_asm), allow_tu_local_inline=args.allow_tu_local_inline,
            include_dirs=tuple(args.include_dir), symbols_txt=tuple(args.symbols_txt),
            ram_brake_pct=args.ram_brake_pct, trajectory_log=args.trajectory_log,
            worker_stamp=worker_stamp_suffix(args),
        )
        report = run_tu_campaign(_unit(args), workspace=args.workspace, project=project, config=cfg,
                                 output_path=args.output, worker=worker)
        if args.json:
            print(json.dumps(report.to_json(), indent=2))
        else:
            print(f"{report.stopped_reason} after {len(report.waves)} waves, "
                  f"{report.tu_repairs_attempted} repairs", *report.reasons, sep="\n")
        if report.stopped_reason == "refused":
            return 2
        return 0 if report.stitched_verified or report.stopped_reason == "matched" else 1
    except (KeyError, OSError, ValueError, RuntimeError) as error:
        print(f"campaign: {error}", file=sys.stderr)
        return 2
