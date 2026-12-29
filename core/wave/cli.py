"""`dp.py permute` and `dp.py wave`. What they run is imported where it is used, so that `doctor`
can report a missing package.

Exit codes: 0 passed; 1 a gate failed, a worker tampered or no function matched; 2 the input, a
compiler or the local model's server is missing; 4 the host was too busy or short of RAM to say, or failed to check a match.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path

from core.run_scope import plant_run

REPO = Path(__file__).resolve().parents[2]
MIN_SPEEDUP = 6.0
MIN_FIXTURES = 12
MAX_FIXTURE_S = 45.0
LOCAL_PROVIDERS = ("ollama", "lmstudio", "llama-server")  # `core.worker_local.PRESETS`
_BAD_INPUT, _NO_VERDICT = 2, 4


def add_permute_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("permute", help="search source variants for a near miss")
    what = parser.add_mutually_exclusive_group()
    what.add_argument("--plant", action="store_true", help="check that known faults are refused")
    what.add_argument("--bench", action="store_true", help="time batches against single compiles")
    what.add_argument("--fixtures", action="store_true", help="close the near misses with no model")
    parser.add_argument(
        "--batch", type=int, action="append", choices=range(4, 17), metavar="N",
        help="variants in one compiler run, 4 to 16; may be repeated",
    )  # fmt: skip
    parser.add_argument("--variants", type=int, default=160, help="how many to time")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def add_wave_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("wave", help="run a matching wave")
    parser.add_argument("--project", help="the workspace's project.json")
    promote = parser.add_mutually_exclusive_group()
    promote.add_argument("--promote-headers", action="store_true", help="try header requests after matching")
    promote.add_argument("--promote-only", action="store_true", help="try pending requests without matching")
    parser.add_argument("--apply-live", action="store_true", help="also update project headers on promotion")
    parser.add_argument("--skip-calibrate", action="store_true", help="omit live pre-wave control compiles")
    parser.add_argument("--unit", help="only the functions of this unit or file")
    parser.add_argument("--wave", help="compile against this frozen wave of headers")
    parser.add_argument(
        "--allow-asm", action="append", default=[], metavar="FUNCTION",
        help="this function's source may have inline assembler; may be repeated",
    )  # fmt: skip
    parser.add_argument(
        "--allow-tuning-pragmas", action="store_true",
        help="sources may have CodeWarrior's pragmas such as peephole and scheduling",
    )  # fmt: skip
    parser.add_argument(
        "--allow-tu-local-inline", action="store_true",
        help="sources may define helpers that no other file can see and that the compiler inlines",
    )  # fmt: skip
    parser.add_argument(
        "--strict-pragmas", action="store_true",
        help="exclude intrinsic/function/pack/vtordisp/pointers_to_members pragmas in worker sources",
    )  # fmt: skip
    parser.add_argument(
        "--review-lint", action="store_true",
        help="reject byte-exact matches that fail charter review-lint (casts, placeholders, extern, comments)",
    )  # fmt: skip
    parser.add_argument(
        "--include-dir", action="append", default=[], metavar="DIR",
        help="clean-room shared header directory passed to compilers and hashed into verdicts",
    )  # fmt: skip
    parser.add_argument(
        "--symbols-txt", action="append", default=[], metavar="FILE",
        help="clean-room dtk symbols.txt bound into LinkedTarget (placeholder data labels filtered)",
    )  # fmt: skip
    parser.add_argument(
        "--source-token", metavar="PATH",
        help="literal compiler source path token for exact __FILE__ (supports E:\\... under wibo)",
    )  # fmt: skip
    parser.add_argument(
        "--cl-dir", metavar="DIR",
        help="relative staging working directory inside {tmp} for --source-token",
    )  # fmt: skip
    local = parser.add_argument_group("a model on this machine as the worker of Subtier 6C")
    local.add_argument("--local-provider", choices=LOCAL_PROVIDERS, help="the server that runs it")
    local.add_argument("--local-model", metavar="MODEL", help="its name there")
    local.add_argument("--local-url", metavar="URL", help="another loopback address of the server")
    local.add_argument("--worker-tier", choices=("fast", "reasoning"), help="escalate technique_stamp/budget tier")
    parser.add_argument(
        "--enable-mode-c", action="store_true",
        help="opt-in Mode C behavioral fallback for unmatched functions (quarantined from exact matches)",
    )  # fmt: skip
    parser.add_argument("--mode-c-jobs", type=Path, help="JSON map of fn_id to Mode C job specs")
    parser.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def run_permute(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not (args.plant or args.bench or args.fixtures):
        parser.error("give --plant, --bench or --fixtures")
    try:
        _require_msvc()
        if args.plant:
            with plant_run():
                return _show_plants("permute", _matching_plants(), args.json)
        if args.bench:
            return _bench(args.batch or [8], args.variants, args.json)
        return _fixtures(args.json)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"permute: {error}", file=sys.stderr)
        return _BAD_INPUT


def run_wave(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if not (args.plant or args.project):
        parser.error("give --project, or --plant")
    if args.apply_live and not (args.promote_headers or args.promote_only):
        parser.error("--apply-live requires --promote-headers or --promote-only")
    if bool(args.local_provider) != bool(args.local_model) or args.local_url and not args.local_model:
        parser.error("a local model needs --local-provider and --local-model")
    try:
        if args.plant:
            _require_msvc()
            with plant_run():
                rows = [
                    *_sandbox_plants(), *_wave_plants(), *_local_worker_plants(), *_matching_plants(),
                ]  # fmt: skip
            return _show_plants("wave", rows, args.json)
        return _wave(args)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"wave: {error}", file=sys.stderr)
        return _BAD_INPUT


def _require_msvc() -> None:
    from matching.doctor.doctor_fixtures import MSVC_ROOT, has_msvc

    if not has_msvc():
        raise ValueError(f"MSVC 6.4 and 6.5 are not under {MSVC_ROOT}")


# --- planted faults ---------------------------------------------------------------------------


def _row(group: str, planted: int, survived: list, controls: int, refused: list) -> dict:
    return {
        "group": group, "planted": planted, "rejected": planted - len(survived),
        "survived": list(survived), "controls": controls, "refused_controls": list(refused),
    }  # fmt: skip


def _rows(found: dict) -> list[dict]:
    return [
        _row(name, one.planted, one.survived, one.controls, one.refused_controls)
        for name, one in found.items()
    ]


def _matching_plants() -> list[dict]:
    from matching.doctor.phase4_plants import run_phase4_matching_plants

    return _rows(run_phase4_matching_plants())


def _wave_plants() -> list[dict]:
    from core.wave.ledger_plants import run_wave_plants
    from core.stamp import short_temp_dir

    # Twenty minutes in one folder: that of another checkout or run has to be another one.
    with short_temp_dir(f"wave plants:{Path(__file__).resolve()}:{os.getpid()}") as folder:
        return _rows(run_wave_plants(folder))


def _sandbox_plants() -> list[dict]:
    from core.worker.sandbox_plants import run_sandbox_plants

    found = run_sandbox_plants()
    return [
        _row(
            "sandbox", found["planted"], found["survived"], found["correct_answers"],
            found["correct_answers_refused"],
        )
    ]  # fmt: skip


def _local_worker_plants() -> list[dict]:
    from core.worker.local_plants import run_local_worker_plants

    return _rows({"local model": run_local_worker_plants()})


def _show_plants(command: str, rows: list[dict], as_json: bool) -> int:
    survived = [f"{row['group']}: {name}" for row in rows for name in row["survived"]]
    refused = [f"{row['group']}: {name}" for row in rows for name in row["refused_controls"]]
    planted = sum(row["planted"] for row in rows)
    passed = bool(planted) and not survived and not refused
    if as_json:
        print(json.dumps({"passed": passed, "planted": planted, "groups": rows}, indent=2))
        return 0 if passed else 1
    print(f"{'group':<12}{'planted':>8}{'rejected':>9}{'survived':>9}{'controls':>9}{'refused':>8}")
    for row in rows:
        print(
            f"{row['group']:<12}{row['planted']:>8}{row['rejected']:>9}"
            f"{len(row['survived']):>9}{row['controls']:>9}{len(row['refused_controls']):>8}"
        )
    for name in survived:
        print(f"SURVIVED {name}")
    for name in refused:
        print(f"REFUSED valid control: {name}")
    print(
        f"{command} --plant {'ok' if passed else 'FAIL'}: {planted - len(survived)} of {planted} "
        f"faults rejected, {len(refused)} valid controls refused"
    )
    return 0 if passed else 1


# --- speed and fixtures -----------------------------------------------------------------------


def _bench(batches: list[int], variants: int, as_json: bool) -> int:
    import psutil

    from matching.bench_5ver import SATURATED_PCT
    from matching.doctor.doctor_fixtures import SPEED_CASES, measure

    if variants < 16:
        raise ValueError("--variants must be 16 or more")
    load = psutil.cpu_percent(interval=2.0)
    rows = []
    for batch in batches:
        for size in SPEED_CASES:
            speed = measure(size, batch, variants)
            rows.append({"function": size, **asdict(speed), "speedup": speed.speedup})
    is_same = all(row["parity"] == row["variants"] for row in rows)
    is_fast = all(row["speedup"] >= MIN_SPEEDUP for row in rows)
    passed = False if not is_same else True if is_fast else None if load > SATURATED_PCT else False
    if as_json:
        print(json.dumps({"passed": passed, "host_cpu_pct": load, "rows": rows}, indent=2))
    else:
        for row in rows:
            print(
                f"{row['function']:6} --batch {row['batch_size']:2}: {row['batch_per_s']:6.0f}/s "
                f"against {row['single_per_s']:4.0f}/s alone, {row['speedup']:4.1f}x; the same "
                f"verdict for {row['parity']} of {row['variants']}, {row['matches']} match"
            )
        word = {True: "PASS", False: "FAIL", None: "NO VERDICT: the host is too busy"}[passed]
        print(
            f"permute --bench {word} (>= {MIN_SPEEDUP:g}x and full parity; median of 3 rounds; "
            f"CPU {load:.0f}%)"
        )
    return _NO_VERDICT if passed is None else 0 if passed else 1


def _fixtures(as_json: bool) -> int:
    from matching.doctor.doctor_fixtures import NEAR_MISSES, close, close_by_proposals, table

    window, _ = close_by_proposals()
    results = [*map(close, NEAR_MISSES), window]
    wrong = [
        one.name
        for one in results
        if not one.verified or one.start_verified or one.llm_tokens or one.seconds >= MAX_FIXTURE_S
    ]
    passed = len(results) >= MIN_FIXTURES and not wrong
    if as_json:
        rows = [asdict(one) for one in results]
        print(json.dumps({"passed": passed, "failed": wrong, "fixtures": rows}, indent=2))
    else:
        print(table(results))
        print(
            f"permute --fixtures {'ok' if passed else 'FAIL'}: "
            f"{len(results) - len(wrong)} of {len(results)} closed with 0 tokens"
        )
    return 0 if passed else 1


# --- a wave -----------------------------------------------------------------------------------


def _local_worker(args: argparse.Namespace):
    """The worker that the flags ask for, or None. ValueError if its server does not answer, since
    a wave would only find out after its first function."""
    if not args.local_provider:
        return None
    from core.worker.local import LocalModelConfig, make_local_worker, probe_local_server

    address = {"base_url": args.local_url} if args.local_url else {}
    config = LocalModelConfig.preset(args.local_provider, args.local_model, **address)
    status = probe_local_server(config)
    if not status.reachable:
        raise ValueError(f"{args.local_provider} does not answer: {status.error}")
    if status.models and args.local_model not in status.models:
        raise ValueError(f"{args.local_provider} does not list model {args.local_model!r}")
    for warning in status.warnings:
        print(f"warning: {warning}", file=sys.stderr)
    return make_local_worker(config)


def _wave(args: argparse.Namespace) -> int:
    from core.config import load_config
    from core.wave.orch import Orchestrator
    from core.wave.orch_matched import RetryLater
    from core.wave.orch_types import OrchSettings
    from core.wave.project import load_wave, wave_hooks

    options = dict(
        allow_asm=args.allow_asm,
        allow_tuning=args.allow_tuning_pragmas, allow_tu_local_inline=args.allow_tu_local_inline,
        strict_pragmas=args.strict_pragmas, review_lint=args.review_lint,
        include_dirs=args.include_dir, symbols_txt=args.symbols_txt,
        source_token=args.source_token, cl_dir=args.cl_dir,
    )  # fmt: skip

    def promote():
        from core.headers.promote_wave import promote_wave

        result = promote_wave(args.project, wave_id=args.wave, apply_live=args.apply_live, **options)
        data = asdict(result)
        data["snapshot"] = result.snapshot.name if result.snapshot else None
        if not args.json:
            print(f"headers: {data['snapshot'] or 'unchanged'}, {len(result.applied)} applied, "
                  f"{len(result.rejected or {})} rejected, {len(result.staged or {})} staged")
        return data

    if args.promote_only:
        data = promote()
        if args.json:
            print(json.dumps(data, indent=2))
        return int(bool(data["rejected"] or data["conflicts"]))
    worker = _local_worker(args)
    config = load_config(REPO / "config.json")
    root, specs, warnings = load_wave(args.project, args.unit, args.wave, **options)
    metrics = {}
    hooks = wave_hooks(specs, temp_root=config.short_tmp_root, worker=worker, metrics=metrics)
    if args.enable_mode_c:
        from dataclasses import replace
        from modes.mode_c.wave_bridge import load_mode_c_hook

        hooks = replace(hooks, mode_c=load_mode_c_hook(root, args.mode_c_jobs))
    profile = getattr(specs, "profile", None)
    settings = profile.settings if profile else OrchSettings.from_config(config)
    orchestrator = Orchestrator(hooks, root, settings)
    tasks = [spec.task for spec in specs.values()]
    if worker or args.worker_tier:
        from dataclasses import replace
        from core.wave.profile import escalate_task

        if worker:
            tasks = [replace(t, technique_stamp=f"{t.technique_stamp}/{args.local_provider}/{args.local_model}") for t in tasks]
        if args.worker_tier:
            model_name = args.local_model or ""
            tasks = [escalate_task(t, tier=args.worker_tier, model=model_name, base_limits=settings.limits) for t in tasks]
    try:
        report = orchestrator.run_wave(tasks, skip_calibrate=args.skip_calibrate)
    except RetryLater as error:
        print(f"wave: {error}", file=sys.stderr)
        return _NO_VERDICT
    entries = {name: report.entries[name].to_json() for name in report.order if name in report.entries}
    matched = sum(e.outcome.startswith("MATCHED") for e in report.entries.values())
    mode_c_accepted = sum(e.outcome == "MODE_C_ACCEPTED" for e in report.entries.values())
    tampered = any(e.outcome == "TAMPER" for e in report.entries.values())
    promotion = promote() if args.promote_headers and not tampered and not report.stopped else None
    if args.json:
        print(json.dumps({
            **({"promotion": promotion} if promotion else {}),
            "functions": entries, "order": report.order, "stopped": report.stopped,
            "reused": report.reused, "profile": profile.metadata() if profile else None,
            "matched": matched, "mode_c_accepted": mode_c_accepted, "warnings": warnings, "metrics": metrics,
        }, indent=2))  # fmt: skip
    else:
        for name, entry in report.entries.items():
            missing = f"  {entry.padding_count} declarations missing" if entry.padding_count else ""
            again = "  from an earlier wave" if name in report.reused else ""
            print(
                f"{entry.outcome:14} {entry.match_ratio:7.2%} {entry.output_tokens:6} tokens  "
                f"{name}{again}{missing}{f'  ({entry.reason})' if entry.reason else ''}"
            )
        for warning in warnings:
            print(f"warning: {warning}")
        print(
            f"wave: {matched} of {len(report.order)} matched"
            + (f"; stopped by {report.stopped}" if report.stopped else "")
        )
    if tampered:
        return 1
    is_open = any(e.outcome == "RETRY" for e in report.entries.values())
    if report.stopped or is_open:
        return _NO_VERDICT
    return int(bool(report.order) and matched == 0 and not (promotion and promotion["applied"]))
