"""Read-only historical BW1 checks and the Stage 4 starter compile-rate gate."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from contextlib import nullcontext
from pathlib import Path

from core.run_scope import plant_run


def add_gate_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("gate", help="replay BW1 PRs or measure starter compilation")
    parser.add_argument("--plant", action="store_true", help="run selected synthetic suites, or all")
    parser.add_argument("--replay", action="store_true", help="lint BW1 commits against their first parent")
    parser.add_argument("--repo", type=Path, help="read-only BW1 checkout (default D:/bw1-decomp)")
    parser.add_argument("--ref", action="append", help="commit to replay, repeatable")
    parser.add_argument("--limit", type=int, help="number of recent PRs (default 3)")
    parser.add_argument("--starter-rate", action="store_true", help="require at least 95 percent to compile")
    parser.add_argument("--starters", type=Path, help="tree of prepared starter.cpp files")
    parser.add_argument("--json", action="store_true")
    return parser


def run_gate(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    from core.onboard.starter_rate import starter_gate
    from matching.multi_ver import CompilerUnavailable
    from projects.base import AdapterError
    from games.bw1.layout import BW1_ROOT as DEFAULT_REPO
    from games.bw1.replay import live_replay, replay_plants

    if not (args.plant or args.replay or args.starter_rate):
        parser.error("give --plant, --replay or --starter-rate")
    if args.repo is not None or args.ref or args.limit is not None:
        if args.plant or not args.replay:
            parser.error("repository options require --replay without --plant")
    if args.ref and args.limit is not None:
        parser.error("choose explicit --ref commits or --limit")
    if args.starters and (args.plant or not args.starter_rate):
        parser.error("--starters requires --starter-rate without --plant")
    all_plants = args.plant and not (args.replay or args.starter_rate)
    reports = {}
    try:
        with plant_run() if args.plant else nullcontext():
            if args.replay or all_plants:
                repo = DEFAULT_REPO if args.repo is None else args.repo
                reports["replay"] = replay_plants() if args.plant else live_replay(
                    repo, args.ref or [], 3 if args.limit is None else args.limit
                )
            if args.starter_rate or all_plants:
                reports["starter-rate"] = starter_gate(args.starters, args.plant)
            if all_plants:
                from matching.x360.switch_plants import switch_plants

                rows, errors = switch_plants()
                survived = [name for _, name, expected, actual in rows if not expected & actual]
                reports["x360-switch"] = {"passed": bool(rows) and not (survived or errors),
                                           "planted": len(rows), "survived": survived, "control_errors": errors}
    except (OSError, ValueError, AdapterError, CompilerUnavailable, subprocess.SubprocessError) as error:
        print(f"gate: {error}", file=sys.stderr)
        return 2
    passed = all(report["passed"] for report in reports.values())
    if args.json:
        print(json.dumps({"passed": passed, "gates": reports}, indent=2))
    else:
        for name, report in reports.items():
            print(f"{name} {'ok' if report['passed'] else 'FAIL'} {json.dumps(report)}")
    return 0 if passed else 1
