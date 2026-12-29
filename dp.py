"""DecompilePipeline command line."""
from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import re
import sys
from pathlib import Path
from typing import Callable, Iterator

from capture.cli import add_capture_commands, run_capture
from core.audit import add_audit_command, run_audit
from core.campaign.cli import add_campaign_command, run_campaign
from core.config import load_config
from core.gate import add_gate_command, run_gate
from core.run_scope import plant_run
from core.serve import add_serve_command, run_serve
from core.stamp import short_temp_dir
from core.tu.cli import add_stitch_command, run_stitch
from core.wave.cli import add_permute_command, add_wave_command, run_permute, run_wave
from games.bw1.cli import add_bw1_commands, run_bw1
from projects.m68k.cli import add_m68k_commands, run_m68k
from projects.sh2.cli import add_sh2_commands, run_sh2
from projects.ps2.cli import add_ps2_commands, run_ps2
from projects.x360.cli import add_x360_commands, run_x360

REPO = Path(__file__).resolve().parent
MIN_PYTHON = (3, 12)
SKIPPED_DIRS = {".git", ".venv", ".work", "External", "__pycache__"}
STUBS: dict[str, str] = {}  # {command: summary} of what is announced and does nothing yet
EXIT_NOT_IMPLEMENTED = 3
EXIT_BAD_INPUT = 2
EXIT_NO_VERDICT = 4


def python_files(root: Path = REPO) -> Iterator[Path]:
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(set(dirs) - SKIPPED_DIRS)
        yield from (Path(folder, name) for name in sorted(files) if name.endswith(".py"))


def check_sizes(root: Path = REPO) -> tuple[bool, str]:
    """Check every .py file against the line cap; returns (passed, report)."""
    limit = load_config(REPO / "config.json").max_file_lines
    counts = {
        path.relative_to(root).as_posix(): len(path.read_bytes().splitlines())
        for path in python_files(root)
    }
    if not counts:
        return False, f"no .py files found under {root}"
    over = [f"OVER {name}: {count} lines" for name, count in counts.items() if count > limit]
    largest = max(counts, key=counts.__getitem__)
    summary = (
        f"{len(counts)} files, largest {largest} at {counts[largest]} lines, "
        f"limit {limit}, {len(over)} over"
    )
    return not over, "\n".join([*over, summary])


def read_requirements(path: Path = REPO / "requirements.txt") -> dict[str, str]:
    """Exact pins as {normalised name: version}; anything other than `name==version` is an error."""
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.partition("#")[0].strip()
        if not line:
            continue
        match = re.fullmatch(r"([A-Za-z0-9._-]+)==([A-Za-z0-9.+!_-]+)", line)
        if not match:
            raise ValueError(f"{path.name}: {line!r} is not an exact `name==version` pin")
        pins[normalise_package(match[1])] = match[2]
    return pins


def normalise_package(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _check_python() -> tuple[bool, str]:
    needed = ".".join(map(str, MIN_PYTHON))
    return sys.version_info >= MIN_PYTHON, f"{sys.version.split()[0]} (needs >= {needed})"


def _check_config() -> tuple[bool, str]:
    load_config(REPO / "config.json")
    return True, "config.json is valid"


def _check_short_temp() -> tuple[bool, str]:
    root = load_config(REPO / "config.json").short_tmp_root
    with short_temp_dir(f"doctor-{os.getpid()}", root) as folder:
        probe = folder / "probe"
        probe.write_bytes(b"ok")
        return probe.read_bytes() == b"ok", f"{folder} is writable"


def _check_requirements() -> tuple[bool, str]:
    problems = []
    pins = read_requirements()
    for name, wanted in pins.items():
        try:
            found = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            found = "nothing"
        if found != wanted:
            problems.append(f"{name}: need {wanted}, found {found}")
    return not problems, "; ".join(problems) or f"{len(pins)} pinned, all installed"


DOCTOR_CHECKS: dict[str, Callable[[], tuple[bool, str]]] = {
    "python": _check_python,
    "config": _check_config,
    "short temp": _check_short_temp,
    "requirements": _check_requirements,
    "sizes": check_sizes,
}


def run_doctor() -> int:
    failures = 0
    for name, check in DOCTOR_CHECKS.items():
        try:
            passed, detail = check()
        except (OSError, ValueError) as error:
            passed, detail = False, str(error)
        failures += not passed
        print(f"{'ok  ' if passed else 'FAIL'} {name}: {detail}")
    return 1 if failures else 0


def run_sizes() -> int:
    try:
        passed, report = check_sizes()
    except (OSError, ValueError) as error:
        passed, report = False, str(error)
    print(f"sizes {'ok' if passed else 'FAIL'}: {report}")
    return 0 if passed else 1


# The verifier is imported where it is used, so that `doctor` can report a missing package.


def run_plants(as_json: bool) -> int:
    from matching.plants import run_planted_self_test

    result = run_planted_self_test()
    if as_json:
        print(json.dumps(result, indent=2))
        return 0 if result["passed"] else 1
    print(f"{'gate':<5}{'arch':<11}{'planted':>8}{'rejected':>9}{'survived':>9}  fault")
    for row in result["gates"]:
        survived = row["planted"] - row["rejected"]
        counts = f"{row['planted']:>8}{row['rejected']:>9}{survived:>9}"
        print(f"{row['gate']:<5}{row['arch']:<11}{counts}  {row['fault']}")
    for name in result["survived"]:
        print(f"SURVIVED {name}")
    for name in result["correct_answers_refused"]:
        print(f"REFUSED correct answer: {name}")
    if not result["codewarriors"]:
        print("no mwcceppc.exe is installed, so none of its jump tables were planted")
    print(
        f"verify --plant {'ok' if result['passed'] else 'FAIL'}: "
        f"{result['rejected']} of {result['planted']} faults rejected, "
        f"{len(result['correct_answers_refused'])} of {result['correct_answers']} "
        "correct answers refused"
    )
    return 0 if result["passed"] else 1


def run_bench(rounds: int | None, as_json: bool) -> int:
    """Exit code 0 if the limits are met, 1 if not, 4 when the machine is too busy to tell."""
    from matching import bench_5ver

    try:
        result = bench_5ver.run_bench(rounds or bench_5ver.MIN_ROUNDS)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"bench-5ver: {error}", file=sys.stderr)
        return EXIT_BAD_INPUT
    print(json.dumps(result, indent=2) if as_json else bench_5ver.report_text(result))
    if result["passed"] is None:
        return EXIT_NO_VERDICT
    return 0 if result["passed"] else 1


def run_verify(args: argparse.Namespace) -> int:
    """Exit code 0 for a match, 1 for a mismatch, 2 when the files cannot be compared."""
    from arch import ArchError
    from matching.fast_verify import verify_object_against_target
    from matching.verify_inputs import load_inputs

    try:
        given = load_inputs(
            args.target, args.compiled, args.target_symbol or args.symbol, symbols=args.symbols,
            project=args.project, build=args.build, va=args.va, size=args.size,
        )  # fmt: skip
        report = verify_object_against_target(
            given.target,
            given.compiled,
            args.symbol,
            target_symbol=args.target_symbol,
            va=args.va,
            size=given.size,
            known_symbols=given.known,
        )
    except (OSError, ValueError, ArchError) as error:
        print(f"verify: {error}", file=sys.stderr)
        return EXIT_BAD_INPUT
    if args.json:
        print(json.dumps(report.to_json(), indent=2))
        return 0 if report.verified else 1
    relocs = "exact" if report.exact_relocs else f"{len(report.reloc_mismatches)} differ"
    print(
        f"{'MATCH' if report.verified else 'MISMATCH'} {report.symbol_id}: "
        f"{report.match_ratio:.2%}, {report.elapsed_ms:.2f} ms\n"
        f"  size {report.compiled_size} (target {report.target_size}), "
        f"bytes {'exact' if report.exact_bytes else 'differ'}, relocations {relocs}, "
        f"frame delta {report.frame_delta:+#x}"
    )
    if report.saved_reg_diff:
        print(f"  saved registers: {', '.join(report.saved_reg_diff)}")
    for message in report.reloc_mismatches:
        print(f"  reloc {message}")
    for line in report.diff_lines:
        print(line)
    return 0 if report.verified else 1


def add_verify_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("verify", help="compare a compiled function with its target")
    number = {"type": lambda text: int(text, 0), "metavar": "N"}
    parser.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    parser.add_argument(
        "--bench-5ver", action="store_true", help="time a real compile for five builds"
    )
    parser.add_argument("--rounds", help="how many rounds to time, 9 or more", **number)
    parser.add_argument("--target", help="object file or linked program holding the target")
    parser.add_argument("--compiled", help="object file holding the compiled function")
    parser.add_argument("--symbol", help="the function's name in the compiled object")
    parser.add_argument("--target-symbol", help="its name in the target, if that differs")
    parser.add_argument("--va", help="its address, for a linked target without symbols", **number)
    parser.add_argument("--size", help="its size there in bytes", **number)
    parser.add_argument("--symbols", help="names, addresses and sizes: a map, a symbols.txt or a symbols.json")
    parser.add_argument("--project", help="project.json that names the linked program and its symbols")
    parser.add_argument("--build", help="which build of --project, or of a symbols.json")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def add_onboard_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("onboard", help="recover compilers and symbols for a workspace")
    parser.add_argument("--project", help="the workspace's project.json")
    parser.add_argument(
        "--until", choices=("ingest", "symbols", "headers"), default="symbols",
        help="the last stage to run",
    )  # fmt: skip
    parser.add_argument("--cold-headers", action="store_true", help="seed conservative x86 cold headers")
    parser.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def run_onboard(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    if args.plant:
        from core.onboard.gates import run_gates

        return run_gates(args.json)
    if not args.project:
        parser.error("give --project, or --plant")
    from core.onboard.onboard import run_onboard as onboard

    return onboard(args.project, args.until, args.json, cold_headers=args.cold_headers)


def add_prepare_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("prepare", help="cluster twins and write starters and dossiers")
    parser.add_argument("--project", help="the workspace's project.json")
    parser.add_argument("--unit", help="only the functions of this unit or class")
    parser.add_argument("--include-dir", action="append", default=[], metavar="DIR")
    parser.add_argument("--wave", help="take the types from this frozen wave")
    parser.add_argument("--runtime-evidence", help="primary PE observer JSON for ordering and dossiers")
    parser.add_argument("--limit", type=int, help="take up to N open functions in map order")
    parser.add_argument("--min-size", type=int, default=1, help="minimum bytes with --limit")
    parser.add_argument("--max-size", type=int, default=2**32, help="maximum bytes with --limit")
    parser.add_argument("--no-ghidra", action="store_true", help="draft with Zword alone")
    parser.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    return parser


def run_prepare(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """Exit code 0 when the packets are written, 2 for unusable input, 4 on a host that stays
    above the RAM brake."""
    if args.plant:
        from core.onboard.prepare_gates import run_gates

        return run_gates(args.json)
    if not args.project:
        parser.error("give --project, or --plant")
    from core.onboard.prepare import run_prepare as prepare

    if args.limit is None and (args.min_size != 1 or args.max_size != 2**32):
        parser.error("give --limit with size bounds")
    bounds = None if args.limit is None else (args.limit, args.min_size, args.max_size)
    return prepare(args.project, args.unit, args.wave, args.json, ghidra=not args.no_ghidra,
                   runtime_evidence=args.runtime_evidence, bounds=bounds, include_dirs=args.include_dir)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="dp.py", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("sizes", help="check the per-file line cap")
    commands.add_parser("doctor", help="check this machine can run the pipeline")
    gate = add_gate_command(commands)
    verify = add_verify_command(commands)
    onboard = add_onboard_command(commands)
    prepare = add_prepare_command(commands)
    mapping = commands.add_parser("map-functions", help="rank named functions of the primary PE or PS2 build")
    mapping.add_argument("--plant", action="store_true", help="inject indexed input and ranking faults")
    mapping.add_argument("--project", help="the workspace's project.json")
    mapping.add_argument("--runtime-evidence", help="build-bound observer JSON")
    permute = add_permute_command(commands)
    wave = add_wave_command(commands)
    stitch = add_stitch_command(commands)
    campaign = add_campaign_command(commands)
    audit = add_audit_command(commands)
    serve = add_serve_command(commands)
    sh2 = add_sh2_commands(commands)
    m68k = add_m68k_commands(commands)
    x360 = add_x360_commands(commands)
    ps2 = add_ps2_commands(commands)
    bw1 = add_bw1_commands(commands)
    capture = add_capture_commands(commands)
    mode_c = commands.add_parser("mode-c", help="run 96-vector Mode C behavioral oracle")
    mode_c_group = mode_c.add_mutually_exclusive_group(required=True)
    mode_c_group.add_argument("--plant", action="store_true")
    mode_c_group.add_argument("--job", type=Path)
    mode_c.add_argument("--config", type=Path, help="trusted local compiler registry")
    mode_c.add_argument("--output", type=Path, help="write Mode C JSON")
    for name, summary in STUBS.items():
        commands.add_parser(name, help=f"{summary} (not implemented yet)")

    args, extra = parser.parse_known_args(argv)
    if args.command in STUBS:
        print(f"dp.py {args.command}: not implemented yet; see docs/PHASE_GATES.md", file=sys.stderr)
        return EXIT_NOT_IMPLEMENTED
    if extra:
        parser.error(f"unrecognized arguments: {' '.join(extra)}")
    if args.command == "gate":
        return run_gate(args, gate)
    if args.command == "onboard":
        return run_onboard(args, onboard)
    if args.command == "prepare":
        return run_prepare(args, prepare)
    if args.command == "map-functions":
        from core.onboard.function_mapping import run_map_functions

        if args.plant:
            from core.onboard.indexed_plants import run_plants as run_indexed_plants
            from core.onboard.gates import print_gates
            with plant_run():
                return print_gates({"indexed inputs": run_indexed_plants()}, "map-functions --plant")
        if not args.project:
            mapping.error("give --project or --plant")
        return run_map_functions(args.project, args.runtime_evidence)
    for names, handler in (
        (("permute",), lambda: run_permute(args, permute)), (("wave",), lambda: run_wave(args, wave)),
        (("stitch",), lambda: run_stitch(args, stitch)), (("campaign",), lambda: run_campaign(args, campaign)),
        (("audit",), lambda: run_audit(args, audit)), (("serve",), lambda: run_serve(args, serve)),
        (m68k, lambda: run_m68k(args, m68k)), (sh2, lambda: run_sh2(args, sh2)),
        (x360, lambda: run_x360(args, x360)), (ps2, lambda: run_ps2(args, ps2)),
        (bw1, lambda: run_bw1(args)), (capture, lambda: run_capture(args)),
    ):
        if args.command in names:
            return handler()
    if args.command == "mode-c":
        from modes.mode_c.cli import run_mode_c

        return run_mode_c(args, mode_c)
    if args.command == "verify":
        if args.plant:
            with plant_run():
                return run_plants(args.json)
        if args.bench_5ver:
            return run_bench(args.rounds, args.json)
        if not ((args.target or args.project) and args.compiled and args.symbol):
            verify.error("give --target or --project, --compiled and --symbol, or --plant or --bench-5ver")
        return run_verify(args)
    return run_sizes() if args.command == "sizes" else run_doctor()


if __name__ == "__main__":
    sys.exit(main())
