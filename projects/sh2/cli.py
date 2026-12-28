"""`dp.py sh2-probe` and `dp.py sh2-verify`. What they run is imported where it is used, so that
`doctor` can report a missing package.

Exit codes: 0 done and passed; 1 a mismatch, a broken rule or a fault that was accepted; 2 the input
or the compiler is missing; 4 everything matches, but some functions are only stand-ins.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from core.run_scope import plant_run

_BAD_INPUT, _NOT_WHOLE = 2, 4
_SHOWN = 20


def add_sh2_commands(
    commands: argparse._SubParsersAction,
) -> dict[str, argparse.ArgumentParser]:
    probe = commands.add_parser("sh2-probe", help="find the compiler of a SuperH console game")
    probe.add_argument("--image", help="the program as it is in memory, without any header")
    probe.add_argument("--arch", choices=("sh2_be", "sh4_le"), help="default sh2_be, use sh4_le for Dreamcast")
    probe.add_argument("--profile", choices=("saturn", "dreamcast"), help="select the matching CPU and byte order")
    probe.add_argument("--base", metavar="ADDRESS", help="its address in hexadecimal")
    probe.add_argument("--gaps", default="", metavar="A-B,...", help="ranges that are only filled")
    probe.add_argument("--functions", help="a list with the address of a function on each line")
    probe.add_argument("--library", help="such a list of functions of the console maker's libraries")
    probe.add_argument("--anchors", help="JSON file with known functions, to try every compiler on")
    probe.add_argument("--workers", type=int, default=8, help="compiles at the same time")
    probe.add_argument("--out", help="folder for COMPILER_PROBE.md and compiler_probe.json")
    probe.add_argument("--plant", action="store_true", help="check that a wrong CPU is rejected")
    probe.add_argument("--json", action="store_true", help="print the result as JSON")
    verify = commands.add_parser("sh2-verify", help="compare SuperH source files with their game")
    verify.add_argument("--manifest", help="the manifest.json of the game's workspace")
    verify.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    verify.add_argument("--json", action="store_true", help="print the result as JSON")
    return {"sh2-probe": probe, "sh2-verify": verify}


def run_sh2(args: argparse.Namespace, parsers: dict[str, argparse.ArgumentParser]) -> int:
    parser = parsers[args.command]
    if args.command == "sh2-verify":
        if bool(args.plant) == bool(args.manifest):
            parser.error("give either --manifest or --plant")
    else:
        if args.plant == bool(args.image and args.base) or args.plant and (args.image or args.base):
            parser.error("give --image and --base, or --plant alone")
    from matching.multi_ver import CompilerUnavailable

    try:
        if args.command == "sh2-probe":
            if args.plant:
                with plant_run():
                    return _probe_plants(args)
            return _probe(args)
        if args.plant:
            with plant_run():
                return _plants(args)
        return _verify(args)
    except (OSError, ValueError, KeyError, CompilerUnavailable) as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return _BAD_INPUT


def _probe(args: argparse.Namespace) -> int:
    from compilers.sh2.drivers import installed_compilers
    from compilers.sh2.matrix import run_matrix
    from compilers.sh2.probe import probe_image, read_addresses
    from compilers.sh2.report import probe_document, report_text, write_reports
    from formats import load_flat_image
    from formats.flat_image import parse_ranges
    from projects.sh2.manifest import address, read_anchors

    if args.workers < 1:
        raise ValueError("--workers must be 1 or more")
    profile_arch = "sh4_le" if args.profile == "dreamcast" else "sh2_be"
    if args.profile and args.arch and args.arch != profile_arch:
        raise ValueError("--arch and --profile select different targets")
    image = load_flat_image(args.image, address(args.base, "--base"), parse_ranges(args.gaps),
                            arch=args.arch or profile_arch)
    functions = read_addresses(args.functions) if args.functions else ()
    look = probe_image(image, functions, read_addresses(args.library) if args.library else ())
    matrix = None
    if args.anchors:
        anchors, symbols, headers = read_anchors(args.anchors)
        compilers, missing = installed_compilers()
        matrix = run_matrix(
            image, anchors, compilers, symbols, headers, missing=missing, workers=args.workers
        )
    sha256 = hashlib.sha256(Path(args.image).read_bytes()).hexdigest()
    document = probe_document(sha256, look, matrix)
    written = write_reports(args.out, document) if args.out else ()
    print(json.dumps(document, indent=2) if args.json else report_text(document), end="\n")
    for path in written:
        print(f"wrote {path}", file=sys.stderr)
    return 0


def _probe_plants(args: argparse.Namespace) -> int:
    from compilers.sh2.cpu_plants import gnu_compiler, run_probe_plants

    result = run_probe_plants()
    if args.json:
        print(json.dumps({**result.as_json(), "compiled": gnu_compiler() is not None}, indent=2))
    else:
        _show_plants("sh2-probe --plant", result)
        _show_compiled(gnu_compiler())
    return 0 if result.passed else 1


def _plants(args: argparse.Namespace) -> int:
    from compilers.sh2.cpu_plants import gnu_compiler
    from matching.sh.plants import run_sh_plants
    from projects.sh2.cpu_plants import run_manifest_plants

    result, cpu = run_sh_plants(), run_manifest_plants()
    passed = result.passed and cpu.passed
    if args.json:
        row = {**cpu.as_json(), "compiled": gnu_compiler() is not None}
        print(json.dumps({**result.as_json(), "passed": passed, "cpu": row}, indent=2))
    else:
        _show_plants("sh2-verify --plant", result)
        _show_plants("sh2-verify --plant, CPU of the manifest", cpu)
        _show_compiled(gnu_compiler())
    return 0 if passed else 1


def _show_compiled(compiler) -> None:
    if compiler:
        print(f"compiled with {compiler.compiler_id}")
    else:
        print("SKIPPED the plants that compile: no GNU C for SuperH is on this machine")


def _show_plants(title: str, result) -> None:
    for name, outcomes in result.faults.items():
        codes = sorted({code for outcome in outcomes for code in outcome.codes})
        state = "SURVIVED" if name in result.report.survived else "rejected"
        print(f"{state} {name} ({len(outcomes)} variants): {', '.join(codes) or 'no error'}")
        for outcome in outcomes:
            if not outcome.refused:
                print(f"  {outcome.variant}: lacks {', '.join(outcome.missing) or 'any error'}")
    for name, errors in result.controls.items():
        print(f"{'REFUSED' if errors else 'accepted'} correct file {name}")
        for error in errors:
            print(f"  {error}")
    report = result.report
    print(
        f"{title} {'ok' if result.passed else 'FAIL'}: "
        f"{report.rejected}/{report.planted} faults rejected, "
        f"{len(report.refused_controls)}/{report.controls} controls refused"
    )


def _verify(args: argparse.Namespace) -> int:
    from projects.sh2.manifest import load_manifest, verify_manifest

    findings, results = verify_manifest(load_manifest(args.manifest))
    states = {result.status for result in results}
    code = 1 if findings or "MISMATCH" in states else _NOT_WHOLE if "PARTIAL" in states else 0
    if args.json:
        print(json.dumps({
            "passed": code == 0,
            "lint": [finding._asdict() for finding in findings],
            "units": [_unit_json(result) for result in results],
        }, indent=2))  # fmt: skip
        return code
    for finding in findings:
        print(finding)
    for result in results:
        report = result.report
        size = f", {report.checked_bytes:#x} bytes compared" if report else ""
        print(f"{result.status} {result.source}{size}")
        if report and report.standins:
            print(f"  not compiled, taken from the game: {', '.join(report.standins)}")
        for note in report.notes if report else ():
            print(f"  note: {note}")
        errors = [result.error] if result.error else []
        errors += [str(issue) for issue in (report.issues if report else ())]
        errors += [str(finding) for finding in result.findings]
        for error in errors[:_SHOWN]:
            print(f"  {error}")
        if len(errors) > _SHOWN:
            print(f"  and {len(errors) - _SHOWN} more")
    return code


def _unit_json(result) -> dict:
    report = result.report
    names = report.functions if report else ()
    return {
        "source": result.source,
        "status": result.status,
        "error": result.error,
        "lint": [finding._asdict() for finding in result.findings],
        "checked_bytes": report.checked_bytes if report else 0,
        "standins": list(report.standins) if report else [],
        "notes": list(report.notes) if report else [],
        "issues": [issue._asdict() for issue in report.issues] if report else [],
        "functions": {name: report.function_verified(name) for name in names},
    }
