"""`dp.py m68k-verify`: does the C of a Mega Drive routine do what the cartridge's code does?

What it runs is imported where it is used, so that `doctor` can report a missing package. Exit codes:
0 it does; 1 it does not, a rule is broken, or a planted fault was accepted; 2 the input or the
compiler is missing.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from core.run_scope import plant_run

_BAD_INPUT = 2
_SHOWN = 12


def add_m68k_commands(commands: argparse._SubParsersAction) -> dict[str, argparse.ArgumentParser]:
    verify = commands.add_parser("m68k-verify", help="compare a Mega Drive routine in C with its cartridge")
    verify.add_argument("--rom", help="the cartridge as it is in the console, big-endian")
    verify.add_argument("--spec", help="JSON file with the routine's entries, inputs and cycles")
    verify.add_argument("--source", help="the C file")
    verify.add_argument("--manifest", help="the project's manifest.json, whose lengths and budgets must agree")
    verify.add_argument("--equivalents", help="JSON list of mutants that a person found to be the same")
    verify.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    verify.add_argument("--json", action="store_true", help="print the result as JSON")
    return {"m68k-verify": verify}


def run_m68k(args: argparse.Namespace, parsers: dict[str, argparse.ArgumentParser]) -> int:
    files = (args.rom, args.spec, args.source)
    if args.plant and any((*files, args.manifest, args.equivalents)):
        parsers[args.command].error("--plant takes no files")
    if not args.plant and not all(files):
        parsers[args.command].error("give --rom, --spec and --source, or --plant")
    from matching.multi_ver import CompilerUnavailable

    try:
        if args.plant:
            with plant_run():
                return _plants(args)
        return _verify(args)
    except (OSError, ValueError, KeyError, CompilerUnavailable) as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return _BAD_INPUT


def _plants(args: argparse.Namespace) -> int:
    from matching.m68k_plants import run_planted_self_test

    result = run_planted_self_test()
    code = 0 if result.passed else 1
    if args.json:
        print(json.dumps(result.as_json(), indent=2))
        return code
    for name, outcomes in result.faults.items():
        state = "SURVIVED" if name in result.report.survived else "rejected"
        print(f"{state} {name} ({len(outcomes)} variants)")
        for one in outcomes:
            print(f"  {one.variant.name}: {one.problem or one.shown}")
    for name, found in result.controls.items():
        print(f"{'accepted' if found.accepted else 'REFUSED'} control {name} ({found.timings.get('total', 0):.0f} ms)")
        for text in () if found.accepted else found.texts[:_SHOWN]:
            print(f"  {text}")
    for name, outcomes in result.clean.items():
        print(f"{'REFUSED' if name in result.report.refused_controls else 'accepted'} control {name}")
        for one in outcomes:
            print(f"  {one.variant.name}: {'accepted' if one.accepted else '; '.join(one.texts[:_SHOWN])}")
    report = result.report
    print(
        f"m68k-verify --plant {'ok' if result.passed else 'FAIL'}: "
        f"{report.rejected}/{report.planted} faults rejected, "
        f"{len(report.refused_controls)}/{report.controls} controls refused"
    )
    return code


def _equivalents(path: str | None) -> list:
    from core.codec import load_json_file, require
    from modes.mode_c_mutants import EquivalentTag

    rows = load_json_file(path) if path else []
    names = {"mutant_id", "reason", "tagged_by"}
    fits = isinstance(rows, list) and all(isinstance(row, dict) and row.keys() == names for row in rows)
    require(fits, "equivalents are a list of mutant_id, reason and tagged_by")
    return [EquivalentTag(**row) for row in rows]


def _verify(args: argparse.Namespace) -> int:
    from formats.md_rom import parse_md_rom
    from matching.m68k_spec import load_spec
    from matching.m68k_verify import verify_m68k_routine
    from projects.m68k_manifest import check_manifest

    rom, spec = Path(args.rom).read_bytes(), load_spec(args.spec)
    parse_md_rom(rom)
    source = Path(args.source).read_text(encoding="utf-8")
    tags = _equivalents(args.equivalents)
    peers, problems = check_manifest(args.manifest, rom, spec) if args.manifest else ([], [])
    report = verify_m68k_routine(rom, spec, source, manifest_peers=peers, equivalents=tags)
    accepted = report.accepted and not problems
    if args.json:
        shown = report.as_json()
        print(json.dumps(shown | {"accepted": accepted, "manifest": problems}, indent=2))
        return 0 if accepted else 1
    print(f"{'MATCH' if accepted else 'MISMATCH'} {spec.symbol}")
    for text in (*problems, *report.findings):
        print(f"  {text}")
    for one in report.entries:
        verdicts = [how for _, how in one.report.mutants]
        view = one.report.agent_view()
        hit, total = view["blocks"]
        print(f"  entry {one.entry:#x}: {hit}/{total} blocks, {verdicts.count('killed')}/{len(verdicts)} mutants killed")
        for text in one.report.reasons:
            print(f"    {text}")
        for each in view["dev_failing"][:_SHOWN]:
            print(f"    vector {each['vector']}: {each['difference']}")
    if report.timings:
        print("  " + ", ".join(f"{name} {value:.0f} ms" for name, value in report.timings.items()))
    return 0 if accepted else 1
