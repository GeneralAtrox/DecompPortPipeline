"""`dp.py ps2-functions` and `dp.py ps2-verify`. What they run is imported where it is used, so that
`doctor` can report a missing package.

Exit codes: 0 done and passed; 1 a mismatch, a wrong bound or a fault that was accepted; 2 the input
or the compiler is missing.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from collections import Counter
from pathlib import Path

from core.run_scope import plant_run

_BAD_INPUT = 2


def add_ps2_commands(commands: argparse._SubParsersAction) -> dict[str, argparse.ArgumentParser]:
    listing = commands.add_parser("ps2-functions", help="list the functions of a PlayStation 2 program")
    _add_program(listing)
    listing.add_argument("--library", action="append", default=[], metavar="PATH",
                         help="what names the same code: a build with symbols, a .a archive, or a folder of them")  # fmt: skip
    listing.add_argument("--shared", metavar="PATH",
                         help="a program with DWARF 1 of another game: mark the code that both have")  # fmt: skip
    listing.add_argument("--minimum", type=int, help="instructions that a name needs by code alone")
    listing.add_argument("--out", metavar="PATH", help="write the list as tab-separated text; overlay 0 is the main program")
    listing.add_argument("--find", action="append", default=[], metavar="ADDRESS",
                         help="say which functions hold this address, in every overlay that has it")  # fmt: skip
    listing.add_argument("--check", action="store_true", help="compare the list with the program's own symbols")
    listing.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    listing.add_argument("--json", action="store_true", help="print the summary as JSON")
    verify = commands.add_parser("ps2-verify", help="compare one C or C++ function with a PlayStation 2 program")
    _add_program(verify)
    verify.add_argument("--part", default="", help="the overlay that has the address, by its name")
    verify.add_argument("--va", metavar="ADDRESS", help="the address of the function in hexadecimal")
    verify.add_argument("--size", help="its size in bytes; otherwise the list of functions gives it, if it is sure")
    verify.add_argument("--source", help="the C or C++ file")
    verify.add_argument("--include", action="append", default=[], metavar="FOLDER", help="the project's headers")
    verify.add_argument("--name", default="", help="the mangled name, if the source has several functions")
    verify.add_argument("--compiler", help="such as mwps2_3.0.3_020716")
    verify.add_argument("--flags", default="-O3,p", help="default: %(default)s")
    verify.add_argument("--at", action="append", default=[], metavar="NAME=ADDRESS",
                        help="where the program has something that the source names")  # fmt: skip
    verify.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    verify.add_argument("--json", action="store_true", help="print the result as JSON")
    return {"ps2-functions": listing, "ps2-verify": verify}


def _add_program(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--program", metavar="PATH", help="the main ELF file")
    parser.add_argument("--overlays", action="append", default=[], metavar="PATH",
                        help="an overlay of the Metrowerks linker, or a file with a table of them")  # fmt: skip


def run_ps2(args: argparse.Namespace, parsers: dict[str, argparse.ArgumentParser]) -> int:
    parser = parsers[args.command]
    if args.command == "ps2-functions":
        if args.plant == bool(args.program):
            parser.error("give --program, or only --plant")
    else:
        given = [bool(value) for value in (args.program, args.va, args.source, args.compiler)]
        if args.plant == any(given) or not args.plant and not all(given):
            parser.error("give --program, --va, --source and --compiler, or only --plant")
    from matching.multi_ver import CompileError, CompilerUnavailable

    try:
        if args.plant:
            with plant_run():
                return _plants(args)
        return _functions(args) if args.command == "ps2-functions" else _verify(args)
    except (OSError, ValueError, KeyError, CompileError, CompilerUnavailable) as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return _BAD_INPUT


def _plants(args: argparse.Namespace) -> int:
    if args.command == "ps2-functions":
        from symbols.ps2.plants import run_plants
    else:
        from matching.ps2.plants import run_plants

    faults, controls = run_plants()
    from symbols.plant_report import judge_plants

    report = judge_plants(faults, controls)
    if args.json:
        print(json.dumps({**dataclasses.asdict(report), "passed": report.passed}, indent=2))
        return 0 if report.passed else 1
    for name, accepted in faults.items():
        print(f"{'SURVIVED' if accepted else 'rejected'} {name}")
    for name, accepted in controls.items():
        print(f"{'accepted' if accepted else 'REFUSED'} {name}")
    print(
        f"{args.command} --plant {'ok' if report.passed else 'FAIL'}: {report.rejected}/{report.planted} faults "
        f"rejected, {len(report.refused_controls)}/{report.controls} controls refused"
    )
    return 0 if report.passed else 1


def _functions(args: argparse.Namespace) -> int:
    from formats.ps2 import load_program
    from symbols.ps2.compilers import all_makers, copies, dating, lowest_cases
    from symbols.ps2.functions import list_functions
    from symbols.ps2.archive import load_library
    from symbols.ps2.names import MINIMUM, Library, name_functions
    from symbols.ps2.truth import score, truth_of

    program = load_program(args.program, args.overlays)
    functions = list_functions(program)
    made = all_makers(program, functions)
    lowest, copied = lowest_cases(functions, made), copies(program, functions, made)
    matches = {}
    if args.library:
        library = Library(build for path in args.library for build in load_library(path))
        matches = name_functions(program, functions, library, args.minimum or MINIMUM)
    shared = _shared(args.shared, program, functions, args.minimum or MINIMUM) if args.shared else {}
    parts = {
        part.name: {
            "overlay": part.number,
            "functions": sum(f.part == part.name for f in functions),
            "sure": sum(f.part == part.name and f.sure for f in functions),
            "compilers": dict(Counter(made[f.part, f.start].compiler for f in functions if f.part == part.name)),
            "names": dict(Counter(m.how for (name, _), m in matches.items() if name == part.name and m.how)),
            "shared": dict(Counter(what for (name, _), what in shared.items() if name == part.name)),
        }
        for part in program.parts
    }
    summary: dict[str, object] = {
        "parts": parts,
        "lowest_cases": {" ".join(key): count for key, count in sorted(lowest.items())},
        "copies": dict(copied),
        "metrowerks": dating(lowest, copied),
    }
    code = 0
    if args.check:
        truth = truth_of(args.program, program)
        result = score(functions, truth)
        summary["check"] = {" ".join(key).strip(): count for key, count in sorted(result.counts.items())}
        summary["wrong"] = [f"{part} {va:#x}: {what}" for part, va, what in result.wrong]
        named = [(truth.names.get(key), match.names) for key, match in matches.items() if match.is_named]
        if matches:
            right = sum(bool(true and true & names) for true, names in named)
            summary["named"] = {"right": right, "other name": sum(bool(t) for t, _ in named) - right,
                                "no name to compare": sum(not t for t, _ in named)}  # fmt: skip
        code = 0 if result.passed else 1
    if args.out:
        Path(args.out).write_text(_table(program, functions, made, matches, shared), encoding="utf-8")
    summary["found"] = {
        text: [_place(f) for f in functions if f.start <= int(text, 16) < f.end]
        or [f"in {part.name}, in no function" for part in program.holding(int(text, 16))]
        for text in args.find
    }
    if args.json:
        print(json.dumps(summary, indent=2))
        return code
    for name, part in parts.items():
        print(f"{name}: {part['functions']} functions, {part['sure']} sure; {_counts(part['compilers'])}")
        for kind in ("names", "shared"):
            if part[kind]:
                print(f"  {kind}: {_counts(part[kind])}")
    print(f"lowest cases of switches: {_counts(summary['lowest_cases']) or 'none'}")
    print(f"Metrowerks: {'; '.join(summary['metrowerks'])}")
    for title in ("check", "named"):
        if title in summary:
            print(f"{title}: {_counts(summary[title])}")
    for line in summary.get("wrong", ()):
        print(f"  WRONG {line}")
    for text, places in summary["found"].items():
        print(f"{text}: {'; '.join(places) or 'in no part of the program'}")
    return code


def _counts(counts: dict) -> str:
    return ", ".join(f"{count} {name}" for name, count in counts.items())


def _place(function) -> str:
    return f"{function.part} {function.start:#x} to {function.end:#x}, {'sure' if function.sure else 'unsure'}"


def _shared(path: str, program, functions, minimum: int) -> dict[tuple[str, int], str]:
    """Which functions another game has too: "library" if its DWARF knows nothing of them, "described"
    if it does. Two games share libraries, not their own code."""
    from formats.ps2 import load_program
    from symbols.ps2.functions import list_functions
    from symbols.ps2.library import without_symbols
    from symbols.ps2.names import Library
    from symbols.ps2.truth import truth_of

    other = load_program(path)
    described = {va for (part, va), size in truth_of(path, other).sizes.items() if size and part == other.main.name}
    library = Library(())
    library.add(k for k in without_symbols(other, list_functions(other), other.main.source) if k.fixed >= minimum)
    found = {}
    for function in functions:
        words = tuple(program.part(function.part).words(function.start, function.end))
        if fits := library.fits(words, function.start):
            found[function.part, function.start] = "described" if any(k.start in described for k in fits) else "library"
    return found


def _table(program, functions, made, matches, shared) -> str:
    numbers = {part.name: part.number for part in program.parts}
    rows = ["overlay\tname_of_overlay\tstart\tend\tsize\tname\tname_evidence\tname_source\tevidence\tcompiler\tcompiler_evidence\tshared\tstate\tdoubts"]
    for f in functions:
        match, maker = matches.get((f.part, f.start)), made[f.part, f.start]
        shown = sorted(match.names)[:6] if match and match.how else []
        name = (match.name if match.is_named else f"?{'|'.join(shown)}") if shown else ""
        evidence = ", ".join(f"{why} {count}" for why, count in f.evidence)
        rows.append("\t".join((
            str(numbers[f.part]), f.part, f"{f.start:#x}", f"{f.end:#x}", str(f.size), name, match.how if match else "", _sources(match) if shown else "", evidence,
            maker.compiler, maker.evidence, shared.get((f.part, f.start), ""), "sure" if f.sure else "unsure", "; ".join(f.doubts),
        )))  # fmt: skip
    return "\n".join(rows) + "\n"


def _sources(match) -> str:
    """The builds and archives that have this code under one of the names, the first three."""
    found = sorted({known.source for known in match.fits if known.names & match.names})
    return ", ".join(found[:3]) + (f" and {len(found) - 3} more" if len(found) > 3 else "")


def _verify(args: argparse.Namespace) -> int:
    from formats.ps2 import load_program
    from matching.ps2.source import check_source, listed_size, names_at, program_names

    program, va = load_program(args.program, args.overlays), int(args.va, 16)
    known = {**program_names(args.program), **names_at(args.at)}
    size = int(args.size, 0) if args.size else listed_size(program, va, args.part)
    verdict = check_source(
        program, args.part, va, size, Path(args.source), args.compiler, args.flags.split(),
        args.include, known, args.name,
    )  # fmt: skip
    if args.json:
        print(json.dumps({"compiler": args.compiler, "flags": args.flags, **dataclasses.asdict(verdict)}, indent=2))
        return 0 if verdict.accepted else 1
    print(f"{verdict.verdict} {verdict.name} at {va:#x} in {verdict.part}, {size} bytes")
    for problem in verdict.problems[:24]:
        print(f"  {problem.kind} at {problem.offset:#x}: {problem.message}")
    for name, where in verdict.unproven.items():
        print(f"  note: nothing but its use shows that {name} is at {where:#x}")
    return 0 if verdict.accepted else 1
