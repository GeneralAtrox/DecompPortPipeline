"""`dp.py x360-probe` and `dp.py x360-verify`. What they run is imported where it is used, so that
`doctor` can report a missing package.

Exit codes: 0 done and passed; 1 a mismatch, a broken rule or a fault that was accepted; 2 the input
or the compiler is missing.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from core.run_scope import plant_run

_BAD_INPUT = 2


def add_x360_commands(commands: argparse._SubParsersAction) -> dict[str, argparse.ArgumentParser]:
    probe = commands.add_parser("x360-probe", help="find the compiler of an Xbox 360 game")
    probe.add_argument("--xex-or-pe", metavar="PATH", help="the unpacked program, or an .xex that is not packed")
    probe.add_argument("--xex", metavar="PATH", help="the packed .xex, only for the libraries it lists")
    probe.add_argument("--anchors", help="JSON file with functions that are wanted, or whose source is known")
    probe.add_argument("--game", default="", help="which game of the anchors file")
    probe.add_argument("--symbols", action="append", default=[], help="names.json, vtables.json or catalog.json")
    probe.add_argument("--xdk", help="development kit for the headers, such as 2417.4")
    probe.add_argument("--static", action="store_true", help="only read the program, compile nothing")
    probe.add_argument("--all-flags", action="store_true", help="also try flags that rarely matter")
    probe.add_argument("--out-dir", help="folder for COMPILER_PROBE.md and probe_report.json")
    probe.add_argument("--json", action="store_true", help="print the result as JSON")
    verify = commands.add_parser("x360-verify", help="compare one C++ function with an Xbox 360 game")
    verify.add_argument("--pe", help="the unpacked program")
    verify.add_argument("--va", metavar="ADDRESS", help="the address of the function in hexadecimal")
    verify.add_argument("--size", help="its size in bytes; may be left out if it has an unwind record")
    verify.add_argument("--source", help="the C or C++ file")
    verify.add_argument("--include", action="append", default=[], metavar="FOLDER", help="the project's headers")
    verify.add_argument("--name", default="", help="the decorated name, if the source has several functions")
    verify.add_argument("--compiler", help="such as x360_1400_2110")
    verify.add_argument("--xdk", help="development kit for the headers, such as 2417.4")
    verify.add_argument("--flags", default="/O2 /Gy", help="default: %(default)s")
    verify.add_argument("--ltcg", action="store_true", help="have the linker generate the code, as with /GL")
    verify.add_argument("--symbols", action="append", default=[], help="names.json, vtables.json or catalog.json")
    verify.add_argument("--extra-unit", action="append", default=[], metavar="PATH",
                        help="another C or C++ file that the linker has beside it; only with --ltcg")  # fmt: skip
    verify.add_argument("--sibling", action="append", default=[], metavar="NAME=ADDRESS[:SIZE]",
                        help="where the game has another function of the source that no symbol file names")  # fmt: skip
    verify.add_argument("--plant", action="store_true", help="check that known faults are rejected")
    verify.add_argument("--json", action="store_true", help="print the result as JSON")
    return {"x360-probe": probe, "x360-verify": verify}


def run_x360(args: argparse.Namespace, parsers: dict[str, argparse.ArgumentParser]) -> int:
    parser = parsers[args.command]
    if args.command == "x360-probe":
        if not args.xex_or_pe:
            parser.error("give --xex-or-pe")
    else:
        given = [bool(value) for value in (args.pe, args.va, args.source, args.compiler)]
        if args.plant == any(given) or not args.plant and not all(given):
            parser.error("give --pe, --va, --source and --compiler, or only --plant")
    from matching.multi_ver import CompileError, CompilerUnavailable

    try:
        if args.command == "x360-probe":
            return _probe(args)
        if args.plant:
            with plant_run():
                return _plants(args)
        return _verify(args)
    except (OSError, ValueError, KeyError, CompileError, CompilerUnavailable) as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return _BAD_INPUT


def _image(path: str):
    from formats import load_binary
    from formats.xenon_pe import XenonImage

    image = load_binary(path)
    if not isinstance(image, XenonImage):
        raise ValueError(f"{path} is not an Xbox 360 program")
    return image


def _probe(args: argparse.Namespace) -> int:
    from compilers.x360_drivers import find_compiler, installed_compilers
    from compilers.x360_matrix import run_matrix
    from compilers.x360_probe import add_flags, probe_program, read_anchor_file, report_text, write_reports
    from formats.xbox_xbe_xex import is_xex, read_xex
    from formats.xenon_pe import read_overlays

    image, data = _image(args.xex_or_pe), Path(args.xex_or_pe).read_bytes()
    packed = Path(args.xex).read_bytes() if args.xex else data
    metadata = read_xex(packed) if is_xex(packed) else None
    targets, anchors = read_anchor_file(args.anchors, args.game, image=image) if args.anchors else ([], [])
    compilers, missing = installed_compilers()
    if args.xdk:
        compilers = [find_compiler(compiler.compiler_id, args.xdk)[0] for compiler in compilers]
    unit = args.game or Path(args.xex_or_pe).stem
    document = probe_program(data, image, unit, targets, metadata, [c.compiler_id for c in compilers])
    if not args.static:
        known = read_overlays(args.symbols)
        results = run_matrix(
            image, document["habits"], compilers, anchors, known, quick=not args.all_flags
        )
        add_flags(document, results, missing)
    written = write_reports(args.out_dir, document) if args.out_dir else ()
    print(json.dumps(document, indent=2) if args.json else report_text(document), end="\n")
    for path in written:
        print(f"wrote {path}", file=sys.stderr)
    return 0


def _plants(args: argparse.Namespace) -> int:
    from matching.x360_plants import CONTROLS, FAULTS, run_x360_plants

    result = run_x360_plants()
    report = result.report
    if args.json:
        print(json.dumps(result.as_json(), indent=2))
        return 0 if result.passed else 1
    for name, outcomes in result.faults.items():
        state = "SURVIVED" if name in report.survived else "rejected"
        found = sorted({kind for outcome in outcomes for kind in outcome.wanted & outcome.found})
        print(f"{state} {name} {FAULTS[name]} ({len(outcomes)} variants): {', '.join(found) or 'no error'}")
        for outcome in outcomes:
            if not outcome.refused:
                print(f"  {outcome.variant}: found {', '.join(sorted(outcome.found)) or 'nothing'}")
    for name, verdict in result.controls.items():
        print(f"{'REFUSED' if name in report.refused_controls else 'accepted'} {name} {CONTROLS[name]}: {verdict}")
    print(
        f"x360-verify --plant {'ok' if result.passed else 'FAIL'}: "
        f"{report.rejected}/{report.planted} faults rejected, "
        f"{len(report.refused_controls)}/{report.controls} controls refused"
    )
    return 0 if result.passed else 1


def _headers(folders: list[str]) -> dict[str, str]:
    """The project's headers by the name in `#include`; the first folder that has one counts."""
    from core.cleanroom import assert_clean_room_path

    found: dict[str, str] = {}
    for folder in folders:
        root = assert_clean_room_path(folder)
        for path in sorted(root.rglob("*")):
            if path.suffix.lower() in (".h", ".hpp", ".inl", ".hxx") and path.is_file():
                name = path.relative_to(root).as_posix()
                found.setdefault(name, _text(path))
    return found


def _text(path: Path) -> str:
    """With every carriage return, which `read_text` would replace before the lint can see it."""
    return path.read_bytes().decode("utf-8", "replace")


def _places(given: list[str]) -> dict[str, tuple[int, int]]:
    found: dict[str, tuple[int, int]] = {}
    for text in given:
        name, _, place = text.rpartition("=")
        va, _, size = place.partition(":")
        if not name or name in found:
            raise ValueError(f"--sibling {text!r}: say NAME=ADDRESS or NAME=ADDRESS:SIZE, once for each name")
        found[name] = int(va, 16), int(size or "0", 0)
    return found


def _verify(args: argparse.Namespace) -> int:
    from compilers.x360_drivers import find_compiler, staged
    from core.cleanroom import assert_clean_room_path
    from formats.xenon_pe import read_overlays
    from matching.x360_source import SourceRequest, SourceUnit, check_source

    image, va = _image(args.pe), int(args.va, 16)
    entry = image.pdata.at(va)
    size = int(args.size, 0) if args.size else entry.function_bytes if entry else 0
    if not size:
        raise ValueError(f"{va:#x} has no unwind record: give --size")
    source = assert_clean_room_path(args.source)
    others = [assert_clean_room_path(path) for path in args.extra_unit]
    compiler, reason = find_compiler(args.compiler, args.xdk)
    if compiler is None:
        raise ValueError(f"{args.compiler}: {reason}")
    request = SourceRequest(
        image, va, size, _text(source), args.flags.split(),
        _headers(args.include), read_overlays(args.symbols), args.name, source.name, args.ltcg,
        tuple(SourceUnit(path.name, _text(path)) for path in others), _places(args.sibling),
    )  # fmt: skip
    with staged(compiler) as stage:
        verdict = check_source(stage, request)
    if args.json:
        print(json.dumps({"compiler": args.compiler, "flags": request.flags, **dataclasses.asdict(verdict)}, indent=2))
        return 0 if verdict.accepted else 1
    print(f"{verdict.verdict} {verdict.name or source.name} at {va:#x}, {size} bytes")
    for problem in verdict.problems:
        print(f"  {problem.kind} at {problem.offset:#x}: {problem.message}")
    for name, where in verdict.unproven.items():
        print(f"  note: nothing but its use shows that {name} is at {where:#x}")
    for kind, text in verdict.evidence.items():
        print(f"  {kind}: {text}")
    return 0 if verdict.accepted else 1
