"""Argument handling for the proven translation-unit stitch gate."""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


def add_stitch_command(commands: argparse._SubParsersAction) -> argparse.ArgumentParser:
    parser = commands.add_parser("stitch", help="stitch and whole-TU verify a proven translation unit")
    sources = parser.add_mutually_exclusive_group(required=True)
    sources.add_argument("--plant", action="store_true")
    for name in ("proven-tu", "dtk-splits", "map", "pdb", "sh-manifest"):
        sources.add_argument("--" + name, type=Path)
    parser.add_argument("--arch")
    parser.add_argument("--image-base", type=lambda value: int(value, 0))
    parser.add_argument("--dtk-symbols", type=Path)
    parser.add_argument("--unit")
    parser.add_argument("--workspace", type=Path)
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--project", type=Path)
    target.add_argument("--binary", type=Path)
    parser.add_argument("--compiler")
    parser.add_argument("--flag", action="append", default=[])
    parser.add_argument("--address-build-tag", default="")
    parser.add_argument("--strict-pragmas", action="store_true")
    parser.add_argument("--review-lint", action="store_true")
    parser.add_argument("--include-dir", action="append", type=Path, default=[])
    parser.add_argument("--symbols-txt", action="append", type=Path, default=[])
    parser.add_argument("--output", type=Path)
    parser.add_argument("--json", action="store_true")
    return parser


def _unit(args):
    from core.cleanroom import assert_clean_room_path
    from core.filelock import read_json
    from .loaders import load_dtk_tus, load_map_tus, load_pdb_tus, load_sh_manifest_tus
    from .model import ProvenTu

    if (args.dtk_splits or args.map or args.pdb) and not args.arch:
        raise ValueError("this artifact requires --arch")
    if args.proven_tu:
        tu = ProvenTu.from_json(read_json(assert_clean_room_path(args.proven_tu)))
        units = {tu.unit_id: tu}
    elif args.dtk_splits:
        if not args.dtk_symbols:
            raise ValueError("--dtk-splits requires --dtk-symbols")
        units = load_dtk_tus(args.dtk_splits, args.dtk_symbols, arch=args.arch)
    elif args.map:
        units = load_map_tus(args.map, arch=args.arch, image_base=args.image_base or 0)
    elif args.pdb:
        if args.image_base is None:
            raise ValueError("--pdb requires --image-base")
        units = load_pdb_tus(args.pdb, arch=args.arch, image_base=args.image_base)
    else:
        units = load_sh_manifest_tus(args.sh_manifest)
    if not units:
        raise ValueError("artifact contains no proven units")
    if args.unit is None:
        if len(units) != 1:
            raise ValueError("multiple units, select one with --unit")
        return next(iter(units.values()))
    if args.unit not in units:
        raise ValueError(f"unknown unit {args.unit}")
    return units[args.unit]


def _binary(args, tu):
    from compilers.registry import load_registry
    from core.cleanroom import assert_clean_room_path, flag_paths
    from core.wave.project_headers import compile_flags, include_flags
    from core.wave.symbol_bind import merge_cleanroom_symbols
    from core.worker.policy import SourcePolicy
    from formats import load_binary
    from matching.linked_target import LinkedTarget
    from matching.multi_ver import CompileJob

    if not (args.workspace and args.binary and args.compiler):
        raise ValueError("give --project or --workspace with --binary and --compiler")
    workspace = assert_clean_room_path(args.workspace)
    binary = assert_clean_room_path(args.binary)
    headers = tuple(assert_clean_room_path(p) for p in args.include_dir)
    for path in (args.output, *args.symbols_txt, *flag_paths(args.flag)):
        if path is not None:
            assert_clean_room_path(path)
    shc_optimization = mwcc_option = False
    for flag in args.flag:
        for word in re.split(r"[\s,]+", flag.replace('"', '').replace("'", "")):
            if word in {"-once", "-opt", "-off", "-on", "-oko"}:
                mwcc_option = True
                continue
            if word.startswith("-optimize="):
                shc_optimization = True
                continue
            if (re.match(r"(?i)(?:[-/](?:link|fe|ld|dll|clang:)|-Xlinker|--output|/fo|@)", word)
                    or word in {"-Wl", "-shared", "--shared", "-static", "-pie", "-rdynamic"}
                    or re.match(r"(?i)-(?:subcommand|sub|object|ob|listfile)=", word)
                    or word.startswith(("-Fo", "-o", "-fuse-ld=")) or "{obj}" in word):
                raise ValueError(f"link, response or output flag is not allowed: {flag}")
    compiler = load_registry(workspace).resolve(args.compiler)
    if not compiler.toolchain or compiler.kind != "local":
        raise ValueError(f"need local compiler {args.compiler}: {compiler.reason}")
    family = compiler.spec.family
    if (shc_optimization and family != "shc") or (mwcc_option and family != "mwcc"):
        raise ValueError("unexpected -o output flag")
    flags = compile_flags((*args.flag, *include_flags(headers, family)), family)
    image = load_binary(binary)
    symbols = merge_cleanroom_symbols({}, symbols_txt=args.symbols_txt, arch=tu.arch, family=family)
    fn = tu.ordered_functions[0]
    job = CompileJob(compiler.toolchain, flags, "", image.slice_va(fn.va, fn.size, fn.name))
    return LinkedTarget(image, symbols), job, dict(
        workspace=workspace, headers=headers, policy=SourcePolicy(strict_pragmas=args.strict_pragmas),
        review_lint=args.review_lint,
    )


def _project(args, tu):
    from core.cleanroom import assert_clean_room_path
    from core.wave.project import load_wave
    from core.worker.policy import SourcePolicy

    if args.compiler or args.flag:
        raise ValueError("--compiler and --flag require --binary")
    root, specs, warnings = load_wave(
        assert_clean_room_path(args.project), strict_pragmas=args.strict_pragmas,
        review_lint=args.review_lint, include_dirs=args.include_dir, symbols_txt=args.symbols_txt,
    )
    # A project can contain other units, other architectures and secondary builds.
    # Use only a program with the proven addresses, in the wave's primary-first order.
    by_program = {}
    addresses = {f.va for f in tu.functions}
    for name, spec in specs.items():
        for index, build in enumerate(spec.builds):
            if build.va in addresses and build.job.target.arch == tu.arch:
                candidates = by_program.setdefault(build.program.key, {})
                candidates.setdefault(build.va, []).append((name, spec, index))
    for candidates in by_program.values():
        if candidates.keys() != addresses or any(len(v) != 1 for v in candidates.values()):
            continue
        mapping = {fn.name: candidates[fn.va][0][0] for fn in tu.functions}
        builds, policies = [], []
        for fn in tu.ordered_functions:
            _, spec, index = candidates[fn.va][0]
            spec.assert_headers()
            builds.append(spec.sealed_builds()[index])
            policies.append(spec.task.policy)
        build = builds[0]
        for other in builds[1:]:
            if (other.job.toolchain.stamp, other.job.flags) != (build.job.toolchain.stamp, build.job.flags):
                raise ValueError("inconsistent TU compiler or flags")
            if other.job.sealed_files != build.job.sealed_files:
                raise ValueError("inconsistent TU lean_context.h")
        policy = SourcePolicy(
            allow_asm=all(p.allow_asm for p in policies),
            allow_tuning=all(p.allow_tuning for p in policies),
            allow_tu_local_inline=all(p.allow_tu_local_inline for p in policies),
            strict_pragmas=args.strict_pragmas or any(p.strict_pragmas for p in policies),
            review_lint=args.review_lint or any(p.review_lint for p in policies),
        )
        return build.program.target(), build.job, dict(
            workspace=args.workspace or root, headers=build.headers, policy=policy,
            review_lint=args.review_lint or policy.review_lint, indexed=build.program.indexed,
            fn_id_map=mapping,
        )
    raise ValueError("no unambiguous prepared build covers this TU. " + " ".join(warnings[:3]))


def _plants(as_json):
    from core.run_scope import plant_run
    from core.wave.cli import _rows, _show_plants
    from .preamble_plants import run_preamble_plants
    from .stitch_plants import run_tu_stitch_plants
    from .verify_plants import run_tu_verify_plants

    with plant_run():
        reports = {"verify": run_tu_verify_plants(), "preamble": run_preamble_plants(),
                   "stitch": run_tu_stitch_plants()}
    return _show_plants("stitch", _rows(reports), as_json)


def run_stitch(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    try:
        if args.plant:
            return _plants(args.json)
        from .stitch import stitch_proven_tu

        tu = _unit(args)
        linked, job, options = (_project if args.project else _binary)(args, tu)
        report = stitch_proven_tu(tu, linked, job, **options, address_build_tag=args.address_build_tag,
                                  output_path=args.output)
        if args.json:
            print(json.dumps(report.to_json(), indent=2))
        elif report.stitched_verified:
            print(f"{tu.unit_id} verified {report.stitched_sha256}")
        else:
            print(f"{tu.unit_id} refused: " + "; ".join(report.reasons), file=sys.stderr)
        if any(reason.startswith("CompilerUnavailable:") for reason in report.reasons):
            return 2
        return 0 if report.stitched_verified else 1
    except (KeyError, OSError, RuntimeError, ValueError) as error:
        print(f"stitch: {error}", file=sys.stderr)
        return 2
