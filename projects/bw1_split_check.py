#!/usr/bin/env python3
"""Whether `dtk coff split` leaves a bw1-decomp build's symbols alone once it has run.

dtk writes what its analysis finds back into symbols.txt and splits.txt, and ninja splits again after every such
write. A size that leaves stale bytes behind a function (`CreateSaveGameFiles` with 0x2B of its 0x30) makes dtk take
them for code again and again: no pass ends clean, and CI runs into its time limit. So a second pass has to write
nothing and change nothing. The first may: it only tidies what was edited by hand. Functions that a later pass discovers
without writing them are named and do not fail: the config is as it was, so nothing splits again. A third pass after a
bad second tells symbols that settle late from those that never do; both fail.

With --base, a fault that the split of the merge base has too, change for change, is not the change's: it is named, and
does not fail. (BW1W130 at fad588713 only settles in its third pass.) A change that works on some units may then not edit
the symbols of others either, see `bw1_split_scope`: a pass over a whole symbols.txt belongs into a commit of its own.

dtk changes the config files that it reads, so it gets copies of them in a temp folder. The checkout is only read, its
index included, and no game program is run: dtk reads the original as data.

  python dp.py bw1-split --repo C:/path/to/checkout --build BW1W130               # the working tree's config
  python dp.py bw1-split --repo C:/path/to/checkout --build BW1W130 --ref my-branch
  python dp.py bw1-split --repo C:/path/to/checkout --base origin/main            # each build whose split changed

A worktree needs no build/ and no orig/ of its own: what it lacks is read from the checkout that it belongs to, and the
program that dtk reads is made again from the original. What dtk made of a commit is kept, see `bw1_split_cache`.

The library objects that dtk is given are those that the configure.py of the same commit names, made again from the
libraries in orig. So a checkout that never ran configure.py for a build, or ran it at another commit, is checked too.
With --base, a build is checked if its config, its library objects or the original that dtk is given changed.

Exit codes: 0 idempotent, or no build's split changed; 1 not idempotent, or symbols of other units edited; 2 bad input;
4 no verdict: dtk or the original is not here, or configure.py or dtk failed.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path

if not __package__:  # run by its path: the folder above `projects` is what it is imported from
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.ram_brake import RamBrake
from core.run_scope import compiler_timeout
from core.sandbox_exec import SandboxExec
from core.stamp import short_temp_dir
from projects.base import AdapterError, GateCheck
from projects.bw1_change import Change, commit_id, merge_base, refuse_options
from projects.bw1_cli import add_bw1_commands
from projects.bw1_layout import WINDOWS_BUILDS
from projects.bw1_project_copy import git_bytes as _git
from projects.bw1_split_cache import cache_folder, entry_of, read_entry, write_entry
from projects.bw1_split_inputs import DTK, built_checkout, changed_builds, digest_of_inputs, first_with, split_inputs
from projects.bw1_split_pass import MOST_PASSES, PASSES, SplitPass, is_inherited, problems_of, read_pass
from projects.bw1_split_scope import scope_checks

BAD_INPUT, NO_VERDICT = 2, 4
TIMEOUT_S = 1200.0  # of the whole check, for the gates that run it: five builds and their merge base
_PASS_TIMEOUT_S = 180.0
_AT_ONCE = max(2, min(3, (os.cpu_count() or 4) // 4))  # builds, of some 110 MB each: five are hardly faster than three, and slow all else down

type Split = Callable[[Path], str]  # one pass in a sandbox: what dtk printed


def snapshot(folder: Path) -> dict[str, bytes]:
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}


def run_passes(sandbox: Path, split: Split) -> tuple[SplitPass, ...]:
    """`split` over the sandbox's config, twice, and once more if the second pass is not clean."""
    passes, config = [], sandbox / "config"
    while len(passes) < PASSES or len(passes) < MOST_PASSES and not passes[-1].is_clean:
        RamBrake().admit()
        before = snapshot(config)
        try:
            output = split(sandbox)
        finally:  # dtk removes none of them, and without its splits.txt it says something else, which is no verdict
            if lost := sorted(before.keys() - (after := snapshot(config)).keys()):
                raise AdapterError(f"{len(lost)} files went from the temp folder during the split, {lost[0]} among them")
        passes.append(read_pass(output, before, after))
    return tuple(passes)


# --- the sandbox -------------------------------------------------------------------------------


def sandbox_config(
    text: str, objects: Mapping[str | None, Sequence[tuple[str, str]]], built: Path, program: Path | None = None) -> str:
    """A build's config.yml for a run in another folder: whole paths to what is only read, and the library objects.
    `symbols` and `splits` stay relative, so dtk finds and writes the copies. `program` stands in for the main one."""
    base = m[1] if (m := re.search(r"^object_base:\s*(\S+)", text, re.MULTILINE)) else "."
    whole = Path(os.path.abspath(built / base))

    def block(module: str | None) -> list[str]:
        indent = "  " if module else ""
        rows = [row for unit, path in objects.get(module, ()) for row in (
            f"{indent}- unit: {unit}", f"{indent}  object: {Path(os.path.abspath(built / path)).as_posix()}")]
        return [f"{indent}lib_objects:", *rows] if rows else []

    out, is_placed = [], False
    for line in text.splitlines():
        if line.startswith("object_base:"):
            line = f"object_base: {whole.as_posix()}"
        elif m := re.match(r"object:\s*(\S+)", line):
            line = f"object: {(program or Path(os.path.abspath(whole / m[1]))).as_posix()}"
        elif line.startswith("modules:"):
            out += block(None)
            is_placed = True
        out.append(line)
        if is_placed and (m := re.match(r"  name:\s*(\S+)", line)):
            out += block(m[1])
    return "\n".join([*out, *([] if is_placed else block(None)), ""])


def fill_sandbox(sandbox: Path, root: Path, build: str, ref: str | None) -> None:
    """A copy of `config/<build>`, from the working tree or from a commit."""
    folder = f"config/{build}"
    refuse_options(ref)
    if ref is not None:  # after --end-of-options, git archive would take a `--` for a path
        with tarfile.open(fileobj=io.BytesIO(_git(root, "archive", "--format=tar", "--end-of-options", ref, folder))) as packed:
            packed.extractall(sandbox, filter="data")
        return
    for file in sorted((root / folder).rglob("*")):
        if file.is_file():
            copy = sandbox / file.relative_to(root)
            copy.parent.mkdir(parents=True, exist_ok=True)
            copy.write_bytes(file.read_bytes())


def dtk_split(dtk: Path) -> Split:
    def split(sandbox: Path) -> str:
        env = {name: value for name, value in os.environ.items() if name != "RUST_LOG"}
        timeout = compiler_timeout(_PASS_TIMEOUT_S)
        command = [str(dtk), "--no-color", "-L", "info", "coff", "split", "split.yml", "out"]
        try:
            done = SandboxExec.run(
                command, cwd=sandbox, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise AdapterError(f"dtk coff split: no answer after {timeout:g} s") from None
        text = (done.stdout + done.stderr).decode("utf-8", "replace")
        if done.returncode:
            raise AdapterError(f"dtk coff split: exit code {done.returncode}: {text.strip()[-400:]}")
        return text

    return split


def split_passes(
    root: Path, built: Path, build: str, ref: str | None, split: Split, cache: Path | None = None) -> tuple[SplitPass, ...]:
    """The passes over one build's config, in a temp folder. `built` is the checkout with the originals. What came out
    for a commit stands in the folder `cache` from then on, if there is one."""
    entry = None
    if cache is not None and ref is not None:
        ref = commit_id(root, ref)
        entry = entry_of(cache, ref, build, *digest_of_inputs(root, built, build))
        if (known := read_entry(entry)) is not None:
            return known
    RamBrake().admit()
    with short_temp_dir(f"dp-split:{root}:{build}:{ref}:{os.getpid()}") as sandbox:
        fill_sandbox(sandbox, root, build, ref)
        config = sandbox / "config" / build / "config.yml"
        if not config.is_file():
            raise AdapterError(f"no config/{build}/config.yml in {ref or 'the working tree'}")
        objects, program = split_inputs(root, built, build, ref, sandbox / "project")
        text = sandbox_config(config.read_text(encoding="utf-8"), objects, built, program)
        (sandbox / "split.yml").write_text(text, encoding="utf-8", newline="\n")
        passes = run_passes(sandbox, split)
        # What was taken from the host's build/ as it stands is in no entry's name.
        is_made = program is not None and all(Path(path).is_relative_to(sandbox) for own in objects.values() for _, path in own)
    if entry is not None and is_made and all(one.complete for one in passes):
        write_entry(entry, passes)
    return passes


def check_build(
    root: Path, build: str, ref: str | None = None, split: Split | None = None, base: str | None = None,
    cache: Path | None = None) -> GateCheck:
    """Whether the split of one build is idempotent. `passed` is None where this machine can't tell. `base` is the
    commit whose own faults are not held against the config that is checked. Raises AdapterError for what is no revision."""
    refuse_options(ref, base)
    label, started = f"dtk split {build}", time.perf_counter()
    try:
        if (built := built_checkout(root, build)) is None:
            return GateCheck(label, None, f"no orig/{build}/*.exe: the original is not here")
        if split is None and not (dtk := first_with(root, built, DTK)).is_file():
            return GateCheck(label, None, f"{dtk} is not here")
        split = split or dtk_split(dtk)
        passes = split_passes(root, built, build, ref, split, cache)
        problems = problems_of(passes)
        excused = bool(problems and base) and is_inherited(passes, split_passes(root, built, build, base, split, cache))
    except (OSError, AdapterError, subprocess.TimeoutExpired) as error:
        return GateCheck(label, None, str(error), time.perf_counter() - started)
    detail = " | ".join(problems) or f"pass 1: {passes[0]} | pass 2: {passes[1]}"
    if excused:
        detail = f"no worse than {base[:9]}, which is not idempotent either: {detail}"
    return GateCheck(label, excused or not problems, detail, time.perf_counter() - started)


def _scope(change: Change, builds: Sequence[str]) -> list[GateCheck]:
    try:
        return scope_checks(change, builds)
    except (OSError, AdapterError, subprocess.TimeoutExpired) as error:
        return [GateCheck("unit scope", None, str(error))]


# --- the command -------------------------------------------------------------------------------


def run(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    if not (root / "config").is_dir():
        print(f"bw1-split: not a bw1-decomp checkout: {root}", file=sys.stderr)
        return BAD_INPUT
    builds, old, scope = tuple(dict.fromkeys(args.build or WINDOWS_BUILDS)), None, []
    if unknown := set(builds) - set(WINDOWS_BUILDS):
        print(f"bw1-split: no such build: {', '.join(sorted(unknown))}", file=sys.stderr)
        return BAD_INPUT
    try:
        refuse_options(args.ref, args.base)
        if args.ref is not None:
            args.ref = commit_id(root, args.ref)
        if args.base is not None:
            old = merge_base(root, args.base, args.ref)
            scope = _scope(Change(root, old, args.ref), builds)
            changed = changed_builds(root, old, args.ref)
            builds = tuple(build for build in builds if build in changed)
    except (OSError, AdapterError) as error:
        print(f"bw1-split: {error}", file=sys.stderr)
        return BAD_INPUT
    with ThreadPoolExecutor(_AT_ONCE) as pool:
        cache = cache_folder(root)
        # The later builds first: BW1W130 takes longest.
        found = [*pool.map(lambda build: check_build(root, build, args.ref, base=old, cache=cache), reversed(builds))]
    checks = [*reversed(found), *scope]
    if args.json:
        print(json.dumps({"passed": _verdict(checks), "checks": [asdict(check) for check in checks]}, indent=2))
    else:
        for check in checks:
            word = {True: "ok", False: "FAIL", None: "NO VERDICT"}[check.passed]
            print(f"{word:<11}{check.name} ({check.seconds:.0f} s): {check.detail}")
        if not checks:
            print("bw1-split ok: no build's split config or inputs changed")
    return {True: 0, False: 1, None: NO_VERDICT}[_verdict(checks)]


def _verdict(checks: Sequence[GateCheck]) -> bool | None:
    if any(check.passed is False for check in checks):
        return False
    return None if any(check.passed is None for check in checks) else True


def main(argv: Sequence[str] | None = None) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    commands = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).add_subparsers()
    return run(add_bw1_commands(commands)["bw1-split"].parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
