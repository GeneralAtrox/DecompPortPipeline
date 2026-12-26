#!/usr/bin/env python3
"""Whether `dtk coff split` leaves a bw1-decomp build's symbols alone once it has run.

dtk writes what its analysis finds back into symbols.txt and splits.txt, and ninja splits again after every such
write. A size that leaves stale bytes behind a function (`CreateSaveGameFiles` with 0x2B of its 0x30) makes dtk take
them for code again and again: no pass ends clean, and CI runs into its time limit. So a second pass has to find
nothing and write nothing. The first may write: it only tidies what was edited by hand. A third one after a bad second
tells symbols that settle late from those that never do; both fail.

With --base, a fault that the split of the merge base has too, change for change, is not the change's: it is named, and
does not fail. (BW1W130 at fad588713 only settles in its third pass.)

dtk changes the config files that it reads, so it gets copies of them in a temp folder. The checkout is only read, its
index included, and no game program is run: dtk reads the original as data.

  python dp.py bw1-split --repo C:/path/to/checkout --build BW1W130               # the working tree's config
  python dp.py bw1-split --repo C:/path/to/checkout --build BW1W130 --ref my-branch
  python dp.py bw1-split --repo C:/path/to/checkout --base origin/main            # each build whose config changed

The library objects that dtk is given are those that the configure.py of the same commit names, made again from the
libraries in orig. So a checkout that never ran configure.py for a build, or ran it at another commit, is checked too.

Exit codes: 0 idempotent, or no build's config changed; 1 not idempotent; 2 bad input; 4 no verdict: dtk or the
original is not here, or configure.py or dtk failed.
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
from dataclasses import asdict, dataclass
from pathlib import Path

if not __package__:  # run by its path: the folder above `projects` is what it is imported from
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.stamp import short_temp_dir
from projects.base import AdapterError, GateCheck
from projects.bw1_cli import add_bw1_commands
from projects.bw1_layout import WINDOWS_BUILDS
from projects.bw1_mac_tree import ref_problem
from projects.bw1_project_copy import ProjectCopy, unpack
from projects.bw1_project_copy import git_bytes as _git
from projects.bw1_split_edits import FileEdits, edits_of

DTK = "build/tools/dtk.exe"
PASSES = 2  # that a verdict takes
MOST_PASSES = 3  # after a bad second one
BAD_INPUT, NO_VERDICT = 2, 4
TIMEOUT_S = 1200.0  # of the whole check, for the gates that run it: five builds and their merge base
_PASS_TIMEOUT_S = 180.0
_AT_ONCE = 2  # builds: dtk uses every core by itself
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_WROTE = re.compile(r"\bWriting updated\s+(\S.*?)\s*$", re.MULTILINE)
_FOUND = re.compile(r"(?:([^\s:]+):\s+)?x86 analysis:\s+(\d+) functions? discovered")
_COMPLETED = "Splitting completed"
_CONFIG = re.compile(r"config/([^/]+)/(?:[^/]+/)?(?:symbols\.txt|splits\.txt|config\.yml)")

type Split = Callable[[Path], str]  # one pass in a sandbox: what dtk printed


# --- what a pass did ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SplitPass:
    """`changed` are the files whose bytes differ after the pass, with the first line that does, and `edits` has the same
    files with every line that it took away or added."""

    wrote: tuple[str, ...]
    discovered: tuple[tuple[str, int], ...]  # (module, functions), of the modules with any
    changed: tuple[str, ...]
    edits: Mapping[str, FileEdits]
    complete: bool  # it printed an analysis and its last line: else its silence proves nothing

    @property
    def is_clean(self) -> bool:
        return self.complete and not (self.wrote or self.discovered or self.changed)

    def __str__(self) -> str:
        said = [f"{count} functions discovered in {module}" for module, count in self.discovered]
        said += [f"`Writing updated {name}`" for name in self.wrote]
        said += [f"changed {name}" for name in self.changed]
        if not self.complete:
            said.append("the output is not that of a complete split")
        return "; ".join(said) or "nothing discovered, nothing written"


def _first_change(name: str, before: bytes | None, after: bytes | None) -> str:
    if before is None or after is None:
        return f"{name} ({'made' if before is None else 'removed'})"
    old, new = before.splitlines(), after.splitlines()
    at = next((i for i, (a, b) in enumerate(zip(old, new)) if a != b), min(len(old), len(new)))
    lines = [(side[at] if at < len(side) else b"").decode("utf-8", "replace") for side in (old, new)]
    return f"{name}:{at + 1} (`{lines[0]}` -> `{lines[1]}`)"


def read_pass(output: str, before: Mapping[str, bytes], after: Mapping[str, bytes]) -> SplitPass:
    """What one `dtk coff split` did, from its output and the config files before and after it."""
    text = _ANSI.sub("", output).replace("\r\n", "\n")
    found = [(module or "?", int(count)) for module, count in _FOUND.findall(text)]
    names = [name for name in sorted(before.keys() | after.keys()) if before.get(name) != after.get(name)]
    return SplitPass(
        tuple(name.replace("\\", "/") for name in _WROTE.findall(text)),
        tuple((module, count) for module, count in found if count),
        tuple(_first_change(name, before.get(name), after.get(name)) for name in names),
        {name: edits_of(before.get(name), after.get(name)) for name in names},
        bool(found) and _COMPLETED in text,
    )


def problems_of(passes: Sequence[SplitPass]) -> tuple[str, ...]:
    """Why these passes, one after another over the same files, do not show an idempotent split."""
    if len(passes) < PASSES:
        return (f"{len(passes)} pass(es) show nothing: it takes {PASSES}",)
    found = [f"pass {n}: {one}" for n, one in enumerate(passes, 1) if n > 1 and not one.is_clean]
    if not passes[0].complete:
        found.insert(0, f"pass 1: {passes[0]}")
    if found and passes[-1].is_clean:
        found.append(f"it settles in pass {len(passes)}")
    return tuple(found)


def is_inherited(passes: Sequence[SplitPass], base: Sequence[SplitPass]) -> bool:
    """Whether the passes after the first do nothing that those of the merge base did not do at the same point: each file
    that one changes, the base's changed too, and with the same line edits, which are all that happened to its bytes."""
    if len(base) < PASSES or not all(one.complete for one in (*passes, *base)):
        return False
    for n, one in enumerate(passes[1:], 1):
        if one.is_clean:
            continue
        if n >= len(base):
            return False
        counts = dict(base[n].discovered)
        if not set(one.wrote) <= set(base[n].wrote) or any(count > counts.get(module, 0) for module, count in one.discovered):
            return False
        if not all(name in base[n].edits and edits.is_part_of(base[n].edits[name]) for name, edits in one.edits.items()):
            return False
    return True


def snapshot(folder: Path) -> dict[str, bytes]:
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(folder.rglob("*")) if p.is_file()}


def run_passes(sandbox: Path, split: Split) -> tuple[SplitPass, ...]:
    """`split` over the sandbox's config, twice, and once more if the second pass is not clean."""
    passes, config = [], sandbox / "config"
    while len(passes) < PASSES or len(passes) < MOST_PASSES and not passes[-1].is_clean:
        before = snapshot(config)
        output = split(sandbox)
        passes.append(read_pass(output, before, snapshot(config)))
    return tuple(passes)


# --- the sandbox -------------------------------------------------------------------------------


def _refuse_options(*refs: str | None) -> None:
    """Before git sees them: it would take `--output=<file>` for an option and write the file. None is the working tree."""
    for ref in refs:
        if ref is not None and (problem := ref_problem(ref)):
            raise AdapterError(problem)


def main_checkout(root: Path) -> Path:
    """The checkout that a worktree belongs to: a worktree has no orig/ and often no build/."""
    return Path(_git(root, "rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip()).parent


def lib_objects(generated: str) -> dict[str | None, list[tuple[str, str]]]:
    """{module, or None for the program: [(unit, object)]} of the config that the project's configure.py wrote.
    dtk takes symbol sizes from these objects, so without them it settles on other symbols than ninja's split."""
    found: dict[str | None, list[tuple[str, str]]] = {}
    module, is_listed, unit = None, False, ""
    for line in generated.splitlines():
        if re.match(r"\S", line) and not line.startswith(("- ", "#")):
            module, is_listed = None, line.startswith("lib_objects:")
        elif m := re.match(r"  name:\s*(\S+)", line):
            module, is_listed = m[1], False
        elif re.match(r"  [a-z_]+:", line) and not re.match(r"  object:", line):
            is_listed = line.startswith("  lib_objects:")
        elif is_listed and (m := re.match(r"\s*- unit:\s*(\S.*)", line)):
            unit = m[1].strip()
            continue
        if is_listed and unit and (m := re.match(r"\s+object:\s*(\S.*)", line)):
            found.setdefault(module, []).append((unit, m[1].strip()))
            unit = ""
    return found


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
    _refuse_options(ref)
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
        command = [str(dtk), "--no-color", "-L", "info", "coff", "split", "split.yml", "out"]
        try:
            done = subprocess.run(
                command, cwd=sandbox, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=_PASS_TIMEOUT_S, shell=False)
        except subprocess.TimeoutExpired:
            raise AdapterError(f"dtk coff split: no answer after {_PASS_TIMEOUT_S:g} s") from None
        text = (done.stdout + done.stderr).decode("utf-8", "replace")
        if done.returncode:
            raise AdapterError(f"dtk coff split: exit code {done.returncode}: {text.strip()[-400:]}")
        return text

    return split


def split_inputs(root: Path, built: Path, build: str, ref: str | None, folder: Path) -> tuple[dict, Path | None]:
    """The library objects that the configure.py of `ref` gives dtk, and the program that it reads, both made in `folder`
    from the originals in `built`."""
    unpack(root, ref, folder, ("configure.py", "tools", "config"))
    copy = ProjectCopy(built, build, folder)
    copy.configure()
    listed = lib_objects((folder / "build" / build / "config.yml").read_text(encoding="utf-8"))
    objects = {module: [(unit, copy.input(path)) for unit, path in found] for module, found in listed.items()}
    if missing := [str(path) for found in objects.values() for _, path in found if not path.is_file()]:
        raise AdapterError(f"{len(missing)} library objects are not here: {', '.join(missing[:3])}")
    texts = {module: [(unit, path.as_posix()) for unit, path in found] for module, found in objects.items()}
    return texts, copy.patched_program()


def _built(root: Path, build: str) -> Path | None:
    """The checkout with the build's original program: a worktree of the project has none."""
    return next((r for r in (root, main_checkout(root)) if any((r / "orig" / build).glob("*.exe"))), None)


def split_passes(root: Path, built: Path, build: str, ref: str | None, split: Split) -> tuple[SplitPass, ...]:
    """The passes over one build's config, in a temp folder. `built` is the checkout with the originals and the tools."""
    with short_temp_dir(f"dp-split:{root}:{build}:{ref}:{os.getpid()}") as sandbox:
        fill_sandbox(sandbox, root, build, ref)
        config = sandbox / "config" / build / "config.yml"
        if not config.is_file():
            raise AdapterError(f"no config/{build}/config.yml in {ref or 'the working tree'}")
        objects, program = split_inputs(root, built, build, ref, sandbox / "project")
        text = sandbox_config(config.read_text(encoding="utf-8"), objects, built, program)
        (sandbox / "split.yml").write_text(text, encoding="utf-8", newline="\n")
        return run_passes(sandbox, split)


def check_build(root: Path, build: str, ref: str | None = None, split: Split | None = None, base: str | None = None) -> GateCheck:
    """Whether the split of one build is idempotent. `passed` is None where this machine can't tell. `base` is the
    commit whose own faults are not held against the config that is checked. Raises AdapterError for what is no revision."""
    _refuse_options(ref, base)
    label, started = f"dtk split {build}", time.perf_counter()
    try:
        if (built := _built(root, build)) is None:
            return GateCheck(label, None, f"no orig/{build}/*.exe: the original is not here")
        dtk = built / DTK
        if split is None and not dtk.is_file():
            return GateCheck(label, None, f"{dtk} is not here")
        split = split or dtk_split(dtk)
        passes = split_passes(root, built, build, ref, split)
        problems = problems_of(passes)
        excused = bool(problems and base) and is_inherited(passes, split_passes(root, built, build, base, split))
    except (OSError, AdapterError, subprocess.TimeoutExpired) as error:
        return GateCheck(label, None, str(error), time.perf_counter() - started)
    detail = " | ".join(problems) or f"pass 1: {passes[0]} | pass 2: {passes[1]}"
    if excused:
        detail = f"no worse than {base[:9]}, which is not idempotent either: {detail}"
    return GateCheck(label, excused or not problems, detail, time.perf_counter() - started)


def merge_base(root: Path, base: str, ref: str | None = None) -> str:
    _refuse_options(base, ref)
    return _git(root, "merge-base", "--end-of-options", base, ref or "HEAD").decode().strip()


def changed_builds(root: Path, old: str, ref: str | None = None) -> tuple[str, ...]:
    """The Windows builds whose split config differs from the commit `old`."""
    _refuse_options(old, ref)
    refs = [old] if ref is None else [old, ref]
    names = _git(root, "diff", "--name-only", "--no-renames", "--end-of-options", *refs, "--", "config").decode("utf-8").splitlines()
    if ref is None:
        names += _git(root, "ls-files", "--others", "--exclude-standard", "--", "config").decode("utf-8").splitlines()
    touched = {m[1] for name in names if (m := _CONFIG.fullmatch(name))}
    return tuple(build for build in WINDOWS_BUILDS if build in touched)


# --- the command -------------------------------------------------------------------------------


def run(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    if not (root / "config").is_dir():
        print(f"bw1-split: not a bw1-decomp checkout: {root}", file=sys.stderr)
        return BAD_INPUT
    builds, old = tuple(dict.fromkeys(args.build or WINDOWS_BUILDS)), None
    if unknown := set(builds) - set(WINDOWS_BUILDS):
        print(f"bw1-split: no such build: {', '.join(sorted(unknown))}", file=sys.stderr)
        return BAD_INPUT
    try:
        _refuse_options(args.ref, args.base)
        if args.ref is not None:
            args.ref = _git(root, "rev-parse", "--verify", "--end-of-options", f"{args.ref}^{{commit}}").decode().strip()
        if args.base is not None:
            old = merge_base(root, args.base, args.ref)
            changed = changed_builds(root, old, args.ref)
            builds = tuple(build for build in builds if build in changed)
    except (OSError, AdapterError) as error:
        print(f"bw1-split: {error}", file=sys.stderr)
        return BAD_INPUT
    with ThreadPoolExecutor(_AT_ONCE) as pool:
        checks = list(pool.map(lambda build: check_build(root, build, args.ref, base=old), builds))
    if args.json:
        print(json.dumps({"passed": _verdict(checks), "checks": [asdict(check) for check in checks]}, indent=2))
    else:
        for check in checks:
            word = {True: "ok", False: "FAIL", None: "NO VERDICT"}[check.passed]
            print(f"{word:<11}{check.name} ({check.seconds:.0f} s): {check.detail}")
        if not checks:
            print("bw1-split ok: no build's split config changed")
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
