#!/usr/bin/env python3
"""`dp.py bw1-lint`: Mode A's lint, with the policy of bw1-decomp, over the sources and headers that a change touches.

A line that stood there before the change is a note for review. But a unit that configure.py newly calls `Matching` goes
into the linked program with all that is in it, so its source and its header are judged as a whole, the header even if
the change leaves it alone.

  python dp.py bw1-lint --repo C:/path/to/checkout                                # the working tree, since origin/main
  python dp.py bw1-lint --repo C:/path/to/checkout --base origin/main --ref my-branch
  python dp.py bw1-lint --repo C:/path/to/checkout src/Black/Abode.cpp            # only this file of the change

The checkout is only read. Vendored libraries are left out.

Exit codes: 0 no ban; 1 a ban; 2 bad input.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from functools import cache, partial
from pathlib import Path, PurePosixPath

if not __package__:  # run by its path: the folder above `projects` is what it is imported from
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.schema import matching_prefix
from core.stamp import short_temp_dir
from modes.mode_a.lint_shared_consts import HeaderConstantIndex, index_header_constants
from modes.mode_a.lint_text import Finding
from modes.mode_a.lint import SOURCES, LintPolicy, LintReport, UnitManifest, lint_change
from projects.base import AdapterError, GateCheck
from games.bw1.change import Change
from games.bw1.cli import BASE, add_bw1_commands
from games.bw1.coff_data import built_findings, read_placements
from games.bw1.comments import COMMENTS
from games.bw1.data_lint import HeaderPlaces, _DataFinding, check_wave_members, lint_bw1_data, placed_in, placed_in_headers
from games.bw1.layout import THIRD_PARTY
from games.bw1.mac_null import check_wave_mac_annotations, lint_bw1_mac_null
from games.bw1.mac_symbols import Windows
from games.bw1.mac_tree import Tree
from games.bw1.project_copy import git_bytes
from projects.waves import CONFIGURE, files_of_unit, source_spellings, sources_at

LINT = LintPolicy(
    strict_no_quirk_comments=True,
    comments=COMMENTS,
    extra_checks=(lint_bw1_mac_null, lint_bw1_data),
    wave_checks=(check_wave_mac_annotations, check_wave_members),
    allow_tu_local_inline=False,
)
NAME = "mode-a-lint"
BAD_INPUT = 2
_TREES = ("src", "include")
_SHOWN = 400


@dataclass(frozen=True)
class ChangeLint:
    """`newly_matching` are the units whose files were judged as a whole."""

    change: Change
    newly_matching: tuple[str, ...]
    reports: Mapping[str, LintReport]

    @property
    def bans(self) -> list[tuple[str, Finding]]:
        return [(path, one) for path, report in self.reports.items() for one in report.bans]

    @property
    def passed(self) -> bool:
        return not self.bans


def _is_ours(path: str) -> bool:
    plain = PurePosixPath(path)
    return (plain.parts[0] in _TREES and plain.suffix.lower() in SOURCES
            and matching_prefix(THIRD_PARTY, path.partition("/")[2]) is None)


def _asked(change: Change, paths: Iterable[str]) -> list[str]:
    """The paths that the caller names, as git spells them. Each has to be a file of the project."""
    plain = [PurePosixPath(path.replace("\\", "/")).as_posix() for path in paths]
    for path in plain:
        if PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts or ":" in path:
            raise AdapterError(f"{path!r} is not a path inside the project")
    return change.canonical(plain)


def _splits(change: Change) -> dict[str, str]:
    if change.ref is None:
        names = [path.relative_to(change.root).as_posix() for path in (change.root / "config").glob("**/splits.txt")]
    else:
        listed = git_bytes(change.root, "ls-tree", "-r", "-z", "--name-only", change.ref, "--", "config").decode("utf-8", "replace")
        names = [name for name in listed.split("\0") if name.endswith("/splits.txt")]
    return change.after(names)


def _manifest(change: Change, folder: Path) -> UnitManifest:
    """What the project may hold, by the split and the build script of the change itself, not of what is checked out."""
    for name, text in {**_splits(change), CONFIGURE: change.configures[1]}.items():
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text(text, encoding="utf-8", newline="\n")
    return UnitManifest.read(folder, sources_at(change.root, change.old))


def _headers(change: Change) -> Iterator[tuple[str, str]]:
    """An address or shared constant may be in an unchanged header. Check extern, static, and const."""
    assert change.ref is not None
    names = git_bytes(change.root, "grep", "-lz", "-E", "extern|static|const|namespace", change.ref, "--",
                      *(f":(icase,glob){tree}/**/*.{ext}" for tree in _TREES for ext in ("h", "hh", "hpp", "hxx", "inl")), ok=(0, 1))
    paths = (name.removeprefix(f"{change.ref}:") for name in names.decode("utf-8", "replace").split("\0") if name)
    yield from change.after(paths).items()


def _working_headers(root: Path) -> Iterator[tuple[str, str]]:
    for tree in _TREES:
        folder = root / tree
        if not folder.is_dir():
            continue
        for path in sorted(folder.rglob("*")):
            if path.suffix.lower() in {".h", ".hh", ".hpp", ".hxx", ".inl"} and path.is_file():
                yield path.relative_to(root).as_posix(), path.read_text(encoding="utf-8", errors="replace")


def _neighbors(change: Change, files: Mapping[str, str]) -> dict[str, str]:
    """Read peers from the same checkout or commit, using one batch for Git blobs."""
    extensions = {".c", ".cc", ".cpp", ".cxx"}
    if not any(PurePosixPath(p).suffix.lower() in extensions for p in files):
        return {}
    paths = [p for p in source_spellings(change.root, change.ref).values()
             if p not in files and PurePosixPath(p).suffix.lower() in extensions and _is_ours(p)]
    return change.after(paths) if len(paths) <= 5000 else {}


def _checkout_excuse(headers: HeaderPlaces, change: Change):
    """Also accept `// BW1W120 null` variables guarded out of BW1W120 when confirmed in their build's symbols."""
    tree = Tree(change.root, change.ref)
    windows = cache(lambda build: Windows(change.root, tree, build))
    has_symbols = cache(tree.has_main_symbols)

    def excuse(finding: Finding) -> bool:
        if headers(finding):
            return True
        if not isinstance(finding, _DataFinding) or not finding.guarded_builds or finding.identity is None:
            return False
        checked = [build for build in finding.guarded_builds if has_symbols(build)]
        if not checked:
            return False
        qualified, local, anonymous = finding.identity
        return all(windows(build).has_data(finding.path, qualified, local, anonymous) for build in checked)

    return excuse


def checkout_policy(
    headers: HeaderPlaces, change: Change | None = None,
    header_constants: HeaderConstantIndex | None = None,
) -> LintPolicy:
    excuse = headers if change is None else _checkout_excuse(headers, change)
    return replace(
        LINT, excuse=excuse, header_constants=header_constants,
        extra_checks=(lint_bw1_mac_null, partial(lint_bw1_data, require_members=True)),
    )


def lint(change: Change, paths: Sequence[str] = ()) -> ChangeLint:
    """`paths` are the only files that are judged, if there are any."""
    whole = change.canonical(path for unit in change.newly_matching for path in files_of_unit(unit))
    whole_folded = {path.casefold() for path in whole}
    if paths:
        wanted = _asked(change, paths)
    else:
        wanted = change.canonical(name for name in (*change.names(*_TREES), *whole) if _is_ours(name))
    files = change.after(sorted(wanted))
    if paths and (missing := [path for path in wanted if path not in files]):
        raise AdapterError(f"no such file: {', '.join(missing)}")
    if not files:
        return ChangeLint(change, change.newly_matching, {})
    before = {path: text for path, text in change.before(files).items() if path.casefold() not in whole_folded}
    with short_temp_dir(f"dp-bw1-lint:{change.root}:{change.refs}:{time.time_ns()}") as folder:
        header_list = list(_working_headers(change.root) if change.ref is None else _headers(change))
        excuse = placed_in(header_list)
        manifest = _manifest(change, folder)
        # Only pre-existing headers count as known shared headers; brand-new unbacked .h files stay rejected.
        const_index = index_header_constants(header_list, known_headers=manifest.present)
        policy = checkout_policy(excuse, change, header_constants=const_index)
        reports = lint_change(files, manifest, replace(policy, neighbor_sources=_neighbors(change, files)), before)
        if change.ref is None:
            symbols = cache(read_placements)
            for path, text in files.items():
                if PurePosixPath(path).suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}:
                    extra = built_findings(change.root, path, text, excuse, before=before.get(path), symbols=symbols)
                    reports[path] = LintReport((*reports[path].findings, *extra))
        return ChangeLint(change, change.newly_matching, reports)


def lint_check(root: Path, base: str | None = None) -> GateCheck:
    """The lint of the working tree since its merge base with `base`, for a gate. `passed` is None without that commit."""
    started = time.perf_counter()
    try:
        found = lint(Change.since(root, BASE if base is None else base))
    except (OSError, AdapterError, subprocess.TimeoutExpired) as error:
        return GateCheck(NAME, None, str(error)[-_SHOWN:], time.perf_counter() - started)
    return GateCheck(NAME, found.passed, " | ".join(_lines(found))[-_SHOWN:], time.perf_counter() - started)


def _lines(found: ChangeLint) -> list[str]:
    notes = sum(len(report.findings) for report in found.reports.values()) - len(found.bans)
    linked = f", newly matching: {', '.join(found.newly_matching)}" if found.newly_matching else ""
    word = "ok" if found.passed else "FAIL"
    return [
        *(f"{path}:{one.line}: {one.rule}: {one.text}" for path, one in found.bans),
        f"bw1-lint {word}: {len(found.bans)} bans and {notes} notes for review in {len(found.reports)} files{linked}",
    ]


def run(args: argparse.Namespace) -> int:
    root = Path(args.repo).resolve()
    try:
        if not (root / "config").is_dir():
            raise AdapterError(f"not a bw1-decomp checkout: {root}")
        found = lint(Change.since(root, BASE if args.base is None else args.base, args.ref), args.paths)
    except (OSError, AdapterError, subprocess.TimeoutExpired) as error:
        print(f"bw1-lint: {error}", file=sys.stderr)
        return BAD_INPUT
    if args.json:
        print(json.dumps({
            "passed": found.passed, "base": found.change.old, "ref": found.change.ref, "newly_matching": found.newly_matching,
            "files": {path: {"passed": report.passed, "findings": [asdict(one) for one in report.findings]}
                      for path, report in found.reports.items()},
        }, indent=2))  # fmt: skip
    else:
        print("\n".join(_lines(found)))
    return 0 if found.passed else 1


def main(argv: Sequence[str] | None = None) -> int:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    commands = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter).add_subparsers()
    return run(add_bw1_commands(commands)["bw1-lint"].parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
