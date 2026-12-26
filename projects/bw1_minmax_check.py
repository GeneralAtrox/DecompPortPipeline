#!/usr/bin/env python3
"""Whether bw1-decomp sources spell out min() or max() by hand, as the project's own tools/minmax-scan.py finds them.

That tool only lists: it ends with 0 whatever it finds. Its --verify compiles into the checkout. This one takes its list
and fails on it, and writes nothing.

  python projects/bw1_minmax_check.py --repo C:/path/to/checkout src/Black/Abode.cpp              # the whole file
  python projects/bw1_minmax_check.py --repo C:/path/to/checkout --base origin/main src/Black/Abode.cpp

With --base only what the merge base does not have is a fault. Such a place is not proven to have been a macro: where
the macro gives other bytes, compile both and say so in the review.

Exit codes: 0 none; 1 found; 2 bad input; 4 no verdict: the checkout has no minmax-scan.py that can be asked.
"""
from __future__ import annotations

import argparse
import importlib.util
import sys
import tempfile
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path, PurePosixPath
from types import ModuleType

if not __package__:  # run by its path: the folder above `projects` is what it is imported from
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from projects.base import AdapterError
from projects.bw1_mac_tree import ref_problem
from projects.bw1_project_copy import git_bytes

SCANNED = frozenset({".c", ".cc", ".cpp", ".cxx"})
BAD_INPUT, NO_VERDICT = 2, 4
_SHOWN = 90

type Place = tuple[str, str]  # its kind, and its text without the blanks
type Scan = Callable[[Path], list[tuple[Place, str]]]


def scanned(paths: Sequence[str]) -> tuple[str, ...]:
    """Those of the paths that the check reads. A header has no unit of its own to prove a rewrite with."""
    return tuple(path for path in paths if PurePosixPath(path.replace("\\", "/")).suffix.lower() in SCANNED)


def _load(root: Path) -> ModuleType | None:
    tools = root / "tools"
    script = tools / "minmax-scan.py"
    if not script.is_file():
        return None
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(tools))
    try:
        spec = importlib.util.spec_from_file_location("bw1_minmax_scan", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    finally:
        sys.path.remove(str(tools))
    return module if callable(getattr(module, "scan", None)) else None


def scanner(root: Path) -> Scan | None:
    if (module := _load(root)) is None:
        return None

    def scan(path: Path) -> list[tuple[Place, str]]:
        _, found = module.scan(str(path))
        return [((one.kind, "".join(one.original.split())), f"{one.line}: {one.kind}: {_short(one)}") for one in found]

    return scan


def _short(one) -> str:
    text = " ".join(one.original.split())
    text = text if len(text) <= _SHOWN else f"{text[:_SHOWN]}..."
    return f"`{text}` -> `{one.replacements[0]}`" if one.replacements else f"`{text}`"


def _at_base(root: Path, commit: str, path: str, scan: Scan) -> Counter[Place]:
    """What the file held in that commit. The scan reads files, so it gets a copy outside of the checkout."""
    if not git_bytes(root, "ls-tree", "--name-only", commit, "--", path).strip():
        return Counter()
    with tempfile.TemporaryDirectory(prefix="dp-minmax-") as folder:
        copy = Path(folder) / "before.cpp"
        copy.write_bytes(git_bytes(root, "show", f"{commit}:{path}"))
        return Counter(place for place, _ in scan(copy))


def problems(root: Path, paths: Sequence[str], scan: Scan, base: str | None = None) -> list[str]:
    commit = None
    if base is not None:
        if problem := ref_problem(base):
            raise AdapterError(problem)
        commit = git_bytes(root, "merge-base", "--end-of-options", base, "HEAD").decode().strip()
    found = []
    for path in scanned(paths):
        file = (root / path).resolve()
        if not file.is_relative_to(root) or not file.is_file():
            raise AdapterError(f"no file of the checkout: {path}")
        known = _at_base(root, commit, file.relative_to(root).as_posix(), scan) if commit else Counter()
        for place, text in scan(file):
            if known[place]:
                known[place] -= 1
            else:
                found.append(f"{path}:{text}")
    return found


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", default=".", help="the bw1-decomp checkout, which is only read")
    parser.add_argument("--base", metavar="COMMIT", help="only what is not in the merge base with this commit")
    parser.add_argument("paths", nargs="+", help="sources; anything else is skipped")
    args = parser.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    root = Path(args.repo).resolve()
    if (scan := scanner(root)) is None:
        print(f"minmax: no tools/minmax-scan.py with a scan() in {root}", file=sys.stderr)
        return NO_VERDICT
    try:
        found = problems(root, args.paths, scan, args.base)
    except (OSError, AdapterError) as error:
        print(f"minmax: {error}", file=sys.stderr)
        return BAD_INPUT
    for one in found:
        print(one)
    print(f"minmax: {len(found)} hand-written min/max in {len(scanned(args.paths))} files")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
