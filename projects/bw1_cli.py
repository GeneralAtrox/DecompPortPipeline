"""`dp.py bw1-split` and `dp.py bw1-lint`. What they run is imported where it is used, so that `doctor` can report a
missing package."""
from __future__ import annotations

import argparse

BASE = "origin/main"


def add_bw1_commands(commands: argparse._SubParsersAction) -> dict[str, argparse.ArgumentParser]:
    split = commands.add_parser("bw1-split", help="check that `dtk coff split` settles on a bw1-decomp config")
    split.add_argument("--repo", default=".", help="the bw1-decomp checkout, which is only read")
    split.add_argument("--build", action="append", metavar="BUILD", help="such as BW1W130, may be repeated; default: all five")
    split.add_argument("--base", metavar="COMMIT", help="only builds whose config changed since the merge base, and only new faults")
    split.add_argument("--ref", metavar="COMMIT", help="take the config from this commit, not from the working tree")
    split.add_argument("--json", action="store_true", help="print the result as JSON")
    lint = commands.add_parser("bw1-lint", help="Mode A's lint over the sources that a change of bw1-decomp touches")
    lint.add_argument("--repo", default=".", help="the bw1-decomp checkout, which is only read")
    lint.add_argument("--base", metavar="COMMIT", default=BASE, help="what the merge base with it has is no new fault; default: %(default)s")
    lint.add_argument("--ref", metavar="COMMIT", help="take the files from this commit, not from the working tree")
    lint.add_argument("--json", action="store_true", help="print every finding as JSON")
    lint.add_argument("paths", nargs="*", metavar="FILE", help="judge only these files of the checkout")
    return {"bw1-split": split, "bw1-lint": lint}


def run_bw1(args: argparse.Namespace) -> int:
    if args.command == "bw1-lint":
        from projects.bw1_lint import run
    else:
        from projects.bw1_split_check import run

    return run(args)
