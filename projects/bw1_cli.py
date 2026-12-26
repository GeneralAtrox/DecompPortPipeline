"""`dp.py bw1-split`. What it runs is imported where it is used, so that `doctor` can report a missing package."""
from __future__ import annotations

import argparse


def add_bw1_commands(commands: argparse._SubParsersAction) -> dict[str, argparse.ArgumentParser]:
    split = commands.add_parser("bw1-split", help="check that `dtk coff split` settles on a bw1-decomp config")
    split.add_argument("--repo", default=".", help="the bw1-decomp checkout, which is only read")
    split.add_argument("--build", action="append", metavar="BUILD", help="such as BW1W130, may be repeated; default: all five")
    split.add_argument("--base", metavar="COMMIT", help="only builds whose config changed since the merge base, and only new faults")
    split.add_argument("--ref", metavar="COMMIT", help="take the config from this commit, not from the working tree")
    split.add_argument("--json", action="store_true", help="print the result as JSON")
    return {"bw1-split": split}


def run_bw1(args: argparse.Namespace) -> int:
    from projects.bw1_split_check import run

    return run(args)
