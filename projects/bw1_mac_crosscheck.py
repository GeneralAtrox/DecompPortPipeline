#!/usr/bin/env python3
"""Cross-check a change to bw1-decomp against the Mac binary's symbols and code.

It needs nothing but a checkout: `bw1_gates.py` runs it where the checkout has no mac-crosscheck.py of its own.

Reads the added and edited lines of .h/.cpp files under src/ and include/ and compares every address
comment, declaration and function body they touch with config/BW1M119 (Creature Isle: BW1MCI119).

ERROR (exit 1):
  missing-slot   an added address comment (`// BW1W...`, `win1.41`) has no BW1M119 address, `null` or `inlined`. Any
                 other Mac slot that a comment has is checked too, `BW1MCI119` beside `BW1M119` among them
  missing-address  an added declaration has no address comment, nor has any other declaration of the item: a variable of
                 a .cpp file, or a function, `extern` or static member of a header. Not a constant that the compiler
                 folds, a header's constant that each file has a copy of, or what a library's header declares
  bad-address    the Mac address is no symbol there, or a function comment points at data (or the reverse)
  name           the Mac symbol at that address has another class or function name
  signature      it has other parameters or const-ness, and C++ lets the declaration change: see `signature` below
  false-null     `null`/`inlined`, but BW1M119 (BW1WCI comments: BW1MCI119) has the function or data, in the main
                 symbols.txt or any module's. Looked up by the declaration's class and name and by the name the
                 Windows symbols.txt has at that address, so a placeholder on one side does not hide it. An overload,
                 a template instance or a C function that only shares the name is told apart by its signature.
  data-inlined   `inlined` on data: only a function can be inlined
  inlined-on-excluded  `inlined` where that Mac build has no such code: an `#if`, a Windows-only file, a pure virtual
  inlined-without-use  `inlined` on a function of a single .cpp file that never uses it: a `static` one, or one that no
                 header declares, if configure.py has the file as Matching. Never where the Windows binary calls it
  inline-marked-null   `null` on an inline function that a function with a Mac address calls
REVIEW (exit 0, or 1 with --strict except for inherited signatures):
  missing-slot   an address comment without a Mac slot that the change did not edit, on a declaration that it did or in the
                 own header of a unit that it edits or marks as Matching in configure.py: `Room.h` of `Room.cpp`, and
                 another header the classes whose methods that file defines, or only those methods where the header has a
                 .cpp file of its own name. A bad-address there is an ERROR
  missing-address  the same on an edited declaration that had none before, an `extern` in a .cpp file, a pure virtual, a
                 template, or an inline function outside of a class: many of these have none in the project. Also any
                 other declaration without one in the own header of a unit that the change marks as Matching, where a
                 wrong `null` or `inlined` counts too, as it does on an edited line
  false-null     the same, where only the name agrees: another template instance, or parameters that do not fit
  unparsed       `null`/`inlined` on something this script cannot name: check it by hand
  moved          `null`/`inlined`, but a similarly named class or function on Mac is still unclaimed
  signature      a type this script cannot resolve, or `uint32_t`/`int32_t`/... where Mac has a `long`. Also any mismatch
                 of an override that has the very signature of a `virtual` declaration in a base class, if the change
                 did not bring that one: with another signature it would override nothing. The base is what to check
  inlined-without-use  `inlined`, but the Windows binary never calls the function's body directly. That is no proof of
                 `null`: its callers may contain it. Look for its byte pattern in them before choosing. Also a
                 function that nothing in the sources uses, where that binary is absent or the function is inline
  inline-marked-null   `null` on an inline function that the Windows binary calls
  unjustified-null     `null` on a function that a function with a Mac address calls; without the Windows binary also
                 one that nothing in the sources calls although 1.00, linked with /OPT:REF, kept it. Also `null` on
                 data that a function with a Mac address uses, but for a `static const` number, which that build folds
  callees        functions the Mac body calls and ours does not name, and the reverse. CodeWarrior puts our inline functions
                 into their caller, and those that a header says are `inlined`: what these call out of line has to be there
  untouched      the same faults on lines of a touched file that the change did not edit: never fail; the first few
                 of the unit's own header are listed, the rest counted (-v lists all)
CHECKLIST        names Mac cannot confirm (`null` functions and data, new #defines): list them in the PR description

  python -m projects.bw1_mac_crosscheck --repo C:/path/to/checkout    # working tree vs merge-base(origin/main)
  python C:/path/to/pipeline/projects/bw1_mac_crosscheck.py --base origin/main
  python -m projects.bw1_mac_crosscheck --repo C:/path/to/checkout --commit 39165fc3
  python -m projects.bw1_mac_crosscheck --repo C:/path/to/checkout --range origin/main..my-branch
  python -m projects.bw1_mac_crosscheck --repo C:/path/to/checkout --all --no-callees    # audit the whole tree

With --commit/--range every file of the repository comes from the checked revision: the sources, configure.py and each
symbols.txt, Mac's and Windows'. Else they come from the working tree. Only the binaries (orig/) always come from the disk; a
worktree without orig/ uses the main checkout's. Virtual calls go through a vtable on
Mac and are not named there, so an unqualified call of any `virtual` name is never reported as absent.
"""
from __future__ import annotations

import argparse
import gc
import re
import sys
import time
from pathlib import Path

if not __package__:  # run by its path: the folder above `projects` is what it is imported from
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from core.ram_brake import RamBrakeTimeoutError
from projects.bw1_mac_check import Checker
from projects.bw1_mac_symbols import MAC_BINARY
from projects.bw1_mac_tree import Tree, changed_lines, changed_units, commit_of, git, merge_base, ours


def print_entries(title, entries, limit=None):
    if not entries:
        return
    entries = sorted(entries)
    print(f"{title} ({len(entries)})")
    for path, line, kind, text in entries[:limit]:
        print(f"  {path}:{line}: {kind}: {text}")
    if limit is not None and len(entries) > limit:
        print(f"  ... {len(entries) - limit} more")


def main(argv=None):
    try:
        return _run(argv)
    except RamBrakeTimeoutError as exc:
        print(f"mac-crosscheck: RETRYABLE resource limit: {exc}", file=sys.stderr)
        return 75


def _run(argv=None):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, help="checkout to check (default: the git toplevel of the cwd)")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--base", default="origin/main", help="working tree against its merge base with this ref (default origin/main)")
    group.add_argument("--commit", help="one commit against its first parent")
    group.add_argument("--range", help="A..B: revision B against A (A...B: against their merge base); one left out is HEAD")
    group.add_argument("--all", action="store_true", help="every line of the working tree")
    parser.add_argument("--strict", action="store_true", help="review items fail too, except inherited signatures")
    parser.add_argument("--no-callees", action="store_true", help="skip the comparison of function bodies")
    parser.add_argument("-v", "--verbose", action="store_true", help="list untouched faults and container helpers too")
    args = parser.parse_args(argv)
    start = time.monotonic()

    repo = (args.repo or Path(git(Path.cwd(), "rev-parse", "--show-toplevel").strip())).resolve()
    if not (repo / ".git").exists() or not (args.commit is not None or args.range is not None or (repo / "config" / "BW1M119" / "symbols.txt").is_file()):
        sys.exit(f"Not a bw1-decomp checkout: {repo}")
    main_checkout = Path(git(repo, "rev-parse", "--path-format=absolute", "--git-common-dir").strip()).parent

    if args.commit is not None:
        new = commit_of(repo, args.commit)
        old, what = new + "^", f"commit {new[:8]}"
    elif args.range is not None:
        m = re.fullmatch(r"(.*(?<!\.))?(\.{2,3})((?!\.).*)?", args.range)
        if not m or not (m.group(1) or m.group(3)):
            sys.exit(f"--range wants A..B or A...B, where one of the two may be left out for HEAD, not {args.range!r}")
        old, new = (commit_of(repo, m.group(k) or "HEAD") for k in (1, 3))
        if m.group(2) == "...":
            old = merge_base(repo, old, new)
        what = args.range
    else:
        old, new = merge_base(repo, args.base, "HEAD"), None
        what = f"working tree vs merge-base({args.base})"
    if args.all:
        touched, what = {}, "whole tree"
        for path in git(repo, "ls-files", "--", "src", "include").splitlines():
            if ours(path) and (repo / path).is_file():
                touched[path] = (range(1, 1 << 30), ())
    else:
        touched = changed_lines(repo, old, new)
    tree, before = Tree(repo, new), None if args.all else Tree(repo, old)
    units, finished = changed_units(touched, before, tree) if before else ((), ())
    if not touched and not units:
        print(f"mac-crosscheck: {what}: no changed sources. PASS ({time.monotonic() - start:.1f}s)")
        return 0

    checker = Checker(repo, tree, touched, args, main_checkout, before, units, finished)
    checker.run()

    print_entries("ERROR", checker.errors)
    print_entries("REVIEW", checker.reviews)
    if args.verbose:
        print_entries("UNTOUCHED faults in the same files", checker.untouched)
        print_entries("CONTAINER HELPERS", checker.notes)
    elif checker.untouched:
        units = {Path(p).stem.lower() for p in touched if p.endswith((".cpp", ".c"))}
        own = [e for e in checker.untouched if Path(e[0]).stem.lower() in units and e[2] in ("false-null", "bad-address", "name")
               or "pointer vs reference" in e[3]]
        print(f"UNTOUCHED: {len(checker.untouched)} fault(s) on unedited lines of these files (-v lists all)"
              + ("; first of the unit's own:" if own else ""))
        for path, line, kind, text in sorted(own)[:6]:
            print(f"  {path}:{line}: {kind}: {text}")
    if checker.skipped_callees:
        print(f"SKIPPED: callee check of {checker.skipped_callees} function(s), no Mac binary ({', '.join(MAC_BINARY.values())})")
    if checker.skipped_pe:
        print(f"SKIPPED: Windows PE xref check of {len(checker.skipped_pe)} symbol(s) ({checker.missing_binaries()})")
    if checker.listed:
        print("CHECKLIST for the PR description: names Mac cannot confirm")
        for kind, path, line, text in checker.listed:
            print(f"  {'Mac null' if kind == 'null' else '#define '}  {text}  ({path}:{line})")
    failed = bool(checker.errors) or (args.strict and any(entry not in checker.inherited for entry in checker.reviews))
    print(f"mac-crosscheck: {what}: {len(touched)} file(s), {len(checker.errors)} error(s), {len(checker.reviews)} review item(s)."
          f" {'FAIL' if failed else 'PASS'} ({time.monotonic() - start:.1f}s)")
    return 1 if failed else 0


if __name__ == "__main__":
    gc.disable()  # it ends soon and needs all that it reads: looking for garbage takes a fifth of its time
    sys.exit(main())
