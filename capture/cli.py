"""`dp.py capture-record` and `dp.py capture-show`.

Exit codes: 0 done; 1 the program ended or could not be read before the first snapshot; 2 bad input.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


def add_capture_commands(commands: argparse._SubParsersAction) -> dict[str, argparse.ArgumentParser]:
    record = commands.add_parser("capture-record", help="snapshot a running 32-bit program again and again")
    record.add_argument("--exe", type=Path, required=True, help="the program that is running; it is only read")
    record.add_argument("--out", type=Path, required=True, help="a new folder for the recording")
    record.add_argument("--every-ms", type=float, default=250, help="time between snapshots (%(default)s)")
    record.add_argument("--seconds", type=float, default=60, help="when to stop (%(default)s)")
    record.add_argument("--max-mb", type=int, default=2048, help="stop at this size on disk (%(default)s)")
    record.add_argument("--graphics", action="store_true",
                        help="also the memory shared with the graphics card, which is slow to read")  # fmt: skip
    show = commands.add_parser("capture-show", help="compare the snapshots of a recording")
    show.add_argument("what", choices=("info", "changes", "counters", "objects"))
    show.add_argument("recording", type=Path)
    show.add_argument("--first", type=int, default=0, help="snapshot number (%(default)s)")
    show.add_argument("--last", type=int, help="snapshot number; default: the last")
    show.add_argument("--exe", type=Path, help="a copy of the program, if it is not where it was recorded")
    show.add_argument("--heap", action="store_true", help="`changes` outside the program's own data too")
    show.add_argument("--limit", type=int, default=40, help="lines to print (%(default)s)")
    return {"capture-record": record, "capture-show": show}


def run_capture(args: argparse.Namespace) -> int:
    from capture.process import CaptureError

    try:
        return _record(args) if args.command == "capture-record" else _show(args)
    except CaptureError as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return 2


def _record(args: argparse.Namespace) -> int:
    from capture.process import Target
    from capture.record import record
    from capture.store import Recorder

    if args.every_ms < 0 or args.seconds <= 0 or args.max_mb <= 0:
        raise ValueError("--seconds and --max-mb must be above 0, --every-ms not below it")
    with Target(args.exe) as target:
        module = target.main_module()
        facts = {"exe": module.path, "exe_sha256": target.sha256, "base": module.base,
                 "size": module.size, "pid": target.pid, "every_ms": args.every_ms,
                 "graphics": args.graphics}  # fmt: skip
        with Recorder(args.out, facts) as recorder:
            print(record(target, recorder, args.every_ms / 1000, args.seconds, args.max_mb << 20,
                         args.graphics))  # fmt: skip
    return 0


def _show(args: argparse.Namespace) -> int:
    from capture.report import Program, changed_words, live_objects, rising_words
    from capture.store import Recording

    recording = Recording(args.recording)
    if not recording.snapshots:
        raise ValueError(f"{args.recording} has no snapshots")
    last = len(recording.snapshots) - 1 if args.last is None else args.last
    if args.what == "info":
        print(f"{recording.facts['exe']} sha256 {recording.facts['exe_sha256']}")
        for s in recording.snapshots[args.first : last + 1][: args.limit]:
            total, changed = sum(r[1] for r in s.regions), sum(r[1] for r in s.runs)
            print(f"{s.index:5} t={s.t:8.3f}s {total >> 20:5} MB, changed {changed / (1 << 20):8.2f} MB")
        return 0
    if not 0 <= args.first < last < len(recording.snapshots):
        raise ValueError(f"give --first below --last, both from 0 to {len(recording.snapshots) - 1}")
    program = Program.of(recording, args.exe)
    if args.what == "counters":
        rows = [f"{c.va - program.shift:#010x} {c.first} -> {c.last} (+{c.last - c.first}, rose {c.steps} times)"
                for c in rising_words(recording, program, args.first, last)]  # fmt: skip
    elif args.what == "changes":
        old, new = recording.pair(args.first, last)
        rows = [f"{va - program.shift:#010x} {was:#010x} -> {now:#010x}" if program.owns(va)
                else f"heap {va:#010x} {was:#010x} -> {now:#010x}"
                for va, was, now in changed_words(old, new) if args.heap or program.owns(va)]  # fmt: skip
    else:
        tables = program.vtables()
        old, new = ({k: len(v) for k, v in live_objects(image, tables, program).items()}
                    for image in recording.pair(args.first, last))  # fmt: skip
        names = sorted(old.keys() | new.keys(), key=lambda n: (-abs(new.get(n, 0) - old.get(n, 0)), n))
        rows = [f"{new.get(n, 0) - old.get(n, 0):+6} {old.get(n, 0):6} -> {new.get(n, 0):6} {n}" for n in names]
    print("\n".join(rows[: args.limit]))
    print(f"{len(rows)} in all, snapshot {args.first} to {last}")
    return 0
