"""A wave over one small function, for the planted faults: the real MSVC 6 and the real hooks.

The game is made here. It holds the function as compiled from a source, with each reference led to
an address of its own, so that it can be compared as in a linked program. Nothing in it is run.
"""
from __future__ import annotations

import dataclasses
import json
import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from core.wave.orch import Orchestrator
from core.wave.orch_support import read_ledger
from core.wave.orch_types import FunctionTask, LedgerEntry, OrchSettings, WaveReport
from core.ram_brake import RamBrake
from core.worker.sandbox import WorkerRequest, WorkerTurn
from core.wave.check import Build, Program
from core.wave.project import FunctionSpec, wave_hooks
from formats import ObjectUnit
from matching.doctor.doctor_fixtures import MSVC_FLAGS, X86, msvc
from matching.multi_ver import CompileJob
from matching.doctor.permuter_batch import symbol_of

BASE, CODE_VA, NAMES_VA = 0x400000, 0x401000, 0x410000
_NAME_STEP = 0x100
_CODE, _DATA = 0x60000020, 0xC0000040
WORKER_TOKENS = 100


def _program(code: bytes, data_size: int) -> bytes:
    """A PE file with the code at CODE_VA and zeros at NAMES_VA."""
    table, body, position = b"", b"", 0x400
    for name, va, content, flags in (
        (b".text", CODE_VA, code, _CODE), (b".data", NAMES_VA, bytes(data_size), _DATA),
    ):  # fmt: skip
        raw = content + bytes(-len(content) % 0x200)
        table += struct.pack("<8sIIII", name, len(content), va - BASE, len(raw), position)
        table += struct.pack("<IIHHI", 0, 0, 0, 0, flags)
        body, position = body + raw, position + len(raw)
    optional = struct.pack("<HBBIIIIII", 0x10B, 6, 0, 0x1000, 0, 0, 0x1000, 0x1000, 0x2000)
    optional += struct.pack("<III6HI", BASE, 0x1000, 0x200, 4, 0, 4, 0, 4, 0, 0)
    optional += struct.pack("<IIIHH", 0x100000, 0x400, 0, 3, 0) + bytes(20)
    optional += struct.pack("<I", 16) + bytes(128)
    head = struct.pack("<HHIIIHH", 0x14C, 2, 0, 0, 0, len(optional), 0x102)
    start = b"MZ".ljust(0x3C, b"\0") + struct.pack("<I", 0x40) + b"PE\0\0"
    return (start + head + optional + table).ljust(0x400, b"\0") + body


def small_spec(
    folder: Path, wanted: str | ObjectUnit, starter: str, *, version: str = "6.5",
    lean: str = "// no types\n", flags: tuple[str, ...] = (),
    header_roots: tuple[tuple[Path, str], ...] = (), symbol: str | None = None, **task: object,
) -> FunctionSpec:  # fmt: skip
    """The function `f` of a game that was compiled from `wanted`. `symbol` says which, if there
    are several."""
    folder.mkdir(parents=True, exist_ok=True)
    unit = msvc(version).compile_one(wanted) if isinstance(wanted, str) else wanted
    name = symbol or symbol_of(unit, "f")
    cut = unit.slice_symbol(name)
    code, names = bytearray(cut.raw_bytes), {name: (CODE_VA,)}
    for site in cut.relocs:
        if site.target_kind == "self":
            address = CODE_VA
        else:
            place = NAMES_VA + _NAME_STEP * len(names)
            address = names.setdefault(site.target_name, (place,))[0]
        after = CODE_VA + site.offset + 4 if site.kind.endswith("REL32") else 0
        struct.pack_into("<I", code, site.offset, (address + site.addend - after) & 0xFFFFFFFF)
    path = folder / "game.exe"
    path.write_bytes(_program(bytes(code), _NAME_STEP * (len(names) + 1)))
    program = Program(path, "pe_coff", names, "V1")
    target = program.target().image.slice_va(CODE_VA, len(code), name)
    job = CompileJob(msvc(version).toolchain, (*flags, *MSVC_FLAGS), "no headers", target)
    return FunctionSpec(
        FunctionTask(name, **task), (Build(job, program, CODE_VA, len(code)),), starter, "# f\n",
        lean, *X86, header_roots=header_roots,
    )  # fmt: skip


@dataclass(frozen=True)
class WaveResult:
    """`entry` is what this wave says and `kept` what the ledger holds after it."""

    entry: LedgerEntry
    kept: LedgerEntry | None
    report: WaveReport
    passes: int  # verdicts in the memo
    checks: int  # sources that were compiled
    asked: int  # turns of the worker

    @property
    def is_accepted(self) -> bool:
        return self.entry.outcome.startswith("MATCHED") or self.passes > 0


Worker = Callable[[WorkerRequest], None]


def run_wave(
    folder: Path, spec: FunctionSpec, worker: Worker | None = None, *, tools: bool = False,
    **hooks: object,
) -> WaveResult:  # fmt: skip
    """One wave in the workspace `folder`. Without `tools`, only the starter and the worker can
    make a match."""
    counts = {"checks": 0, "asked": 0}

    def asked(task: FunctionTask, request: WorkerRequest) -> WorkerTurn:
        counts["asked"] += 1
        worker(request)
        return WorkerTurn(WORKER_TOKENS)

    name = spec.task.fn_id
    made = wave_hooks({name: spec}, worker=asked if worker else None)
    if not tools:
        made = dataclasses.replace(made, doctor=None, subtier_6d=None)
    made = dataclasses.replace(made, **hooks)
    check = made.check

    def counted(task: FunctionTask, source: bytes):
        counts["checks"] += 1
        return check(task, source)

    orchestrator = Orchestrator(
        dataclasses.replace(made, check=counted), folder, OrchSettings(),
        ram_brake=RamBrake(sampler=lambda: 10.0),
    )  # fmt: skip
    # Count the cost of the matching loop separately from the calibration plants.
    report = orchestrator.run_wave([spec.task], skip_calibrate=True)
    shards = orchestrator.memo.directory.glob("*.json")
    passes = sum(len(json.loads(shard.read_bytes())) for shard in shards)
    kept = read_ledger(folder).functions.get(name)
    return WaveResult(report.entries[name], kept, report, passes, **counts)


def writes(source: str) -> Worker:
    return lambda request: request.sandbox.write_work(source)
