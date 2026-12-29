"""Map named functions in a PE or part-qualified PS2 program. Only the prepare and map-functions commands
consume these hints. No evidence enters the symbol stream, ledger or SliceRecord.
"""
from __future__ import annotations

import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

from arch import ArchError, get_adapter
from core.cleanroom import assert_clean_room_path
from core.codec import require
from core.filelock import write_json
from core.onboard.onboard import Workspace, _pe_base, ingest, open_workspace
from core.wave.orch_support import read_ledger
from core.onboard.prepare_inputs import Function, Program, current_symbols, load_programs
from core.onboard.runtime_evidence import RuntimeEvidence, evidence_for_rva, load_runtime_evidence
from formats.base import BinaryImage, WRITABLE_NAMES
from symbols.cold.code import Mem, parse_operands
from symbols.function_map import FunctionMap, FunctionNode
from symbols.readers.rtti import Memory, extract_rtti


@dataclass(frozen=True)
class Target:
    key: str
    base: int
    digest: str
    evidence: RuntimeEvidence | None

    @classmethod
    def bind(cls, workspace: Workspace, path: str | Path | None) -> Target:
        binary = next(b for b in workspace.binaries
                      if b.primary and b.build.id == workspace.project.primary_build)
        if binary.part:
            require(path is None, "PE runtime evidence is not valid for PS2")
            digest = hashlib.sha256()
            for part in workspace.binaries:
                if part.build.id == binary.build.id:
                    digest.update(hashlib.sha256(part.data).digest())
            return cls(binary.key, 0, digest.hexdigest(), None)
        digest = hashlib.sha256(binary.data).hexdigest()
        evidence = load_runtime_evidence(path, digest) if path is not None else None
        base = _pe_base(binary.data)
        require(base is not None and binary.image is not None and binary.image.arch in ("x86_32", "x86_64"),
                f"{binary.key}: function mapping requires an x86 or x64 PE")
        return cls(binary.key, base, digest, evidence)

    def summary(self, function: Function) -> str:
        if self.evidence is None or function.binary.key != self.key:
            return ""
        return evidence_for_rva(self.evidence, function.va - self.base)


def _node(function: Function, base: int, writable: list[range], matched: bool) -> FunctionNode:
    record = function.record
    calls, addresses, slots, offsets = set(), set(), set(), set()
    branches = indirect = xrefs = 0
    for insn in get_adapter(record.arch).disasm(record.raw_bytes, function.va):
        if insn.mnemonic.startswith(("j", "loop")):
            branches += 1
            continue
        ops = parse_operands(insn.op_str)
        if insn.mnemonic == "call" and ops:
            target = ops[0]
            if isinstance(target, int):
                if target >= base:
                    calls.add(target - base)
            else:
                indirect += 1
                if isinstance(target, Mem) and target.base and not target.index and target.disp % 4 == 0:
                    if target.base not in ("esp", "ebp", "fs") and 0 <= target.disp < 16384:
                        slots.add(target.disp // 4)
            continue
        for op in ops:
            if isinstance(op, Mem):
                if op.base in ("esp", "ebp", "fs"):
                    continue
                if op.base and 0 < op.disp < 65536:
                    offsets.add(op.disp)
                    continue
                op = op.disp
            if isinstance(op, int) and any(op in region for region in writable):
                addresses.add(op - base)
                xrefs += 1
    return FunctionNode(
        function.va - base, function.name, record.size, function.unit, matched=matched,
        branches=branches, indirect_calls=indirect, data_xrefs=xrefs, struct_offsets=len(offsets),
        calls=tuple(calls), globals=tuple(addresses), indirect_slots=tuple(slots),
    )


def _tables(image: BinaryImage, names: dict[int, str], base: int) -> tuple[dict, dict]:
    tables, owners = {}, {}
    for table in extract_rtti(image).vtables:
        tables[table.va - base] = tuple(va - base for va in table.slots)
        owners[table.va - base] = table.class_name
    # Public vftable symbols also survive some RTTI-disabled builds.
    memory = Memory(image)
    for va, name in names.items():
        if not name.startswith("??_7") or va - base in tables:
            continue
        slots = []
        for at in range(va, va + 4096 * 4, 4):
            target = memory.word(at)
            if not target or not memory.is_code(target) or (at != va and at in names):
                break
            slots.append(target - base)
        if slots:
            tables[va - base] = tuple(slots)
            owners[va - base] = "::".join(reversed(name[4:].partition("@@")[0].split("@")))
    return tables, owners


def map_program(workspace: Workspace, programs: list[Program], target: Target) -> FunctionMap:
    program = next((p for p in programs if p.binary.key == target.key), None)
    require(program is not None, f"{target.key}: could not read target functions")
    matched = {name for name, entry in read_ledger(workspace.root).functions.items() if entry.is_match}
    matched.update(row["name"] for p in programs for row in (p.binary.indexed or {}).values() if row["prior"])
    if program.binary.part:
        return _ee_graph(programs, program.binary.build.id, matched, target.digest, workspace.project)
    image = program.binary.image
    writable = [range(s.va, s.va + s.size) for s in image.sections
                if not s.executable and (s.bss or s.name in WRITABLE_NAMES)]
    tables, owners = _tables(image, program.names, target.base)
    nodes = (_node(fn, target.base, writable, fn.name in matched) for fn in program.functions.values()
             if not workspace.project.ignored_prefix(fn.unit))
    return FunctionMap(nodes, vtables=tables, table_owners=owners, evidence=target.evidence,
                       exe_sha256=target.digest)


def order_work(work: list[tuple[Program, Function]], target: Target, graph: FunctionMap) -> None:
    """Leave functions homed in another binary in their original relative order."""
    order = {row.rva: i for i, row in enumerate(graph.rank_functions())}
    if work and work[0][0].binary.part:
        by_name = {node.name: order[key] for key, node in graph.nodes.items()}
        work.sort(key=lambda pair: by_name.get(pair[1].name, len(order)))
        return
    work.sort(key=lambda pair: order.get(pair[1].va - target.base, len(order))
              if pair[0].binary.key == target.key else len(order))


def run_map_functions(project: str, runtime_evidence: str | None) -> int:
    try:
        workspace = open_workspace(project)
        target = Target.bind(workspace, runtime_evidence)
        ingested, _ = ingest(workspace)
        symbols = current_symbols(workspace, ingested["key"])
        warnings = []
        graph = map_program(workspace, load_programs(workspace, symbols, warnings), target)
        require(bool(graph.nodes), f"{target.key}: no named functions to map")
        path = assert_clean_room_path(workspace.root / ".work/prepare/function_map.json")
        write_json(path, graph.to_json())
        print(f"{len(graph.nodes)} functions in {path}")
        for warning in warnings:
            print(f"  warning: {warning}", file=sys.stderr)
        return 0
    except (OSError, ValueError, ArchError) as error:
        print(f"map-functions: {error}", file=sys.stderr)
        return 2


def _ee_graph(programs, build, matched, digest, project):
    """Keep the real address in the low word. A main-to-overlay call has no known owner."""
    from struct import iter_unpack

    nodes = []
    for program in programs:
        if program.binary.build.id != build:
            continue
        bank = int(program.binary.key.rsplit("/", 1)[1]) << 32
        for fn in program.functions.values():
            if project.ignored_prefix(fn.unit):
                continue
            calls, branches, indirect = set(), 0, 0
            for i, (word,) in enumerate(iter_unpack("<I", fn.record.raw_bytes)):
                opcode = word >> 26
                if opcode == 3:
                    va = ((fn.va + i * 4 + 4) & 0xf0000000) | ((word & 0x3ffffff) << 2)
                    calls.add((bank if va in program.names else 0) | va)
                elif opcode in (1, 4, 5, 6, 7, 20, 21, 22, 23):
                    branches += 1
                elif not opcode and word & 63 == 9:
                    indirect += 1
            nodes.append(FunctionNode(bank | fn.va, fn.name, fn.record.size, fn.unit,
                                      matched=fn.name in matched, branches=branches,
                                      indirect_calls=indirect, calls=tuple(sorted(calls))))
    return FunctionMap(nodes, exe_sha256=digest)


def ranked_batch(workspace, programs, work, target, bounds):
    graph = map_program(workspace, programs, target)
    order_work(work, target, graph)
    if bounds is not None:
        limit, minimum, maximum = bounds
        require(limit > 0 and 0 < minimum <= maximum, "invalid batch limit or byte bounds")
        allowed = {n.name for n in graph.nodes.values() if not n.matched and minimum <= n.size <= maximum}
        work[:] = [pair for pair in work if pair[1].name in allowed][:limit]
        require(bool(work), "no open function in the selected size range")
