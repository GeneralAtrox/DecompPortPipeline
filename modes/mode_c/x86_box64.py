"""Win32 i386/x87/MMX/SSE Mode C backend backed by the standalone MIT dp-x86-interp binary.

Zword supplies instruction boundaries and Capstone builds the CFG block table and per-instruction
operand read/write widths. Execution runs inside SandboxExec in a bounded 4 GiB VirtualAlloc arena
with fail-closed traps on unmapped memory, unsupported opcodes, x87 stack errors, and undeclared
calls. All vectors of a fill run in one batched subprocess invocation.
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import capstone as cs

from core.broker_zword import vet_tool
from modes.mode_c.blocks import Step, blocks_of
from modes.mode_c.memory import Moment, Stack, seen_by_callees
from modes.mode_c.oracle import OracleError
from modes.mode_c.vectors import Call, Trace
from modes.mode_c.x86 import BUFFER, MASK, PAINT, SP, STACK_SIZE, Frame, locations
from modes.mode_c.zword_run import run_tool

INTERP_VERSION = "dp-x86-interp 1.0.0 (box64-mit)"
INTERP_DEFAULT = Path(r"C:\Tools\dp-x86-interp\bin\dp-x86-interp.exe")
INTERP_NAMES = frozenset({"dp-x86-interp.exe", "dp-x86-interp"})

_STRING_WRITE = frozenset({"movsb", "movsw", "movsd", "stosb", "stosw", "stosd"})
_X87_RAW_COPY = frozenset({"fld", "fst", "fstp", "fxch", "fnop", "fwait", "wait"})
_X87_MEM_WRITE = frozenset({
    "fst", "fstp", "fist", "fistp", "fisttp", "fbstp",
    "fnstcw", "fstcw", "fnstsw", "fstsw", "fnstenv", "fstenv", "fnsave", "fsave",
    "stmxcsr", "fxsave",
})
_X87_MEM_READ = frozenset({
    "fld", "fild", "fbld", "fldcw", "fldenv", "frstor", "ldmxcsr", "fxrstor",
})
_NO_MEM_DEREF = frozenset({"lea", "nop", "prefetchnta", "prefetcht0", "prefetcht1", "prefetcht2"})
_SEG_PREFIXES = frozenset({0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65})


def _mem_widths(ins: cs.CsInsn) -> tuple[int, int, int]:
    """Return (read_sz, write_sz, kind) for one decoded i386 instruction."""
    op = ins.mnemonic.split()[-1]
    kind = 0
    if op == "ret":
        kind = 1
    elif op == "call":
        kind = 2
    elif op == "jmp":
        kind = 6
    elif op in _STRING_WRITE:
        kind = 3
    elif op.startswith("f") and op not in _X87_RAW_COPY:
        kind = 5

    read_sz = write_sz = 0
    if op in _NO_MEM_DEREF:
        return read_sz, write_sz, kind

    if any(p in _SEG_PREFIXES for p in ins.prefix):
        return 0, 0, 4
    for idx, operand in enumerate(ins.operands):
        if operand.type != cs.CS_OP_MEM:
            continue
        if operand.mem.segment in (cs.x86.X86_REG_FS, cs.x86.X86_REG_GS):
            return 0, 0, 4
        size = min(operand.size or 4, 254)
        acc = operand.access
        if op in _X87_MEM_WRITE or (idx == 0 and op.startswith("mov")):
            write_sz = max(write_sz, size)
        elif op in _X87_MEM_READ:
            read_sz = max(read_sz, size)
        else:
            if acc & cs.CS_AC_READ:
                read_sz = max(read_sz, size)
            if acc & cs.CS_AC_WRITE:
                write_sz = max(write_sz, size)
            if not acc:
                read_sz = max(read_sz, size)
    return read_sz, write_sz, kind


def vet_interp(path: Path = INTERP_DEFAULT) -> Path:
    tool = vet_tool(path, INTERP_NAMES)
    done = run_tool([str(tool), "--version"], 10)
    if done.returncode or not done.stdout.decode("utf-8", "replace").startswith(INTERP_VERSION):
        raise OracleError("unexpected dp-x86-interp version")
    return tool


class X86Box64:
    """Full i386/x87/MMX/SSE Mode C model using the standalone MIT box64 interpreter."""

    def __init__(self, rows, tool: Path, scratch: Path):
        if not rows:
            raise OracleError("empty x86 slice")
        self.tool, self.scratch = tool, scratch
        self.va = rows[0][0]
        self.code = b"".join(raw for _, raw, _ in rows)
        decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32)
        decoder.detail = True
        insns, steps, seen, stores = [], [], set(), set()
        for pc, raw, text in rows:
            ins = next(decoder.disasm(raw, pc), None)
            if not ins or ins.size != len(raw):
                raise OracleError(f"unsupported x86 encoding at {pc:#x}: {text}")
            seen.add(pc)
            op, targets = ins.mnemonic, ()
            if ins.group(cs.CS_GRP_JUMP):
                if not ins.operands or ins.operands[0].type != cs.CS_OP_IMM:
                    raise OracleError(f"unknown jump target at {pc:#x}")
                targets = (ins.operands[0].imm & MASK,)
            steps.append(Step(pc, targets, op not in {"ret", "jmp", "int3", "ud2"}))
            read_sz, write_sz, kind = _mem_widths(ins)
            if write_sz or op in {"push", "pushal", "pushaw", "pushf", "pushfd", "call", "enter"}:
                stores.add(pc)
            insns.append((pc, read_sz, write_sz, kind))
        for step in steps:
            for target in step.targets:
                if target not in seen:
                    off = step.at - self.va
                    ins = next(decoder.disasm(self.code[off:], step.at), None)
                    if not ins or ins.mnemonic != "jmp":
                        raise OracleError("branch outside x86 slice")
        steps = [Step(s.at, tuple(t for t in s.targets if t in seen), s.falls) for s in steps]
        self.blocks = blocks_of(steps)
        self.store_sites = frozenset(stores.intersection(self.blocks))
        # The runner reports a bitmap of INSN ids. Give each store its own bit,
        # then project hits back to the original CFG without splitting blocks.
        ids, self._meta = {}, []
        for pc, r, w, k in insns:
            if pc in self.blocks:
                key = (self.blocks[pc], pc if pc in self.store_sites else None)
                self._meta.append((pc - self.va, ids.setdefault(key, len(ids)), r, w, k))
        if len(ids) > 4096:  # dp_runner MAX_BLOCKS
            raise OracleError("x86 interpreter coverage bitmap exhausted")
        self._coverage = tuple(ids)
        self._seq = 0

    def run(self, frame: Frame) -> Trace:
        return self.run_batch([frame])[0]

    def run_batch(self, frames: list[Frame]) -> list[Trace]:
        if not frames:
            return []
        spec = frames[0].spec
        locations(spec.abi, len(frames[0].args), spec.floats)
        lines = [
            f"VA {self.va:x}",
            f"CODE {self.code.hex()}",
            f"ABI {spec.abi}",
            f"RETURNS {spec.returns}",
            "FLOATS " + (",".join(str(i) for i in spec.floats) if spec.floats else "-"),
            f"PAINT {PAINT.hex()}",
        ]
        for off, blk, rsz, wsz, kind in self._meta:
            lines.append(f"INSN {off:x} {blk} {rsz} {wsz} {kind}")
        for target, stub in sorted(spec.stubs.items()):
            abi = stub.abi or "cdecl"
            flt = ",".join(str(i) for i in stub.floats) if stub.floats else "-"
            lines.append(f"STUB {target:x} {stub.name} {abi} {stub.arity} {stub.returns} {flt}")
        for base, data in sorted(spec.regions.items()):
            lines.append(f"REGION global@{base:#x} {base:x} {data.hex() if data else '-'}")

        for frame in frames:
            lines.append(f"VECTOR {frame.fill}")
            buf_by_base = {base: (name, bytes(data)) for name, base, data in frame.regions if name.startswith("arg")}
            for i, arg in enumerate(frame.args):
                if arg in buf_by_base:
                    name, data = buf_by_base[arg]
                    lines.append(f"ARG_BUF {name} {arg:x} {data.hex() if data else '-'}")
                else:
                    lines.append(f"ARG_INT {arg & MASK:x}")
            for at, raw in sorted(frame.spec.patches.items()):
                lines.append(f"PATCH {at:x} {raw.hex() if raw else '-'}")
            for name, val in sorted(frame.results.items()):
                lines.append(f"STUB_RES {name} {val:x}")
            lines.append("END_VECTOR")

        self._seq += 1
        req = self.scratch / f"x86_batch_{self._seq}.req"
        req.write_text("\n".join(lines) + "\n", encoding="ascii")
        try:
            done = run_tool([str(self.tool), str(req)], 60, cwd=self.scratch)
        except subprocess.TimeoutExpired as exc:
            raise OracleError("dp-x86-interp timeout") from exc
        finally:
            req.unlink(missing_ok=True)
        if done.returncode:
            raise OracleError(done.stderr.decode("utf-8", "replace")[-300:] or "dp-x86-interp failed")
        try:
            payload = json.loads(done.stdout.decode("utf-8"))
            rows = payload["results"]
        except (ValueError, KeyError, TypeError) as exc:
            raise OracleError("invalid dp-x86-interp reply") from exc
        if len(rows) != len(frames):
            raise OracleError("dp-x86-interp result count mismatch")
        return [self._to_trace(row, frame) for row, frame in zip(rows, frames)]

    def _to_trace(self, row: dict, frame: Frame) -> Trace:
        if not row.get("ok"):
            raise OracleError(row.get("error") or "dp-x86-interp fault")
        writes = {(name, off): val for name, off, val in row["writes"]}
        names, moments = [], []
        for call in row["calls"]:
            names.append(call["name"])
            visible = {(name, off): val for name, off, val in call["writes"]}
            local = {addr: val for addr, val in call["stack"]}
            stack = Stack(SP - STACK_SIZE, SP + 512, local, 4, "little")
            moments.append(Moment(tuple(call["args"]), visible, stack))
        calls = tuple(Call(n, *seen) for n, seen in zip(names, seen_by_callees(moments)))
        bits = {"float": 32, "double": 64}.get(frame.spec.returns, frame.spec.returns)
        returned = row["returned"]
        if bits and returned is None:
            raise OracleError("return register is unknown")
        result = returned & ((1 << bits) - 1) if bits else None
        hits = [self._coverage[i] for i in row["blocks"]]
        return Trace(result, writes, calls, (("cleanup", row["cleanup"]),),
                     frozenset(block for block, _ in hits),
                     stores_hit=frozenset(pc for _, pc in hits if pc is not None))
