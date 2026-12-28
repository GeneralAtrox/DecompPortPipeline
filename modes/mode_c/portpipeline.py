"""An oracle for the GameCube's PowerPC: PortPipeline runs the original in Ghidra's p-code emulator
once, and its judge compares a compiled candidate with what was recorded.

That judge knows which registers a signature returns and what a call takes, so its own verdict on
each vector is taken over. The rest of Mode C, the sizes of the sets, the coverage and the mutants,
is judged here. The game is only read; what runs is the candidate, compiled for this machine.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Hashable, Iterator, Sequence

from core.worker.sandbox_exec import SandboxExec
from core.cleanroom import assert_clean_room_path
from modes.mode_c.mutants import Mutant, c_mutants
from modes.mode_c.oracle import CandidateError, Fill, OracleError
from modes.mode_c.vectors import Call, Trace, Vector

PORT_PIPELINE = Path(r"C:\Projects\Phangrade\Tools\PortPipeline\decomp.py")
TARGET = "gamecube_ppc"


def _records(path: Path) -> Iterator[tuple[int, str, list[str]]]:
    """(id, set, lines) of each vector in PortPipeline's text files."""
    lines: list[str] | None = None
    head = ["", "0", ""]
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("V "):
            head, lines = line.split(), []
        elif line == "E" and lines is not None:
            yield int(head[1]), head[2], lines
            lines = None
        elif lines is not None:
            lines.append(line)


@dataclass
class PortPipelineGhidraBackend:
    """`workspace` is a PortPipeline workspace for the GameCube with the program set up in Ghidra, and
    `address` the function, as in `802c0010`. Its harness is made by `prepare` if there is none.

    The runner fills its stack with a pattern before each vector, always the same one: a candidate
    that reads what it did not write gets that. An original that does so cannot be judged."""

    workspace: Path
    address: str
    scratch: Path
    program: Path = PORT_PIPELINE
    timeout_s: float = 300.0
    fills: tuple[Fill, ...] = ("painted",)
    _objects: dict[str, bytes] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        assert_clean_room_path(self.workspace)
        int(self.address, 16)
        project = json.loads((self.workspace / "project.json").read_text(encoding="utf-8"))
        if project.get("target") != TARGET:
            raise ValueError(f"{self.workspace} is a workspace for {project.get('target')}, not {TARGET}")
        if self.program.name != "decomp.py" or not self.program.is_file():
            raise ValueError(f"{self.program} is not PortPipeline's decomp.py")
        self.scratch.mkdir(parents=True, exist_ok=True)

    @property
    def harness(self) -> Path:
        return self.workspace / "harness" / self.address

    def _command(self, *arguments: str) -> subprocess.CompletedProcess[bytes]:
        command = [sys.executable, "-B", str(self.program), "--project", str(self.workspace), *arguments]
        return SandboxExec.run(command, capture_output=True, timeout=self.timeout_s)

    def prepare(self) -> None:
        """Let Ghidra run the original. This takes minutes and is kept in the workspace."""
        if (self.harness / "expected.txt").is_file():
            return
        try:
            done = self._command("prepare", self.address)
        except subprocess.TimeoutExpired as error:
            raise OracleError(f"no harness after {self.timeout_s:g} s") from error
        if done.returncode or not (self.harness / "expected.txt").is_file():
            said = (done.stdout + done.stderr).decode("utf-8", "replace")
            raise OracleError(f"PortPipeline made no harness of {self.address}: {said[-300:]}")

    def _meta(self) -> dict:
        self.prepare()
        return json.loads((self.harness / "meta.json").read_text(encoding="utf-8"))

    def vectors(self) -> Sequence[Vector]:
        self.prepare()
        return tuple(
            Vector("dev" if group == "dev" else "hidden", number, ("\n".join(lines).encode(),))
            for number, group, lines in _records(self.harness / "vectors.txt")
        )

    def blocks(self) -> frozenset[int]:
        return frozenset(range(len(self._meta()["blocks"])))

    def reference(self, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        if places := self._meta().get("uninit_stack"):
            raise OracleError(f"the original reads stack that nobody wrote: {places[:3]}")
        found = {number: _trace(lines) for number, _, lines in _records(self.harness / "expected.txt")}
        if missing := [vector.index for vector in vectors if vector.index not in found]:
            raise OracleError(f"no recorded result for vectors {missing[:5]}")
        return [found[vector.index] for vector in vectors]

    def candidate(self, source: str, vectors: Sequence[Vector], fill: Fill) -> list[Trace]:
        """The recorded trace for each vector that PortPipeline passes, else one with its words."""
        work = self.scratch / "work.c"
        work.write_text(source, encoding="utf-8")
        try:
            done = self._command("check", self.address, "--work", str(work), "--json")
        except subprocess.TimeoutExpired:
            return [Trace(fault=f"no end after {self.timeout_s:g} s")] * len(vectors)
        try:
            verdict = json.loads(done.stdout.decode("utf-8", "replace"))
        except json.JSONDecodeError as error:
            said = done.stderr.decode("utf-8", "replace")[-300:]
            raise OracleError(f"PortPipeline gave code {done.returncode}: {said}") from error
        if verdict["stage"] != "compare":
            said = verdict.get("lint") or verdict.get("build") or verdict.get("run_error")
            if verdict["stage"] in ("lint", "build"):
                raise CandidateError(f"{verdict['stage']}: {str(said)[:400]}")
            return [Trace(fault=f"{verdict['stage']}: {str(said)[:200]}")] * len(vectors)
        self._keep_object(source)
        sets = verdict["vectors"]
        failing = {number for one in sets.values() for number in one["failing_ids"]}
        compared = sum(one["total"] for one in sets.values())
        if compared != len(self.vectors()) or (verdict["verdict"] == "PASS") != (not failing):
            raise OracleError(f"PortPipeline compared {compared} vectors and says {verdict['verdict']}")
        texts = {row["vector"]: "; ".join(row["diffs"][:2]) for row in verdict["first_diffs"]}
        return [
            Trace(fault=texts.get(vector.index, "it differs")) if vector.index in failing else known
            for vector, known in zip(vectors, self.reference(vectors, fill))
        ]

    def mutants(self, source: str) -> Sequence[Mutant]:
        return c_mutants(source, self._meta()["name"])

    def _keep_object(self, source: str) -> None:
        path = self.workspace / "build" / self.address / "manual" / "work.obj"
        if path.is_file():
            data = path.read_bytes()
            self._objects[hashlib.sha256(source.encode("utf-8")).hexdigest()] = data[:4] + data[8:]

    def identity(self, source: str) -> Hashable | None:
        """The compiled object of a source that was run, without the time in its header."""
        return self._objects.get(hashlib.sha256(source.encode("utf-8")).hexdigest())


def _trace(lines: Sequence[str]) -> Trace:
    returned, writes, calls, extra, blocks = None, {}, [], [], frozenset()
    fault = None
    for line in lines:
        kind, *words = line.split()
        if kind == "RET":
            returned = int(words[0], 16)
        elif kind == "W":
            start, data = int(words[0], 16), bytes.fromhex(words[1])
            writes |= {("ram", start + at): byte for at, byte in enumerate(data)}
        elif kind == "CALL":
            calls.append(Call(words[0], tuple(int(word, 16) for word in words[1:9])))
        elif kind == "COV":
            blocks = frozenset(map(int, words))
        elif kind in ("FAULT", "CRASH"):
            fault = line
        else:
            extra.append((kind, " ".join(words)))
    return Trace(returned, writes, tuple(calls), tuple(extra), blocks, fault)
