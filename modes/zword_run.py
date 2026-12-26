"""Process lifetime, object identity and ABI return values for Mode C's Zword backend."""
from __future__ import annotations

import os
import subprocess
import time
import uuid
from dataclasses import replace
from pathlib import Path
from typing import Literal

from arch import get_adapter
from core.process_tree import SUSPENDED, ProcessTree
from core.schema import RelocSite
from core.stamp import short_temp_dir
from formats import FormatError, load_object
from matching.reloc_compare import is_compiler_made, normal_kind
from modes.mode_c_oracle import CandidateError

Return = int | Literal["float", "double"]


def run_tool(command: list[str], timeout: float, *, cwd: Path | None = None,
             env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Each invocation has its own marker. Concurrent emulators share a store and an object."""
    with short_temp_dir(f"zword-run-{uuid.uuid4()}") as temp:
        environment = dict(os.environ if env is None else env, TMP=str(temp), TEMP=str(temp))
        with subprocess.Popen(
            command, cwd=cwd, env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, shell=False, creationflags=SUSPENDED,
        ) as process:
            tree = ProcessTree(process, temp)
            try:
                if SUSPENDED:
                    tree.resume()
                deadline = time.monotonic() + timeout
                while True:
                    try:
                        stdout, stderr = process.communicate(timeout=min(0.5, deadline - time.monotonic()))
                        break
                    except subprocess.TimeoutExpired:
                        if time.monotonic() >= deadline:
                            raise subprocess.TimeoutExpired(command, timeout) from None
                        tree.note()  # keep track of descendants even where jobs are unavailable
            except BaseException:
                tree.kill()
                raise
            finally:
                tree.close()
            return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def _normalized(sites: tuple[RelocSite, ...]) -> tuple[RelocSite, ...]:
    """Constants are identified by content and nested references, not assembler labels."""
    found = []
    for site in sorted(sites, key=lambda item: (item.offset, item.kind)):
        name = site.target_name
        if site.target_kind == "const" and site.target_const_bytes_b64 is not None and is_compiler_made(name):
            name = ""
        found.append(replace(site, kind=normal_kind(site.kind), target_name=name,
                             target_relocs=_normalized(site.target_relocs)))
    return tuple(found)


def identity_of(path: Path, symbol: str) -> tuple:
    try:
        record = load_object(path).slice_symbol(symbol)
        code = get_adapter(record.arch).mask_relocs(record.raw_bytes, record.relocs)
        return record.arch, code, _normalized(record.relocs)
    except FormatError as error:
        raise CandidateError(str(error)) from error


def returned(found: dict, arch: str, returns: Return) -> int | None:
    """Read the raw low bits, preserving signed zeros and NaN payloads."""
    if not returns:
        return None
    if isinstance(returns, int):
        bits, names = returns, ("rax" if arch == "x86_64" else "x0",)
    else:
        bits = {"float": 32, "double": 64}[returns]
        names = ("xmm0", "xmm0_low64") if arch == "x86_64" else (
            "s0" if bits == 32 else "d0", "v0", "v0_low64",
        )
    for name in names:
        if name in found:
            value = found[name]
            if isinstance(value, str):
                value = int(value, 16)
            if type(value) is int:
                return value & ((1 << bits) - 1)
    raise ValueError(f"Zword did not report the return register {names[0]}")
