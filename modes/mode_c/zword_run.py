"""Process lifetime, object identity and ABI return values for Mode C's Zword backend."""
from __future__ import annotations

import subprocess
from dataclasses import replace
from pathlib import Path
from typing import Literal

from arch import get_adapter
from core.worker.sandbox_exec import SandboxExec
from core.schema import RelocSite
from formats import FormatError, load_object
from matching.reloc_compare import is_compiler_made, normal_kind
from modes.mode_c.oracle import CandidateError

Return = int | Literal["float", "double"]


def run_tool(command: list[str], timeout: float, *, cwd: Path | None = None,
             env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    """Run one Mode C tool inside SandboxExec (ProcessTree + RamBrake + private short temp)."""
    return SandboxExec.run(
        command, timeout=timeout, cwd=cwd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
    )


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
