"""The headers and PCHs of bw1-decomp as the header modules take them. The checkout is only read."""
from __future__ import annotations

import os
import re
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from core.header_compile import HeaderCompiler
from core.header_snapshot import PchSource, create_snapshot
from matching.bench_5ver import BW1, BW1_BUILDS, bw1_job
from matching.multi_ver import CompileJob

BW1_HEADER_ROOTS = (BW1 / "src", BW1 / "include")
# What else the flags include: DirectX, what the build makes, and the compilers' own headers.
BW1_SYSTEM_ROOTS = (
    BW1 / "orig/directx7.0/include",
    *(BW1 / "build" / build / "include" for build in BW1_BUILDS),
    *(BW1 / "build/compilers/MSVC" / version / "include" for version in sorted({*BW1_BUILDS.values()})),
)
_VIRTUAL_HOME = r"C:\Black"  # where the project's CL6_MAP shows the checkout to the compiler


def bw1_frozen_job(build: str) -> CompileJob:
    """`bw1_job` whose CL6_MAP names each folder of headers, so that all can be redirected."""
    job = bw1_job(build)
    roots = (*BW1_HEADER_ROOTS, *BW1_SYSTEM_ROOTS)
    entries = [rf"{root}={_VIRTUAL_HOME}\{root.relative_to(BW1)}" for root in roots]
    known = job.env["CL6_MAP"]
    whole = re.escape(rf"{BW1}={_VIRTUAL_HOME}").replace("/", r"[\\/]")
    match = re.search(rf"(?:^|\|){whole}(?=\||$)", known, re.IGNORECASE)
    at = match.start() if match else len(known)
    return replace(job, env={**job.env, "CL6_MAP": "|".join([known[:at].strip("|"), *entries]) + known[at:]})


def bw1_snapshot(workspace: str | os.PathLike[str], wave_id: str, sources: Sequence[PchSource]) -> Path:
    """Freeze every folder that a compile of bw1-decomp reads headers from."""
    roots = (*BW1_HEADER_ROOTS, *BW1_SYSTEM_ROOTS)
    return create_snapshot(workspace, wave_id, roots, sources, system_roots=BW1_SYSTEM_ROOTS)


def bw1_pch_source(build: str, prebuilt: bool = True) -> PchSource:
    compiler = HeaderCompiler.of(bw1_frozen_job(build))
    folder: Path = BW1 / "build" / build / "src/Black"
    profile = f"msvc{BW1_BUILDS[build]}"
    if not prebuilt:
        return PchSource(compiler, profile)
    return PchSource(compiler, profile, folder / "BlackPCH.pch", (folder / "blackpch.pdb",))
