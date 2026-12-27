"""The headers and PCHs of bw1-decomp as the header modules take them. The checkout is only read."""
from __future__ import annotations

import ntpath
import os
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from core.header_compile import HeaderCompiler
from core.header_escape import shown_folders
from core.header_snapshot import PchSource, create_snapshot
from matching.bench_5ver import BW1, BW1_BUILDS, compile_job
from projects.bw1.layout import source_trees
from projects.bw1.ninja import Ninja
from matching.multi_ver import CompileJob

BW1_HEADER_ROOTS = (BW1 / "src", BW1 / "include")
# What else the flags include: DirectX, what the build makes, and the compilers' own headers.
BW1_SYSTEM_ROOTS = (
    BW1 / "orig/directx7.0/include",
    *(BW1 / "build" / build / "include" for build in BW1_BUILDS),
    *(BW1 / "build/compilers/MSVC" / version / "include" for version in sorted({*BW1_BUILDS.values()})),
)


def mapped_job(job: CompileJob, roots: Sequence[Path]) -> CompileJob:
    """Make every header root redirectable, including children of a CL6_MAP entry."""
    entries = []
    for shown, real in shown_folders(job.env):
        # The patched CL maps physical names by prefix. The snapshot may have
        # include, include-1, include-10, so put later (longer) copies first.
        for root in reversed(roots):
            if root.is_relative_to(real) and root != Path(real):
                entries.append(f"{root}={ntpath.join(shown, str(root.relative_to(real)))}")
        entries.append(f"{real}={shown}")
    return replace(job, env={**job.env, "CL6_MAP": "|".join(entries)})


def bw1_frozen_job(build: str) -> CompileJob:
    recipe = Ninja(BW1, source_trees(BW1)).for_unit(build)
    return mapped_job(compile_job(build, recipe), (*BW1_HEADER_ROOTS, *BW1_SYSTEM_ROOTS))


def bw1_snapshot(workspace: str | os.PathLike[str], wave_id: str, sources: Sequence[PchSource]) -> Path:
    """Freeze every folder that a compile of bw1-decomp reads headers from."""
    roots = (*BW1_HEADER_ROOTS, *BW1_SYSTEM_ROOTS)
    return create_snapshot(workspace, wave_id, roots, sources, system_roots=BW1_SYSTEM_ROOTS)


def bw1_pch_source(build: str, prebuilt: bool = True) -> PchSource:
    compiler = HeaderCompiler.of(bw1_frozen_job(build))
    profile = compiler.toolchain.binaries[0].parent.name
    if not prebuilt:
        return PchSource(compiler, profile)
    pch = next(BW1 / flag[3:] for flag in compiler.flags if flag.startswith("/Fp"))
    return PchSource(compiler, profile, pch, compiler.support_files)
