"""Run a Metrowerks compiler for the PlayStation 2 on one source.

The folders come from `config.local.json`: each compiler's own in `compilers`, or in
`compiler_roots` the folder that holds them all. Later builds ask for a licence and stop without
one. That is reported as a missing compiler, not as a fault of the source.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Iterable, Sequence

from compilers.catalogue import CATALOGUE
from compilers.registry import load_registry
from core.cleanroom import assert_clean_room_path
from core.headers.compile import HeaderCompiler
from core.stamp import short_temp_dir
from formats import FormatError
from formats.elf import parse_elf_object
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError, CompilerUnavailable, Toolchain, run_compiler

FAMILY = "mwcc_ps2"
FLAGS = "-O3,p"
_OURS = ("-o", "-c", "-e", "-p", "-s", "-dis", "-disassemble", "-preprocess", "-precompile", "-prefix", "-include",
         "-i", "-i-", "-ir", "-make", "-m", "-mm", "-md", "-mmd", "-nofail", "-codegen", "-nocodegen", "-stdin")  # fmt: skip


def ps2_compiler_ids() -> list[str]:
    return [name for name, spec in CATALOGUE.items() if spec.family == FAMILY]


def find_compiler(compiler_id: str) -> Toolchain:
    if compiler_id not in ps2_compiler_ids():
        raise ValueError(f"{compiler_id!r} is not one of {', '.join(ps2_compiler_ids())}")
    found = load_registry().resolve(compiler_id)
    if found.toolchain is None:
        raise CompilerUnavailable(f"{compiler_id} is not on this machine: {found.reason}")
    return found.toolchain


def check_flags(flags: Sequence[str]) -> None:
    """Refuse what would read or write another file than those that are checked."""
    for flag in flags:
        if flag.startswith("@") or flag.lower() in _OURS or flag.lower().startswith(("-i", "-prefix")) and (
            not flag.lower().startswith("-inline")
        ):  # fmt: skip
            raise ValueError(f"the flag {flag!r} is not for the caller; headers have an option of their own")


def compile_source(
    compiler_id: str, source: bytes, name: str, flags: Sequence[str], include: Iterable[str | os.PathLike[str]] = ()
) -> ObjectUnit:
    """The object of one source. `name` decides by its suffix whether it is C or C++."""
    check_flags(flags)
    folders = [f"-I{assert_clean_room_path(folder)}" for folder in include]
    command = ("-c", *flags, "-I{tmp}", *folders, "{src}", "-o", "{obj}")
    job = HeaderCompiler("ps2", find_compiler(compiler_id), command, source_name=Path(name).name)
    with short_temp_dir(f"ps2:{compiler_id}:{name}:{os.getpid()}") as folder:
        try:
            path = run_compiler(job, source, folder)
        except CompilerUnavailable:
            raise
        except CompileError as error:
            if "license" in error.output.lower():
                raise CompilerUnavailable(f"{compiler_id} needs a licence from its publisher", error.output) from error
            raise
        data = path.read_bytes()
    unit = parse_elf_object(data, name)
    if unit.arch != "mips_32_le":
        raise FormatError(f"{compiler_id} wrote an object for {unit.arch}")
    return unit
