"""Compile small texts against a project's headers, only to see how the compiler reads them."""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from threading import Lock
from typing import TypeVar

from core.cleanroom import assert_clean_room_path
from core.headers.escape import absolute_folders
from core.run_scope import compiler_timeout
from core.stamp import short_temp_dir
from formats import load_object
from formats.object_unit import ObjectUnit
from matching.multi_ver import CompileError, CompileJob, Toolchain, run_compiler

Job = TypeVar("Job", "HeaderCompiler", CompileJob)
PROBE_NAME = "probe.cpp"
# Reading objects is all Python: several threads at it only get in each other's way.
ONE_READER = Lock()
_PCH_FLAGS = ("/FI", "/Yu", "/Yc", "/Fp", "/YX")
_DEBUG_FLAG = re.compile(r"[/-](?:Z[7iId]|Fd.*)", re.DOTALL)
_ERROR_LINE = re.compile(r"^(?:.*[\\/])?([\w.]+)\((\d+)\)\s*:\s*(?:fatal )?error\b(.*)$", re.MULTILINE)


def flag_defines(flags: Sequence[str]) -> dict[str, str]:
    """The macros that compiler flags define with `/D`."""
    found = (re.fullmatch(r"[/-]D(\w+)(?:=(.*))?", flag, re.DOTALL) for flag in flags)
    return {match[1]: "1" if match[2] is None else match[2] for match in found if match}


@dataclass(frozen=True)
class HeaderCompiler:
    """One build's compiler with its flags, as in `CompileJob`, but with nothing to match.

    `runner` starts the compiler; a test may give one that needs no compiler.
    """

    build_id: str
    toolchain: Toolchain
    flags: tuple[str, ...]
    env: Mapping[str, str] = field(default_factory=dict)
    working_dir: Path | None = None
    support_files: tuple[Path, ...] = ()
    source_name: str = PROBE_NAME
    timeout_s: float = field(default_factory=compiler_timeout)
    has_static_assert: bool = False  # C++11 or later
    runner: Callable[..., Path] = field(default=run_compiler, compare=False, repr=False)

    @classmethod
    def of(cls, job: CompileJob, runner: Callable[..., Path] = run_compiler) -> HeaderCompiler:
        """The compiler of a job, in which nothing but the source and its target differ."""
        flags = tuple("{src}" if f == job.source_name else f for f in job.flags)
        return cls(
            job.build_id, job.toolchain, flags, job.env, job.working_dir, job.support_files,
            timeout_s=job.timeout_s, runner=runner,
        )  # fmt: skip

    @property
    def defines(self) -> dict[str, str]:
        """The macros that the flags define."""
        return flag_defines(self.flags)

    @property
    def pch_header(self) -> str | None:
        return next((flag[3:] for flag in self.flags if flag.startswith("/Yu")), None)

    @property
    def c_mode(self) -> bool:
        driver = Path(self.toolchain.command[-1]).name.lower()
        flags = {f.lower() for f in self.flags}
        if driver in {"cl.exe", "icl.exe"}:
            return bool(flags & {"/tc", "-tc"})
        if driver == "shc.exe":
            return (any(f.startswith(("-cpu=", "-cp=")) for f in flags)
                    and not any(f.startswith("-lang=cpp") for f in flags))
        return self.source_name.lower().endswith(".c")

    @property
    def codeview(self) -> bool:
        return not self.c_mode and Path(self.toolchain.command[-1]).name.lower() in {"cl.exe", "icl.exe"}

    def without_pch(self) -> HeaderCompiler:
        """For a text that brings its own declarations."""
        if not self.codeview:
            return self.with_type_records()
        flags = tuple(flag for flag in self.flags if not flag.startswith(_PCH_FLAGS))
        return replace(self, flags=flags, support_files=())

    def with_type_records(self) -> HeaderCompiler:
        """A compile that reads the headers' text, and describes the types in its object."""
        if not self.codeview:
            # Keep normal includes and SDK support files. The probe reads source headers.
            flags = []
            args = iter(self.flags)
            for flag in args:
                if flag in ("-include-pch", "-precompile"):
                    next(args, None)
                elif not flag.startswith(("-include-pch=", "-precompile=", "/Yu", "/Yc", "/Fp", "/YX")):
                    if not _DEBUG_FLAG.fullmatch(flag):
                        flags.append(flag)
            return replace(self, flags=tuple(flags), source_name="probe.c" if self.c_mode else self.source_name)
        flags = [f for f in self.flags if not f.startswith(("/Yu", "/Yc", "/Fp", "/YX"))]
        flags = ["/Z7", *(flag for flag in flags if not _DEBUG_FLAG.fullmatch(flag))]
        return replace(self, flags=tuple(flags), support_files=())

    def with_pch(self, pch: Path, companions: Sequence[Path] = ()) -> HeaderCompiler:
        """The same with another file for `/Fp`."""
        flags = tuple(f"/Fp{pch}" if flag.startswith("/Fp") else flag for flag in self.flags)
        return replace(self, flags=flags, support_files=tuple(companions))

    def pch_builder(self) -> HeaderCompiler:
        """The compile that writes the PCH to the temp folder instead of reading it."""
        flags = []
        for flag in self.flags:
            if flag.startswith("/Fp"):
                flag = "/Fp{tmp}\\" + re.split(r"[\\/]", flag)[-1]
            elif flag.startswith("/Yu"):
                flag = f"/Yc{flag[3:]}"
            if not flag.startswith("/FI"):
                flags.append(flag)
        name = Path(self.pch_header or PROBE_NAME).with_suffix(".cpp").name
        return replace(self, flags=tuple(flags), support_files=(), source_name=name)

    def run(self, source: str, folder: Path) -> Path:
        """Compile inside `folder`, a short temp folder; returns the object's path."""
        for path in self.support_files:
            assert_clean_room_path(path)
        return self.runner(self, source.encode("utf-8"), folder)

    def compile(self, source: str, files: Mapping[str, str] | None = None) -> ObjectUnit:
        """The object of `source`; `files` are put beside it, for `#include "name"`."""
        files = files or {}
        with short_temp_dir(f"headers {self.build_id} {source} {sorted(files.items())}") as folder:
            for name, text in files.items():
                (folder / name).write_bytes(text.encode("utf-8"))
            path = self.run(source, folder)
            with ONE_READER:
                return load_object(path, self.build_id)


def redirect(job: Job, places: Mapping[Path, Path]) -> Job:
    """The job with every folder of `places` replaced in its flags and its environment, so that it
    reads a copy of the headers. A folder given from the working folder gets its full path first."""
    patterns = []
    for old, new in places.items():
        parts = r"[\\/]+".join(map(re.escape, re.split(r"[\\/]+", str(old).rstrip("\\/"))))
        patterns.append((re.compile(rf"{parts}(?=[\\/\"';,|=]|$)", re.IGNORECASE), str(new)))

    def change(text: str) -> str:
        for pattern, new in patterns:
            text = pattern.sub(lambda _: new, text)
        return text

    env = {name: change(value) for name, value in job.env.items()}
    flags = absolute_folders(job.flags, job.working_dir) if job.working_dir else job.flags
    return replace(job, flags=tuple(map(change, flags)), env=env)


def error_lines(error: CompileError, file: str = PROBE_NAME) -> dict[int, str]:
    """The compiler's messages by their line in `file`."""
    found = _ERROR_LINE.finditer(str(error).replace("\r", ""))
    return {int(m[2]): m[3].strip(" :") for m in found if m[1].lower() == file.lower()}
