"""Compile variants of a source and compare each with the target.

Only compilers are started, only to compile (`/c`), and always in a short temp folder by way of
`multi_ver.run_compiler`. No input may come from a clean-room repository, however it is named: by
a flag, a variable, a support file or an `#include` in the source itself.
"""
from __future__ import annotations

import os
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path
from threading import Lock
from typing import Literal, Protocol

from core.cxx.c_phases import _BLANK, _SHARP, control_byte, plain_text, risky_readings
from core.cleanroom import (
    CleanRoomViolation,
    assert_clean_room_path,
    flag_paths,
    refuse_forbidden_names,
)
from core.run_scope import compiler_timeout
from core.schema import SliceRecord
from core.worker.sealed_text import SealedText
from core.worker.wibo_paths import is_wibo_toolchain
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import hash_file, short_temp_dir
from formats import BinaryImage, FormatError, ObjectUnit, load_object
from matching.cxx_source import SourceError
from matching.fast_verify import TargetSides, VerifyReport, verify_object_against_target
from matching.linked_target import LinkedTarget
from matching.multi_ver import CompileError, Toolchain, run_compiler

_INCLUDE = re.compile(
    rf"^{_BLANK}*{_SHARP}{_BLANK}*(?:include\w*|import){_BLANK}*[\"<]([^\">\n]+)", re.MULTILINE
)
# Pragmas of CodeWarrior and of the batches, which `c_phases` does not know. None names a file.
_CODE_PRAGMA = re.compile(
    rf"{_SHARP}{_BLANK}*pragma{_BLANK}+(?:peephole|schedule(?:d|ing)?|fp_contract|push|pop|"
    r"optimi[sz]ation_level|opt_\w+|global_optimizer|unused|pool_data|"
    r"dont_inline|inline_\w+|auto_inline|use_lmw_stmw)\b"
)
_LINKS = re.compile(r"[-/](?:link|Fe|LD|dll)", re.IGNORECASE)


def check_source(source: str) -> None:
    """Refuse a source that reads a clean-room file, or that hides which file it reads."""
    data = source.encode("utf-8", "surrogateescape")
    if why := control_byte(data):
        raise CleanRoomViolation(f"the source does not say what it reads: {why}")
    for name in _INCLUDE.findall(plain_text(source)):
        refuse_forbidden_names(name)
    for reading in risky_readings(data):
        if reading.name is not None:
            assert_clean_room_path(reading.name)
        elif not _CODE_PRAGMA.match(reading.directive):
            raise CleanRoomViolation(f"the source does not say what it reads: {reading.directive}")


def load_source(path: str | Path) -> str:
    """The text of a source file outside every clean-room repository."""
    text = assert_clean_room_path(path).read_bytes().decode("utf-8", "surrogateescape")
    check_source(text)
    return text


def nameless(record: SliceRecord) -> SliceRecord:
    """A slice without the function's own name, which differs between the copies in a batch."""
    relocs = tuple(
        replace(site, target_name="") if site.target_kind == "self" else site
        for site in record.relocs
    )
    return replace(record, symbol_id="", relocs=relocs)


@dataclass(frozen=True)
class MatchGoal:
    """The function to be matched. A linked target may need `va` and `size`."""

    target: ObjectUnit | BinaryImage | LinkedTarget
    symbol: str
    va: int | None = None
    size: int | None = None
    resolve_decoration: bool = False
    _known: dict[tuple | SliceRecord, VerifyReport] = field(
        default_factory=dict, init=False, repr=False, compare=False
    )
    _sides: TargetSides = field(default_factory=dict, init=False, repr=False, compare=False)

    @cached_property
    def _wanted(self) -> BinaryImage | LinkedTarget | SliceRecord:
        """The target, already cut out where that does not depend on the candidate."""
        if isinstance(self.target, ObjectUnit):
            return self.target.slice_symbol(self.symbol)
        return self.target

    def compiled_name(self, unit: ObjectUnit) -> str:
        if not self.resolve_decoration or self.symbol.startswith("?"):
            return self.symbol
        from matching.doctor.permuter_batch import symbol_of
        return symbol_of(unit, re.escape(self.symbol))

    def verify(self, unit: ObjectUnit, compiled_symbol: str | None = None) -> VerifyReport:
        """Compare a compiled function with the target. Many variants compile to the same code, and
        the key holds all that a comparison looks at, so the same code is compared only once."""
        name = compiled_symbol or self.compiled_name(unit)
        key = unit.code_key(name) or nameless(unit.slice_symbol(name))
        if key not in self._known:
            self._known[key] = verify_object_against_target(
                self._wanted, unit, name, target_symbol=self.symbol, va=self.va, size=self.size,
                sides=self._sides,
            )  # fmt: skip
        return self._known[key]


@dataclass(frozen=True)
class VariantResult:
    """`how` the verdict was reached: in a unit with other variants (`combined`), in one compiler
    run with others but as a file of its own (`isolated`), or alone (`single`). `verified` is only
    ever true for `single`."""

    source: str
    how: Literal["combined", "isolated", "single"]
    report: VerifyReport | None = None
    error: str | None = None

    @property
    def verified(self) -> bool:
        return self.how == "single" and self.report is not None and self.report.verified

    @property
    def ratio(self) -> float:
        return self.report.match_ratio if self.report else -1.0


class Backend(Protocol):
    """Something that compiles. `invocations` counts the compiler runs so far. Two threads may use
    it, but it never runs more than one compiler at a time."""

    invocations: int

    def compile_one(self, source: str) -> ObjectUnit: ...

    def compile_each(self, sources: Sequence[str]) -> list[ObjectUnit | CompileError]: ...


@dataclass
class CompilerBackend:
    """A real compiler. In `flags`, `{src}`, `{obj}` and `{tmp}` are as in `CompileJob`. `{src}` may
    stand in `env` instead, where `CL6_MAP` shows the source under the path that the flags name."""

    toolchain: Toolchain
    flags: tuple[str, ...]
    source_name: str = "work.cpp"
    env: Mapping[str, str] = field(default_factory=dict)
    working_dir: Path | None = None
    support_files: tuple[Path, ...] = ()
    timeout_s: float = field(default_factory=lambda: compiler_timeout(30.0))
    temp_root: str | Path = DEFAULT_SHORT_ROOT
    invocations: int = 0
    sealed_files: tuple[SealedText, ...] = ()
    _turn: Lock = field(default_factory=Lock, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        is_mapped = any("{src}" in value for value in self.env.values())
        is_shc = Path(self.toolchain.command[-1]).name.lower() == "shc.exe"
        if (not is_shc and not {"/c", "-c"} & set(self.flags)) or not ("{src}" in self.flags or is_mapped):
            raise ValueError("the flags must compile only (/c or -c), and they or env name {src}")
        if linking := [flag for flag in self.flags if _LINKS.match(flag)]:
            raise ValueError(f"{linking[0]} would link; variants are never linked or run")
        base = self.working_dir or Path(self.temp_root)
        assert_clean_room_path(base)
        for path in flag_paths(self.flags):
            assert_clean_room_path(base / path)
        for path in self.support_files:
            assert_clean_room_path(path)
        for value in self.env.values():
            for part in re.split(r"[;,=]", value):
                if part.strip():
                    refuse_forbidden_names(part)

    def _key(self, sources: Sequence[str]) -> str:
        support = [hash_file(path) for path in self.support_files]
        support += [text.sha256 for text in self.sealed_files]
        return "\0".join([self.toolchain.stamp, *self.flags, *support, *sources])

    def compile_one(self, source: str) -> ObjectUnit:
        """One compiler run for one source, as the project itself would do it."""
        check_source(source)
        with short_temp_dir(self._key([source]), self.temp_root) as folder:
            with self._turn:
                self.invocations += 1
                path = run_compiler(self, source.encode("utf-8", "surrogateescape"), folder)
            return load_object(path, "variant")

    def compile_each(self, sources: Sequence[str]) -> list[ObjectUnit | CompileError]:
        """One compiler run for many files. Each is a unit of its own, so nothing in one can touch
        another, and a source that does not compile leaves the others alone."""
        for source in sources:
            check_source(source)
        is_shc = Path(self.toolchain.command[-1]).name.lower() == "shc.exe"
        if "{src}" not in self.flags or is_shc:  # one file per run
            return FunctionBackend(self.compile_one).compile_each(sources)
        suffix = Path(self.source_name).suffix
        names = [self.source_name, *(f"u{i:03}{suffix}" for i in range(1, len(sources)))]
        files = [str(Path("{tmp}") / name) for name in names]
        # mwcceppc gives up at the first file that fails unless it is told to go on.
        is_mwcc = Path(self.toolchain.command[-1]).name.lower() in ("mwcceppc.exe", "mwccps2.exe", "mwccmips.exe")
        flags = ["-nofail"] if is_mwcc else []
        tmp_dir = "{tmp}/" if (os.name != "nt" or is_wibo_toolchain(self.toolchain)) else "{tmp}\\"
        for flag in self.flags:
            if flag == "{src}":
                flags += files
            else:
                flags.append("{tmp}" if flag == "{obj}" else flag.replace("{obj}", tmp_dir))
        many = _Many(self, tuple(flags))
        with short_temp_dir(self._key(sources), self.temp_root) as folder:
            texts = [source.encode("utf-8", "surrogateescape") for source in sources]
            for name, text in zip(names[1:], texts[1:]):
                (folder / name).write_bytes(text)
            failure = CompileError("the compiler wrote no object for it")
            try:
                with self._turn:
                    self.invocations += 1
                    run_compiler(many, texts[0], folder)
            except CompileError as error:
                failure = error
            return [self._object_of(folder, name, failure) for name in names]

    @staticmethod
    def _object_of(folder: Path, name: str, failure: CompileError) -> ObjectUnit | CompileError:
        for suffix in (".obj", ".o"):
            path = folder / (Path(name).stem + suffix)
            if path.is_file() and not str(failure).startswith("no result after"):
                try:
                    return load_object(path, "variant")
                except FormatError as error:  # cut short
                    return CompileError(str(error))
        return failure


class _Many:
    """A backend with other flags, as `run_compiler` reads it."""

    def __init__(self, backend: CompilerBackend, flags: tuple[str, ...]) -> None:
        self.flags = flags
        for name in (
            "toolchain", "source_name", "env", "working_dir", "support_files", "sealed_files",
            "timeout_s",
        ):  # fmt: skip
            setattr(self, name, getattr(backend, name))


CompileFn = Callable[[str], ObjectUnit]


@dataclass
class FunctionBackend:
    """A backend made of a function that compiles one source."""

    compile_fn: CompileFn
    invocations: int = 0
    _turn: Lock = field(default_factory=Lock, init=False, repr=False, compare=False)

    def compile_one(self, source: str) -> ObjectUnit:
        check_source(source)
        with self._turn:
            self.invocations += 1
            return self.compile_fn(source)

    def compile_each(self, sources: Sequence[str]) -> list[ObjectUnit | CompileError]:
        found: list[ObjectUnit | CompileError] = []
        for source in sources:
            try:
                found.append(self.compile_one(source))
            except CompileError as error:
                found.append(error)
        return found


def judge_alone(backend: Backend, goal: MatchGoal, source: str) -> VariantResult:
    """Compile a source alone, under its real name, and compare it: the verdict that counts."""
    try:
        return VariantResult(source, "single", goal.verify(backend.compile_one(source)))
    except (CompileError, FormatError, SourceError) as error:
        return VariantResult(source, "single", error=str(error))
