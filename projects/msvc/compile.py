"""Any unit of any Visual C++ project, compiled on its own with the project's flags and compared with
the linked program.

The flags come from the project's `compile_commands.json`. What says where outputs go, or which
precompiled header to use, is left out: every compile runs in a folder of its own, and reads the
headers' text. The headers are the project's live ones; make another compiler once they change.
"""
from __future__ import annotations

import base64
import hashlib
import os
import re
import threading
import time
from collections.abc import Callable, Sequence
from concurrent.futures import Future
from dataclasses import dataclass, field
from functools import cached_property, lru_cache
from pathlib import Path
from typing import TypeVar

from compilers.catalogue import CATALOGUE
from compilers.msvc.rich import object_tool
from core.cleanroom import assert_clean_room_path
from core.schema import SliceRecord
from core.short_root import DEFAULT_SHORT_ROOT
from core.stamp import hash_file, short_temp_dir, tree_digest
from core.cxx.unit_lines import aligned
from core.worker.expansion import expansion_refusal
from core.worker.policy import added_refusal
from formats import FormatError, ObjectUnit, load_object
from matching.fast_verify import VerifyReport, verify_object_against_target
from matching.multi_ver import CompileError, CompileJob, Toolchain, run_compiler
from matching.reloc_compare import stated_address, without_local_index
from matching.variant_compile import FunctionBackend, MatchGoal
from projects.base import AdapterError
from projects.msvc.layout import HEADERS, CompileEntry, LinkedProgram, MsvcLayout, compiler_home
from projects.msvc.listing import listing_in
from projects.msvc.target import MsvcTarget, UnitNames, steady_name, with_steady_names
from projects.msvc.witness import UnitTarget

_BINARIES = ("c1.dll", "c1xx.dll", "c2.dll")
_SDK_FOLDERS = ("atl/include", "include", "mfc/include", "PlatformSDK/Include")  # VCVARS32.BAT's order
# Options about files, debug records, precompiled headers and messages.
_LEFT_OUT = frozenset(
    "Fo Fd Fp Fa FA FAc FAs FAcs Fe Fm FR Fr Fi Yc Yu YX Yl Yd Y- ZI Zi Z7 Zd Zo FS Gm Gm- MP c E EP P C "
    "nologo showIncludes".split()
)
_FOLDERS = ("I", "external:I", "imsvc")
# How a report begins what it only could not prove. A symbol's name may hold the same word.
_UNPROVEN = re.compile(r"0x[0-9a-f]+: unproven: ")
_Answer = TypeVar("_Answer")


def toolchain_of(compiler: Path) -> Toolchain:
    """`cl.exe` with the parts of it that shape the code, and the headers that come with it."""
    if not compiler.is_file():
        raise AdapterError(f"the compiler {compiler} is not on this machine")
    parts = tuple(path for name in _BINARIES if (path := compiler.with_name(name)).is_file())
    home = compiler_home(compiler)
    sdk = tuple(path for name in _SDK_FOLDERS if (path := home / name).is_dir())
    return Toolchain((compiler, *parts), sdk)


def compiler_id_of(compiler: Path) -> str | None:
    """The catalogue's name of a `cl.exe`: from the record that it signs an empty unit's object with,
    else from the folder that projects keep it in. None if neither tells."""
    if compiler.is_file():
        return _signed_as(compiler, compiler.stat().st_mtime_ns)
    folder = compiler.parent.parent if compiler.parent.name.lower() == "bin" else compiler.parent
    ending = "/".join(folder.parts[-2:]).casefold()
    known = (i for i, spec in CATALOGUE.items() if ending in map(str.casefold, spec.places))
    return next(known, None)


@lru_cache(maxsize=32)
def _signed_as(compiler: Path, _changed_ns: int) -> str | None:
    target = _nothing("probe", "probe.cpp")
    try:
        job = CompileJob(toolchain_of(compiler), ("/nologo", "/c", "{src}", "/Fo{obj}"), "none", target)
        with short_temp_dir(f"signed {compiler}") as folder:
            tool = object_tool(load_object(run_compiler(job, b"int probe;\n", folder)))
    except (CompileError, FormatError, ValueError):
        return None
    return tool.compiler_id if tool else None


def _nothing(build: str, unit: str) -> SliceRecord:
    """The target of a compile of a whole unit, which is not for any one function."""
    text = base64.b64encode(b"\xc3").decode("ascii")
    return SliceRecord(build, unit, "x86_32", unit, 0, 1, ".text", text)


def shaping_flags(entry: CompileEntry) -> tuple[str, ...]:
    """The flags that shape the code, in the project's order, but for the folders of headers."""
    return tuple(f"/{name}{value}" for name, value in _kept(entry) if name not in _FOLDERS)


def _kept(entry: CompileEntry) -> list[tuple[str, str]]:
    if strays := [value for name, value in entry.options if not name]:
        raise AdapterError(f"{entry.source.name}: {strays[0]!r} is neither a flag nor the source")
    return [(name, value) for name, value in entry.options if name not in _LEFT_OUT]


def standalone_flags(entry: CompileEntry) -> tuple[str, ...]:
    """The flags of a compile in any folder. The folder of the source is searched first, where a
    quoted include would have found its headers."""
    kept = [f"/{name}{value}" for name, value in _kept(entry)]
    beside = entry.source.parent
    if has_headers(beside) and beside not in entry.include_dirs[:1]:
        kept.insert(0, f"/I{beside}")
    return ("/nologo", *kept, "/c", "{src}", "/Fo{obj}")


def has_headers(folder: Path) -> bool:
    return any(one.name.lower().endswith(HEADERS) for one in os.scandir(folder) if one.is_file())


def _is_relative(entry: CompileEntry) -> bool:
    """Whether a flag names a path from the folder that the build runs in."""
    named = [text for name in ("FI", *_FOLDERS) for text in entry.values(name) if not Path(text).is_absolute()]
    return any((entry.directory / text).exists() for text in named)


def standalone_job(entry: CompileEntry, unit: str, build: str, header_stamp: str) -> CompileJob:
    """A compile that any temp folder can run. Without a relative path among the flags it runs there
    too; otherwise in the project's own folder, where `__FILE__` of a header stays what it was."""
    toolchain = toolchain_of(entry.compiler)
    return CompileJob(
        toolchain, standalone_flags(entry), header_stamp, _nothing(build, unit),
        source_name=entry.source.name, env={"INCLUDE": ";".join(map(str, toolchain.sdk_roots))},
        working_dir=entry.directory if _is_relative(entry) else None,
    )  # fmt: skip


def with_own_name(entry: CompileEntry, source: bytes) -> bytes:
    """The source with the path that the project compiles it under, for its `__FILE__`. The numbers
    of its lines stay. Only for a source that needs it: MSVC 6 gives some functions other registers
    if the file starts with a `#line`."""
    name = entry.spelled.replace("\\", "\\\\").encode("mbcs" if os.name == "nt" else "utf-8", "replace")
    return b'#line 1 "%b"\r\n' % name + source


class _Once:
    """The answer to each question, which only the first of those who ask it works out. An error goes
    to those who wait for it, and whoever asks later tries again."""

    def __init__(self) -> None:
        self._known: dict[object, Future] = {}
        self._lock = threading.Lock()

    def __len__(self) -> int:
        return len(self._known)

    def __call__(self, key: object, make: Callable[[], _Answer]) -> _Answer:
        with self._lock:
            future = self._known.get(key)
            if is_mine := future is None:
                future = self._known[key] = Future()
        if is_mine:
            try:
                future.set_result(make())
            except BaseException as error:
                with self._lock:
                    del self._known[key]
                future.set_exception(error)
        return future.result()


@dataclass(frozen=True)
class CompiledUnit:
    """`unit` is None if it did not compile, for the reason in `error`. `data` is the object file.
    `named` tells that the source was given its project's path. `known` is the program as this unit
    sees it."""

    unit: ObjectUnit | None
    job: CompileJob
    error: str = ""
    named: bool = False
    compile_ms: float = 0.0
    data: bytes = field(default=b"", repr=False)
    known: UnitTarget | None = field(default=None, repr=False)

    def seen(self) -> UnitTarget:
        if self.known is None:
            raise CompileError(self.error)
        return self.known

    def needed(self) -> ObjectUnit:
        """The unit with the address in the name of each start-up function, for a comparison."""
        return self.seen().stated


class MsvcUnitCompiler:
    """Compiles the units of one linked program, and each source of a unit once, however many of its
    functions are asked for. Any number of threads may ask."""

    def __init__(
        self, layout: MsvcLayout, program: LinkedProgram | None = None,
        temp_root: str = DEFAULT_SHORT_ROOT, headers: Sequence[Path] = (),
    ) -> None:  # fmt: skip
        if program is None and not layout.programs:
            raise AdapterError(f"{layout.name} has no linked program with a map")
        self.layout, self.program = layout, program or layout.programs[0]
        self.entries = layout.units_of(self.program)
        self._temp_root, self._headers = temp_root, tuple(headers)
        self._jobs, self._compiled, self._refused, self._trees = _Once(), _Once(), _Once(), _Once()
        self._names = _Once()

    @cached_property
    def target(self) -> MsvcTarget:
        return MsvcTarget(self.program, [entry.source for entry in self.entries.values()])

    def names_of(self, unit: str) -> UnitNames:
        entry = self.entry_of(unit)
        return self._names(unit, lambda: self.target.unit(entry.object_name, entry.source))

    @property
    def compiles(self) -> int:
        """How many different sources were compiled."""
        return len(self._compiled)

    def entry_of(self, unit: str) -> CompileEntry:
        try:
            return self.entries[unit]
        except KeyError:
            raise AdapterError(f"{unit} is no unit of {self.program.path.name}") from None

    def source_of(self, unit: str) -> bytes:
        """The project's own source of a unit, as it is now."""
        return assert_clean_room_path(self.entry_of(unit).source).read_bytes()

    def job_of(self, unit: str) -> CompileJob:
        def made() -> CompileJob:
            entry = self.entry_of(unit)
            stamps = [self._trees(root, lambda: _header_digest(root)) for root in self._roots(entry)]
            stamp = hashlib.sha256("\n".join(stamps).encode()).hexdigest()
            return standalone_job(entry, unit, self.program.build_id, stamp)

        return self._jobs(unit, made)

    def _roots(self, entry: CompileEntry) -> tuple[Path, ...]:
        """Every folder that a compile may read headers from, but for the compiler's own."""
        return tuple(dict.fromkeys((entry.source.parent, *entry.include_dirs, *self._headers)))

    def _object(
        self, unit: str, source: bytes, named: bool, job: CompileJob
    ) -> tuple[ObjectUnit, bytes, bool, str]:
        """(the unit, its object file, whether that holds the path of the temp folder, the
        listing if the job writes one)"""
        text = with_own_name(self.entry_of(unit), source) if named else source
        digest = hashlib.sha256(source).hexdigest()
        with short_temp_dir(f"{self.program.path}:{unit}:{digest}", self._temp_root) as folder:
            path = run_compiler(job, text, folder)
            made, data = load_object(path, job.build_id), path.read_bytes()
            listing = listing_in(folder)
        spelled = [folder.name.lower().encode(code) for code in ("ascii", "utf-16le")]
        held = [section.data.lower() for section in made.sections]
        return with_steady_names(made), data, any(here in one for one in held for here in spelled), listing

    def _compile(self, unit: str, source: bytes, named: bool | None = None) -> CompiledUnit:
        job, started = self.job_of(unit), time.perf_counter()
        try:
            made, data, has_place, _ = self._object(unit, source, bool(named), job)
            if named is None and has_place:
                made, data, *_ = self._object(unit, source, named := True, job)
        except (CompileError, FormatError) as error:
            spent = (time.perf_counter() - started) * 1000
            return CompiledUnit(None, job, str(error), bool(named), spent)
        spent = (time.perf_counter() - started) * 1000
        known = UnitTarget(
            self.names_of(unit), made, lambda change: self._object(unit, source, bool(named), change(job))[::3]
        )
        return CompiledUnit(made, job, "", bool(named), spent, data, known)

    def compile(self, unit: str, source: bytes, named: bool | None = None) -> CompiledUnit:
        """`named` tells whether the source is given its project's path. By default it is if the
        object would else hold that of the temp folder."""
        key = unit, hashlib.sha256(source).hexdigest(), named
        return self._compiled(key, lambda: self._compile(unit, source, named))

    # --- the comparison ------------------------------------------------------------------------

    def goal(
        self, unit: str, symbol: str, source: bytes | None = None, named: bool | None = None
    ) -> MatchGoal:
        """What the permuter has to reach for a function. The names of the unit's own variables are
        those of `source`, or of the project's source."""
        source, symbol = self.source_of(unit) if source is None else source, steady_name(symbol)
        seen = self.compile(unit, source, named).seen()
        va, size = seen.place(symbol)
        return MatchGoal(seen.for_function(symbol), symbol, va, size)

    def backend(self, unit: str) -> FunctionBackend:
        """What compiles the variants of a unit for the permuter. None of them is kept."""
        def compiled(text: str) -> ObjectUnit:
            return self._compile(unit, text.encode("utf-8", "surrogateescape")).needed()

        return FunctionBackend(compiled)

    def verify(self, unit: str, symbol: str, source: bytes) -> VerifyReport:
        """`CompileError` if the source does not compile, `FormatError` if either side lacks the
        function.

        MSVC 6 gives some functions other registers after a `#line`, and projects do restore lost
        line numbers with it. So a function of the right size is also looked for with one.
        """
        return self._judged(unit, symbol, source)[0]

    def _judged(self, unit: str, symbol: str, source: bytes) -> tuple[VerifyReport, bool]:
        """The report, and whether the object that it is of was `named`."""
        report, named = self._verify(unit, symbol, source), self.compile(unit, source).named
        if not (report.verified or named) and report.compiled_size == report.target_size:
            try:  # a start-up function `_$E<n>` may be named by its address in only one of the two
                other = self._verify(unit, symbol, source, True)
            except FormatError:
                return report, named
            return (other, True) if other.verified else (report, named)
        return report, named

    def _verify(
        self, unit: str, symbol: str, source: bytes, named: bool | None = None
    ) -> VerifyReport:
        compiled = self.compile(unit, source, named).needed()
        goal = self.goal(unit, symbol, source, named)
        return verify_object_against_target(
            goal.target, compiled, goal.symbol, target_symbol=without_local_index(goal.symbol),
            va=goal.va, size=goal.size,
        )  # fmt: skip

    def linked_functions(self, unit: str, source: bytes) -> list[str]:
        """The functions that the program has from this unit. An inline one that several units hold
        is in the program once, from the unit that the map names."""
        own = self.names_of(unit).own
        addresses = {va for vas in own.values() for va in vas}
        return [
            symbol.name for symbol in self.compile(unit, source).needed().symbols
            if symbol.is_function and symbol.section_index is not None and symbol.size
            and (without_local_index(symbol.name) in own or stated_address(symbol.name) in addresses)
        ]  # fmt: skip

    def refusals(self, unit: str, symbol: str, source: bytes, before: bytes) -> str | None:
        """Why a unit may not count, or None: whatever differs from the unit `before`, apart from the
        function `symbol`."""
        if source == before:  # nobody wrote anything
            return None
        symbol = steady_name(symbol)
        texts = (hashlib.sha256(text).hexdigest() for text in (source, before))
        return self._refused(
            (unit, symbol, *texts), lambda: self._refusal(unit, symbol, source, before)
        )

    def _refusal(self, unit: str, symbol: str, source: bytes, before: bytes) -> str | None:
        if why := added_refusal(source, before):
            return why
        try:  # the object to look into is the one that `verify` accepted
            named = self._judged(unit, symbol, source)[1]
        except (CompileError, FormatError):
            named = None
        made = self.compile(unit, source, named)
        was = self.compile(unit, aligned(before, source), made.named)
        for what, one in (("the unit", made), ("the unit as it was before", was)):
            if one.unit is None:
                return f"{what} does not compile: {one.error[-300:]}"
        if other := made.seen().misplaced(symbol, was.seen(), symbol):
            return f"{symbol} refers to {other}, which the program has elsewhere"
        headers = [*self._roots(self.entry_of(unit)), *made.job.toolchain.sdk_roots]
        digest = hashlib.sha256(source + b"\0" + before).hexdigest()
        key = f"audit {self.program.path}:{unit}:{symbol}:{digest}"

        def is_proven(name: str) -> bool:
            """Of a function whose text is the same as before: what its variables are called need
            not be proven of it, only that nothing is known to be wrong."""
            try:
                if self.names_of(unit).lacks(name):
                    return True
                report = self._verify(unit, name, source, made.named)
            except FormatError:
                return False
            is_open = all(map(_UNPROVEN.match, report.reloc_mismatches))
            return report.exact_bytes and is_open and not made.seen().misplaced(name, was.seen(), symbol)

        with short_temp_dir(key, self._temp_root) as folder:
            return expansion_refusal(
                made.job, source, folder, headers=headers, unit=made.unit, symbol=symbol,
                baseline_source=before, baseline_unit=was.unit, is_proven=is_proven,
            )  # fmt: skip


def _header_digest(root: Path) -> str:
    """What the headers in and below a folder say. Files of other kinds are left out unless they have
    no ending at all, as the headers of the C++ library have none."""
    files = {}
    for here, _, names in os.walk(root):
        for name in names:
            path = Path(here, name)
            if name.lower().endswith(HEADERS) or not path.suffix:
                files[path.relative_to(root).as_posix()] = hash_file(path)
    return tree_digest(files)
