"""Run the Xbox 360's C++ compiler and linker on source text, in a short temporary folder.

`/GL` leaves code generation to the linker. For such code the unit is linked by itself against
stand-ins for everything that it does not define, and the DLL that comes out is only ever read.

Debug data goes into the object (/Z7). With /Zi the compiler would start `mspdbsrvx.exe`, which
stays behind with the output handles open. The linker of 16.00 starts it whenever it generates
code, so each program runs in a job that ends with it, and asks for a server of its own.
"""
from __future__ import annotations

import itertools
import os
import re
import shutil
import subprocess
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterable, Iterator, Mapping, Sequence

from compilers.catalogue import CATALOGUE
from compilers.registry import CompilerRegistry, load_registry
from compilers.x360_stand_ins import SOURCE as _STAND_INS, missing_names, reach_of, stand_in_object
from compilers.x360_statics import with_static_variables
from compilers.x360_units import merged_unit
from core.cleanroom import assert_clean_room_path
from core.process_tree import SUSPENDED, ProcessTree
from core.stamp import compiler_identity_stamp, short_temp_dir
from formats.coff_object import parse_coff_object
from formats.coff_ppc import LTCG_MAGIC
from formats.object_unit import ObjectUnit
from formats.xenon_pdata import MILLICODE_NAMES
from formats.xenon_pe import LOAD_BASE
from matching.multi_ver import CompileError, CompilerUnavailable

FAMILY = "msvc_xenon"
# Where the compilers and the development kits are when no configuration names a folder.
DEFAULT_ROOTS = (Path("C:/Tools/decomp/compilers-20251118-x"), Path("C:/Projects/Phangrade"))
FIXED_FLAGS = ("/nologo", "/c", "/Z7", "/showIncludes", "/D_XBOX")  # the kit's headers stop without _XBOX
_HEADERS, _SOURCES = "i", "s"  # apart, so that `#include` only finds a header by its own name
_INCLUDED = re.compile(r"^Note: including file:[ \t]*(.*?)[ \t]*\r?(?:\n|\Z)", re.M)
_UNIT, _MAP, _DLL, _PDB = "unit", "out.map", "out.dll", "out.pdb"
_FLAG = re.compile(
    r"/(?:O[12xdstiygb][0-9a-z-]*|O[uzc]|G(?:[yLSFRXT]-?|[defrzAZ]|s\d*)|fp:(?:fast|precise|strict|except-?)"
    r"|EH[a-z-]+|QV[A-Z0-9]+|Q[a-z][A-Za-z0-9-]*|Z7|Zp(?:1|2|4|8|16)?|Z[ael]|Zc:(?:wchar_t|forScope|auto|trigraphs)-?|J|W[0-4Xx]|wd\d+|T[CP]"
    r"|D[A-Za-z_][A-Za-z0-9_]*(?:=[A-Za-z0-9_.]*)?|U[A-Za-z_][A-Za-z0-9_]*|vm[a-z]|arch:[A-Za-z0-9]+)"
)
_LINK_FLAGS = (
    "/NOLOGO", "/DLL", "/NOENTRY", "/NODEFAULTLIB", "/OPT:NOREF", "/OPT:NOICF",
    "/INCREMENTAL:NO", "/FIXED:NO", f"/BASE:{LOAD_BASE:#x}", f"/MAP:{_MAP}", f"/OUT:{_DLL}",
    "/MACHINE:PPCBE", "/XEX:NO", "/DEBUG", f"/PDB:{_PDB}",
)  # fmt: skip
_HEADER_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,60}")
_UNRESOLVED = re.compile(r"LNK20(?:01|19): unresolved external symbol (?:\"[^\"]*\" \()?([^\s\")]+)")
_LINK_ATTEMPTS = 3
_RUNNING = threading.BoundedSemaphore(2)  # compilers and linkers at a time, whoever starts them
_counter = itertools.count()


@dataclass(frozen=True)
class XenonCompiler:
    compiler_id: str
    folder: Path
    files: tuple[Path, ...]  # cl.exe first
    kit: Path | None  # the development kit whose headers are searched
    includes: tuple[Path, ...] = ()
    libraries: tuple[Path, ...] = ()
    stamp: str = ""

    @property
    def build(self) -> int:
        return int(self.compiler_id.rsplit("_", 1)[1])


@dataclass(frozen=True)
class Compiled:
    data: bytes
    log: str
    command: tuple[str, ...]
    compiler_id: str = ""
    headers: frozenset[str] = frozenset()  # those of the project that the compiler has read

    @property
    def is_ltcg(self) -> bool:
        return self.data.startswith(LTCG_MAGIC)

    def unit(self, binary_id: str = "", build_id: str = "") -> ObjectUnit:
        """Raises LtcgObjectError for an object of /GL."""
        return parse_coff_object(self.data, binary_id, build_id)


@dataclass(frozen=True)
class LinkedUnit:
    """What the linker made of objects and of stand-ins for all that they lack. For a /GL object
    `plain` is the same source without /GL, and `others` are the same for the units beside it. The
    map has the static variables too."""

    dll: bytes
    map_text: str
    plain: Compiled
    log: str
    stand_ins: tuple[str, ...]
    others: tuple[Compiled, ...] = ()

    def unit(self) -> ObjectUnit:
        """All of the source, as if it were one object."""
        return merged_unit([own.unit() for own in (self.plain, *self.others)])


def x360_compiler_ids() -> list[str]:
    return [name for name, spec in CATALOGUE.items() if spec.family == FAMILY]


def x360_registry(workspace: str | os.PathLike[str] | None = None) -> CompilerRegistry:
    """The registry of this machine, which also looks in the folders above."""
    found = load_registry(workspace)
    return CompilerRegistry(found.compilers, (*found.roots, *DEFAULT_ROOTS), found.wrapper)


def _kits(compiler_id: str, roots: Iterable[Path]) -> list[Path]:
    wanted = CATALOGUE[compiler_id].headers
    folders = [Path(root) / kit for kit in wanted for root in roots]
    return [folder for folder in folders if (folder / "include/xbox").is_dir()]


def find_compiler(
    compiler_id: str, xdk: str | None = None, registry: CompilerRegistry | None = None
) -> tuple[XenonCompiler | None, str]:
    """The compiler, or None and the reason. `xdk` names another development kit than its own.

    Raises KeyError for an unknown compiler and ValueError for a kit that is not installed."""
    spec = CATALOGUE[compiler_id]
    if spec.family != FAMILY:
        raise KeyError(f"{compiler_id} is not an Xbox 360 compiler")
    registry = registry or x360_registry()
    kits = _kits(compiler_id, registry.roots)
    if xdk is not None:
        beside = {Path(root) / kit for name in x360_compiler_ids()
                  for kit in CATALOGUE[name].headers for root in registry.roots}  # fmt: skip
        named = [path for path in sorted(beside) if path.name == xdk and path.is_dir()]
        if not named:
            raise ValueError(f"no development kit {xdk!r} is installed")
        kits = [named[0], *(kit for kit in kits if kit != named[0])]
    resolved = registry.resolve(compiler_id)
    if resolved.kind != "local" or resolved.toolchain is None:
        return None, resolved.reason or f"{compiler_id} is only available as {resolved.kind}"
    files = tuple(map(Path, resolved.toolchain.binaries))
    includes = [kits[0] / "include/xbox", kits[0] / "include/win32"] if kits else []
    includes += [kit / "include/xbox" for kit in kits[1:2]]  # for what the first one lacks
    includes = [assert_clean_room_path(path) for path in includes if path.is_dir()]
    libraries = [kit / "lib/xbox" for kit in kits[:1] if (kit / "lib/xbox").is_dir()]
    return XenonCompiler(
        compiler_id,
        files[0].parent,
        files,
        kits[0] if kits else None,
        tuple(includes),
        tuple(libraries),
        compiler_identity_stamp(files),
    ), ""


def installed_compilers(
    registry: CompilerRegistry | None = None,
) -> tuple[list[XenonCompiler], dict[str, str]]:
    """Every Xbox 360 compiler that can run here, and why the others cannot."""
    registry, found, missing = registry or x360_registry(), [], {}
    for name in x360_compiler_ids():
        compiler, reason = find_compiler(name, registry=registry)
        if compiler:
            found.append(compiler)
        else:
            missing[name] = reason
    return found, missing


def check_flags(flags: Sequence[str]) -> None:
    """Flags may only choose how code is made: none names a file, and none starts a server."""
    for flag in flags:
        if flag.startswith(("/Zi", "/ZI", "/Fd")):
            raise ValueError(f"{flag} would start mspdbsrvx.exe; debug data is in the object, /Z7")
        if not _FLAG.fullmatch(flag):
            raise ValueError(f"flag {flag!r} is not allowed for an Xbox 360 compiler")


def unit_name(number: int) -> str:
    """What a source is called in the folder, by its place among those that are linked together."""
    return f"{_UNIT}{number or ''}"


@dataclass
class Stage:
    """A folder for one compile after another."""

    compiler: XenonCompiler
    folder: Path
    timeout_s: float = 120.0
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def compile(
        self,
        source: str | bytes,
        flags: Sequence[str] = (),
        headers: Mapping[str, str | bytes] | None = None,
        *,
        is_c: bool = False,
        unit: str = _UNIT,
    ) -> Compiled:
        """`headers` are by the name in `#include`, and `unit` is what the file is called. Raises
        CompileError with the messages, or CompilerUnavailable if the compiler itself fails."""
        check_flags(flags)
        with self._lock:
            return self._compile(source, flags, headers or {}, is_c, unit)

    def compile_ltcg_harness(
        self,
        source: str | bytes,
        flags: Sequence[str] = (),
        headers: Mapping[str, str | bytes] | None = None,
        *,
        is_c: bool = False,
        others: Sequence[tuple[str | bytes, bool]] = (),
    ) -> LinkedUnit:
        """Have the linker generate the code of the unit and of `others`, which are (source, whether
        it is C), with stand-ins for what none of them defines."""
        plain_flags = [flag for flag in flags if flag != "/GL"]
        check_flags(plain_flags)
        sources = [(own, is_own_c, unit_name(at)) for at, (own, is_own_c) in enumerate([(source, is_c), *others])]
        with self._lock:
            plain = [self._compile(own, plain_flags, headers or {}, *rest) for own, *rest in sources]
            made = [self._compile(own, [*plain_flags, "/GL"], headers or {}, *rest) for own, *rest in sources]
            if not all(own.is_ltcg for own in made):
                raise CompileError(f"{self.compiler.compiler_id}: /GL made an ordinary object")
            return self._link([own.data for own in made], plain)

    def link_plain(self, compiled: Compiled) -> LinkedUnit:
        """Link an ordinary object alone with stand-ins: a small program with known contents."""
        with self._lock:
            return self._link([compiled.data], [compiled])

    def _link(self, objects: Sequence[bytes], plain: Sequence[Compiled]) -> LinkedUnit:
        flags = [*_LINK_FLAGS, *(["/LTCG"] if objects[0].startswith(LTCG_MAGIC) else [])]
        names = [f"{unit_name(at)}.obj" for at in range(len(objects))]
        for name, data in zip(names, objects):
            (self.folder / name).write_bytes(data)
        unit = merged_unit([own.unit() for own in plain])
        functions, variables = missing_names(unit)
        functions |= MILLICODE_NAMES
        reach = reach_of(unit)
        made = [self.folder / name for name in (_DLL, _MAP, _PDB)]
        for _ in range(_LINK_ATTEMPTS):
            for path in made:
                path.unlink(missing_ok=True)
            (self.folder / _STAND_INS).write_bytes(stand_in_object(functions, variables, reach))
            code, log = self._run("link.exe", [*flags, *names, _STAND_INS])
            if not code and all(path.is_file() for path in made):
                dll, listing, database = (path.read_bytes() for path in made)
                text = with_static_variables(listing.decode("latin-1"), database, unit, dll)
                return LinkedUnit(dll, text, plain[0], log, tuple(sorted(functions | variables)), tuple(plain[1:]))
            # The linker's code generator may call a helper that the compiler's did not.
            more = set(_UNRESOLVED.findall(log)) - functions - variables
            if not more:
                break
            functions |= more
        name = self.compiler.compiler_id
        raise CompileError(f"{name}: link.exe: exit code {code}: {log[-2000:]}", log)

    def _compile(
        self, source: str | bytes, flags: Sequence[str], headers: Mapping[str, str | bytes], is_c: bool,
        unit: str = _UNIT,
    ) -> Compiled:  # fmt: skip
        made = self.folder / f"{unit}.obj"
        made.unlink(missing_ok=True)
        code, log, command, read = self._compiler(source, [*flags, f"/Fo..\\{made.name}"], headers, is_c, unit)
        if code or not made.is_file():
            compiler = self.compiler.compiler_id
            raise CompileError(f"{compiler}: exit code {code}: {log[-2000:]}", log)
        return Compiled(made.read_bytes(), log, command, self.compiler.compiler_id, read)

    def preprocess(
        self, source: str, flags: Sequence[str], headers: Mapping[str, str], is_c: bool, unit: str = _UNIT
    ) -> str:
        """What the compiler reads once it has replaced every macro, with a `#line` for each file."""
        check_flags(flags)
        with self._lock:
            made = self.folder / "text.i"  # /P writes the same, but 16.00 takes 15 times as long for it
            code, log, *_ = self._compiler(source, [*flags, "/E"], headers, is_c, unit, made)
            text = made.read_bytes().decode("latin-1").replace("\r\n", "\n")
            made.unlink()
            if code:
                raise CompileError(f"{self.compiler.compiler_id}: /E: exit code {code}: {log[-2000:]}", log)
            return text

    def _compiler(
        self, source: str | bytes, flags: Sequence[str], headers: Mapping[str, str | bytes], is_c: bool, unit: str,
        into: Path | None = None,
    ) -> tuple[int, str, tuple[str, ...], frozenset[str]]:
        """(exit code, messages, command, the project's headers that it has read)."""
        self._write(headers)
        folder, name = self.folder / _SOURCES, f"{unit}.{'c' if is_c else 'cpp'}"
        folder.mkdir(exist_ok=True)
        (folder / name).write_bytes(_text(source))
        command = [*FIXED_FLAGS, *flags, f"/I..\\{_HEADERS}", name]
        code, log = self._run("cl.exe", command, folder, into)
        return code, _INCLUDED.sub("", log), tuple(command), self._headers_read(log, folder)

    def name_of(self, file: str) -> tuple[str, bool]:
        """(name, whether it is the project's) of a file that the compiler names; else its path."""
        path = (self.folder / _SOURCES / file).resolve()
        for folder in (_HEADERS, _SOURCES):
            if path.is_relative_to(own := (self.folder / folder).resolve()):
                return path.relative_to(own).as_posix(), True
        return str(path), False

    def _headers_read(self, log: str, folder: Path) -> frozenset[str]:
        """The project's headers that the compiler names. Raises CompileError for a file that is
        neither one of these nor the kit's: nobody has looked at it."""
        found, kit = set(), [path.resolve() for path in (self.folder / _HEADERS, *self.compiler.includes)]
        for file in dict.fromkeys(_INCLUDED.findall(log)):
            if not any((folder / file).resolve().is_relative_to(place) for place in kit):
                raise CompileError(f"{file} is no header of the project or of the development kit", log)
            name, is_own = self.name_of(file)
            if is_own:
                found.add(name)
        return frozenset(found)

    def _write(self, headers: Mapping[str, str | bytes]) -> None:
        shutil.rmtree(self.folder / _HEADERS, ignore_errors=True)
        (self.folder / _HEADERS).mkdir()
        for name, content in headers.items():
            parts = PurePosixPath(name).parts
            if not parts or not all(_HEADER_NAME.fullmatch(part) for part in parts):
                raise ValueError(f"{name!r} is not a plain relative header name")
            path = self.folder / _HEADERS / Path(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(_text(content))

    def environment(self) -> dict[str, str]:
        """Only what the compiler needs, so that nothing of this machine changes its code."""
        tools, found = self.compiler.folder, {}
        found |= {name: os.environ[name] for name in ("SystemRoot", "windir") if name in os.environ}
        return found | {
            "PATH": f"{tools}{os.pathsep}{tools / '1033'}",
            "INCLUDE": os.pathsep.join(map(str, self.compiler.includes)),
            "LIB": os.pathsep.join(map(str, self.compiler.libraries)),
            "TEMP": str(self.folder),
            "TMP": str(self.folder),
            "_MSPDBSRV_ENDPOINT_": self.folder.name,
        }

    def _run(
        self, program: str, arguments: Sequence[str], folder: Path | None = None, into: Path | None = None
    ) -> tuple[int, str]:
        """The exit code and the messages. Whatever the program started ends with it. What it writes
        that is no message goes to `into`, where that is given: a message could split a word there."""
        path, name = self.folder / "log.txt", f"{self.compiler.compiler_id} {program}"
        # A pipe would stay open in a server that outlives it.
        with _RUNNING, open(into or path, "wb") as output, open(path if into else os.devnull, "wb") as messages:
            try:
                process = subprocess.Popen(
                    [str(self.compiler.folder / program), *arguments],
                    cwd=folder or self.folder,
                    env=self.environment(),
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=messages if into else subprocess.STDOUT,
                    shell=False,
                    creationflags=SUSPENDED,  # the linker can start a server at once
                )
            except OSError as error:
                raise CompilerUnavailable(f"{name} cannot start: {error}") from error
            tree = ProcessTree(process, self.folder)
            try:
                tree.resume()
                code = process.wait(timeout=self.timeout_s)
            except BaseException as error:
                tree.kill()
                if not isinstance(error, subprocess.TimeoutExpired):
                    raise
                text = f"{name}: no result after {self.timeout_s:g} s"
                raise CompilerUnavailable(text) from None
            finally:
                tree.close()
        return code, path.read_bytes().decode("latin-1").strip()


def _text(text: str | bytes) -> bytes:
    data = text if isinstance(text, bytes) else text.encode("utf-8")
    return data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


@contextmanager
def staged(compiler: XenonCompiler, timeout_s: float = 120.0) -> Iterator[Stage]:
    """A folder of its own for `compiler`, which is deleted afterwards."""
    with short_temp_dir(f"x360-{compiler.compiler_id}-{os.getpid()}-{next(_counter)}") as folder:
        yield Stage(compiler, folder, timeout_s)
