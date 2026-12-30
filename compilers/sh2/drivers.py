"""Run Hitachi's SHC and GNU C for SuperH on C text, in a short temporary folder.

SHC 5.0 keeps the paths that it hands to its stages in a buffer of about 128 characters and fails
with `3320 (F)` when they do not fit. The GNU driver finds its stages by a prefix, not by where it
is. The tools and their headers share a short, process-private read-only installation.
Each stage has a separate working directory for the source, game headers and all outputs.
Only compilers are started here, never what they make.
"""
from __future__ import annotations

import atexit
import os
import re
import shutil
import subprocess
import threading
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Iterator, Mapping, Sequence

from compilers.catalogue import CATALOGUE
from compilers.registry import CompilerRegistry, load_registry
from core.cleanroom import assert_clean_room_path
from core.run_scope import compiler_timeout
from core.worker.sandbox_exec import SandboxExec
from core.stamp import compiler_identity_stamp, hash_file, short_temp_dir, tree_digest
from formats import FormatError, ObjectUnit
from formats.elf import MAGIC as ELF_MAGIC, parse_elf_object
from formats.sh_coff import is_sh_coff, parse_sh_coff_object
from formats.sysrof import is_sysrof, parse_sysrof_object
from matching.multi_ver import CompileError, CompilerUnavailable

# Where the compilers are when no configuration names a folder, the first one first.
DEFAULT_ROOTS = (
    Path("C:/Tools/sh2-compilers"), Path("C:/Projects/Phangrade"), Path("C:/Tools/shc-releases"),
)  # fmt: skip
FAMILIES = ("shc", "gnu_sh")
# The CPUs and the byte order of the Saturn, the default first. A default never stands beside another
# choice: GNU C makes code for the SH-2 when `-m2` is anywhere among its flags, before or after `-m1`.
TARGETS = {
    "shc": (("-cpu=sh2", "-cpu=sh1"), ("-endian=big",)),
    "gnu_sh": (("-m2", "-m1"), ("-mb",)),
}
FIXED_FLAGS = {name: tuple(group[0] for group in groups) for name, groups in TARGETS.items()}
DREAMCAST_SHC_FLAGS = (
    "-cpu=sh4", "-endian=little", "-fpu=single", "-division=cpu", "-round=nearest",
    "-pic=0", "-macsave=0", "-optimize=1", "-size", "-string=const", "-section=p=P,c=C,d=D,b=B",
)  # fmt: skip
MAX_FOLDER = 32
_TOOLS, _HEADERS, _SYSTEM, _SCRATCH = "b", "i", "h", "t"
# From a folder that has the headers of a whole kit too, only what belongs to the compiler
_FROM_KIT = {"Include": ("machine.h", "mathf.h")}
_SOURCE, _OBJECT = "work.c", "work.obj"
_FLAG = re.compile(r"-[A-Za-z][A-Za-z0-9_=,.+-]*")
# Flags that name other files, or that change which file or language is compiled.
_REFUSED_FLAG = re.compile(
    r"-(?:o|object|ob|sub|subcommand|listfile|l|c|S|E|P|M\w*|B.*|I.*|x.*|save-temps|pipe|specs.*"
    r"|include|imacros|i[a-z]+prefix|isystem|Wa,.*|Wp,.*|v|preprocessor|code=.*)(?:=.*)?"
)
# Whatever chooses a CPU or a byte order. SHC takes short names and capitals too: `-CP=SH4`. GCC 2.6.3
# takes `-m3` without a word and makes code for the SH-1.
# Include empty and malformed selectors while leaving options like -mbsr and -mspace alone.
_TARGET_FLAG = re.compile(
    r"-m(?:[^a-z].*|(?:sh|cpu|arch|big|little).*|[bl](?:[^a-z].*)?)?|-(?:cp|en).*", re.IGNORECASE
)
_HEADER_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,30}")


@dataclass(frozen=True)
class Sh2Compiler:
    compiler_id: str
    family: str
    files: tuple[Path, ...]  # the program to start first; a later file replaces one of its name
    stamp: str = ""
    headers: tuple[tuple[str, Path], ...] = ()  # its own, by the name in `#include <...>`

    def dreamcast_flags(self, *, align16: bool = False) -> tuple[str, ...]:
        """Pass as `fixed=compiler.dreamcast_flags()` to replace the default SH-2 target."""
        if self.family != "shc":
            raise ValueError("the Dreamcast SHC profile requires SHC")
        return DREAMCAST_SHC_FLAGS + (("-align16",) if align16 else ())


@dataclass(frozen=True)
class Compiled:
    data: bytes
    log: str
    command: tuple[str, ...]
    compiler_id: str = ""

    def unit(self, binary_id: str = "", build_id: str = "") -> ObjectUnit:
        return parse_sh_object(self.data, binary_id, build_id)


def parse_sh_object(data: bytes, binary_id: str = "", build_id: str = "") -> ObjectUnit:
    """An object in one of the three formats of SuperH compilers."""
    for matches, parse in (
        (data.startswith(ELF_MAGIC), parse_elf_object),
        (is_sysrof(data), parse_sysrof_object),
        (is_sh_coff(data), parse_sh_coff_object),
    ):
        if matches:
            return parse(data, binary_id, build_id)
    raise FormatError("not an object of a SuperH compiler")


def sh2_compiler_ids() -> list[str]:
    return [name for name, spec in CATALOGUE.items() if spec.family in FAMILIES]


def sh2_registry(workspace: str | os.PathLike[str] | None = None) -> CompilerRegistry:
    """The registry of this machine, which also looks in the folders above."""
    found = load_registry(workspace)
    return CompilerRegistry(found.compilers, (*found.roots, *DEFAULT_ROOTS), found.wrapper)


def find_compiler(
    compiler_id: str, registry: CompilerRegistry | None = None
) -> tuple[Sh2Compiler | None, str]:
    """The compiler, or None and the reason. Raises KeyError for an unknown name."""
    spec = CATALOGUE[compiler_id]
    if spec.family not in FAMILIES:
        raise KeyError(f"{compiler_id} is not a SuperH compiler")
    registry = registry or sh2_registry()
    resolved = registry.resolve(compiler_id)
    if resolved.kind != "local" or resolved.toolchain is None:
        return None, resolved.reason or f"{compiler_id} is only available as {resolved.kind}"
    files = resolved.toolchain.binaries
    bases = (Path(files[0]).parent, *registry.roots)
    headers = _own_headers([Path(base) / folder for folder in spec.headers for base in bases])
    stamp = compiler_identity_stamp(files)
    if headers:
        # sdk_roots accepts directories only. Hash the exact tree staged after include resolution.
        includes = tree_digest({name: hash_file(path) for name, path in headers})
        stamp = tree_digest({"compiler": stamp, "headers": includes})
    return Sh2Compiler(compiler_id, spec.family, tuple(files), stamp, headers), ""


def _own_headers(folders: Sequence[Path]) -> tuple[tuple[str, Path], ...]:
    """The headers in those of `folders` that are there; of two with one name, the first."""
    found: dict[str, Path] = {}
    for folder in folders:
        if folder.is_dir():
            assert_clean_room_path(folder)
            wanted = _FROM_KIT.get(folder.name)
            for path in sorted(folder.rglob("*.h") if wanted is None else map(folder.joinpath, wanted)):
                if path.is_file():
                    found.setdefault(path.relative_to(folder).as_posix(), path)
    return tuple(sorted(found.items()))


def installed_compilers(
    registry: CompilerRegistry | None = None,
) -> tuple[list[Sh2Compiler], dict[str, str]]:
    """Every SuperH compiler that can run here, and why the others cannot."""
    registry, found, missing = registry or sh2_registry(), [], {}
    for name in sh2_compiler_ids():
        compiler, reason = find_compiler(name, registry)
        if compiler:
            found.append(compiler)
        else:
            missing[name] = reason
    return found, missing


def check_flags(flags: Sequence[str], family: str | None = None, *, allow_dreamcast: bool = False) -> None:
    """Flags may only choose how code is made: none names a file or a folder. The CPU must be one of
    the Saturn's, the byte order big, and neither given in two ways. Without `family`, the flags of
    either one will do. Opt-in Dreamcast SH-4 SHC profiles pass `allow_dreamcast=True`."""
    groups = [group for name in ([family] if family else FAMILIES) for group in TARGETS[name]]
    if allow_dreamcast and family in (None, "shc"):
        groups = [(*g, "-cpu=sh4") if "-cpu=sh2" in g else (*g, "-endian=little") if "-endian=big" in g else g for g in groups]
    for flag in flags:
        if not _FLAG.fullmatch(flag) or _REFUSED_FLAG.fullmatch(flag):
            raise ValueError(f"flag {flag!r} is not allowed for a SuperH compiler")
        if _TARGET_FLAG.fullmatch(flag) and not any(flag in group for group in groups):
            known = ", ".join(known for group in groups for known in group)
            raise ValueError(f"flag {flag!r} is not for the Saturn, which has {known}")
    for group in groups:
        if len(given := sorted(set(group) & set(flags))) > 1:
            raise ValueError(f"flags {' and '.join(given)} contradict each other")


def dreamcast_profile(family: str, flags: Sequence[str]) -> bool:
    """Only the complete SHC profile opts in to the little-endian target."""
    return family == "shc" and set(DREAMCAST_SHC_FLAGS) <= set(flags)


def full_flags(family: str, flags: Sequence[str], fixed: Sequence[str] | None = None) -> tuple[str, ...]:
    """All flags of a command: the CPU and the byte order first, each once, then the others. What
    `flags` do not choose is the default, or is left to the compiler if `fixed` is given."""
    dreamcast = fixed is not None and dreamcast_profile(family, fixed)
    check_flags([*(fixed or ()), *flags], family, allow_dreamcast=dreamcast)
    if fixed is not None:
        return (*fixed, *flags)
    chosen = [next((f for f in group if f in flags), group[0]) for group in TARGETS[family]]
    return (*chosen, *(flag for flag in flags if flag not in chosen))


@dataclass
class Stage:
    """A compiler with its files in place, for one compile after another."""

    compiler: Sh2Compiler
    folder: Path
    timeout_s: float | None = None
    installation: Path | None = None
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)

    def __post_init__(self) -> None:
        if self.timeout_s is None:
            self.timeout_s = compiler_timeout(60.0)

    def compile(
        self,
        source: str | bytes,
        flags: Sequence[str] = (),
        headers: Mapping[str, str | bytes] | None = None,
        *,
        fixed: Sequence[str] | None = None,
    ) -> Compiled:
        """`headers` are by the name in `#include`. `flags` may choose the SH-1 (`-m1`,
        `-cpu=sh1`) in place of the SH-2. `fixed` replaces the defaults for both CPU and byte order.

        Raises CompileError with the messages, or CompilerUnavailable if the compiler fails."""
        every = full_flags(self.compiler.family, flags, fixed)
        with self._lock:
            self._write(source, headers or {})
            command = self._command(every)
            code, log = self._run(command)
            made = self.folder / _OBJECT
            if code or not made.is_file():
                raise CompileError(f"{self.compiler.compiler_id}: exit code {code}: {log}", log)
            return Compiled(made.read_bytes(), log, tuple(command[1:]), self.compiler.compiler_id)

    def _write(self, source: str | bytes, headers: Mapping[str, str | bytes]) -> None:
        for name in (_HEADERS, _SCRATCH):
            shutil.rmtree(self.folder / name, ignore_errors=True)
            (self.folder / name).mkdir()
        (self.folder / _OBJECT).unlink(missing_ok=True)
        (self.folder / _SOURCE).write_bytes(self._text(source))
        for name, content in headers.items():
            parts = PurePosixPath(name).parts
            if not parts or not all(_HEADER_NAME.fullmatch(part) for part in parts):
                raise ValueError(f"{name!r} is not a plain relative header name")
            path = self.folder / _HEADERS / Path(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(self._text(content))

    def _text(self, text: str | bytes) -> bytes:
        """SHC reads lines as Windows ends them; the programs of Cygwin do not."""
        data = text if isinstance(text, bytes) else text.encode("utf-8")
        data = data.replace(b"\r\n", b"\n")
        return data.replace(b"\n", b"\r\n") if self.compiler.family == "shc" else data

    def _command(self, flags: Sequence[str]) -> list[str]:
        program = str((self.installation or self.folder) / _TOOLS / self.compiler.files[0].name)
        if self.compiler.family == "shc":
            # SHC treats the dash in dp-... as another option. SHC_INC follows -include.
            return [program, _SOURCE, *flags, f"-include={_HEADERS}", f"-object={_OBJECT}"]
        system = os.path.relpath((self.installation or self.folder) / _SYSTEM, self.folder)
        own = ["-isystem", Path(system).as_posix()]  # behind -I, so that a header of the game goes first
        return [program, "-c", _SOURCE, "-o", _OBJECT, f"-I{_HEADERS}", *own, *flags]

    def environment(self) -> dict[str, str]:
        """Only what the compiler needs, so that nothing of this machine changes its code."""
        tools, scratch = str((self.installation or self.folder) / _TOOLS), str(self.folder / _SCRATCH)
        found = {name: os.environ[name] for name in ("SystemRoot", "windir") if name in os.environ}
        found["PATH"] = tools
        if self.compiler.family == "shc":
            return found | {
                "SHC_LIB": tools, "SHC_INC": str((self.installation or self.folder) / _SYSTEM), "SHC_TMP": scratch
            }  # fmt: skip
        return found | {"GCC_EXEC_PREFIX": tools + os.sep}

    def _run(self, command: list[str]) -> tuple[int, str]:
        """The exit code and the messages. After a timeout the stages end too, not only the driver
        that started them: they would keep the folder open."""
        path = self.folder / _SCRATCH / "log.txt"
        name = self.compiler.compiler_id
        with open(path, "wb") as output:  # a pipe would stay open in stages that outlive the driver
            try:
                code = SandboxExec.run(
                    command,
                    cwd=self.folder,
                    env=self.environment(),
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.STDOUT,
                    timeout=self.timeout_s,
                ).returncode
            except OSError as error:
                raise CompilerUnavailable(f"{name} cannot start: {error}") from error
            except subprocess.TimeoutExpired:
                raise CompilerUnavailable(f"{name}: no result after {self.timeout_s:g} s") from None
        return code, path.read_bytes().decode("latin-1").strip()[-2000:]


_install_lock = threading.Lock()
_installations: dict[tuple, Path] = {}


def _install(compiler: Sh2Compiler) -> Path:
    """Publish a complete immutable tree once per process and exact set of input bytes.

    Name collisions follow the compiler's override order. Never hard-link an SDK file:
    changing or cleaning the staged copy must leave the original alone.
    """
    files = {Path(_TOOLS, source.name): source for source in compiler.files}
    for name, source in compiler.headers:
        relative = Path(name)
        if relative.anchor or ".." in relative.parts:
            raise ValueError(f"invalid compiler header path: {name!r}")
        files[Path(_SYSTEM, relative)] = source
    identity = tuple((name, hash_file(source)) for name, source in files.items())
    pid = os.getpid()
    key = pid, compiler.compiler_id, compiler.family, compiler.stamp, identity
    with _install_lock:
        if key in _installations:
            return _installations[key]
        with ExitStack() as resources:
            root = resources.enter_context(short_temp_dir(f"sh2-tools-{compiler.compiler_id}"))
            if len(str(root / _TOOLS)) >= MAX_FOLDER:
                raise CompilerUnavailable(f"{root} is too long for SHC")
            (root / _TOOLS).mkdir()
            (root / _SYSTEM).mkdir()
            for name, digest in identity:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(files[name], target)
                if hash_file(target) != digest:
                    raise CompilerUnavailable(f"{files[name]} changed during staging")
                target.chmod(0o555 if name.parent == Path(_TOOLS) else 0o444)
            owned = resources.pop_all()
            atexit.register(lambda: owned.close() if os.getpid() == pid else None)
            _installations[key] = root
            return root


@contextmanager
def staged(compiler: Sh2Compiler, timeout_s: float | None = None) -> Iterator[Stage]:
    """Keep only compiler inputs between stages. Even concurrent invocations have private outputs."""
    with short_temp_dir(f"sh2-{compiler.compiler_id}") as folder:
        yield Stage(compiler, folder, timeout_s, _install(compiler))


def compile_once(
    compiler: Sh2Compiler,
    source: str | bytes,
    flags: Sequence[str] = (),
    headers: Mapping[str, str | bytes] | None = None,
    *,
    fixed: Sequence[str] | None = None,
) -> Compiled:
    with staged(compiler) as stage:
        return stage.compile(source, flags, headers, fixed=fixed)
