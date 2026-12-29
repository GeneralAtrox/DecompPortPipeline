"""Ask MSVC itself which files it opens. `cl /E` only preprocesses, and writes a `#line` with the
path of every file that it goes into.

It is a backstop beside the reading of the text (`c_phases`, `header_escape`), not a replacement for
it. `/E` need not read as the compile does: what a PCH stands for is read here as plain text, and a
locale that a pragma sets changes which bytes belong together in the compile but not here. So such a
pragma is refused: `/E` writes it with its macros expanded, also one that `##` puts together."""
from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Sequence
from pathlib import Path

from core.worker.sandbox_exec import SandboxExec
from core.worker.wibo_paths import planned_source_layout, stage_compile_source
from core.headers.escape import EscapeError, Reach
from core.stamp import short_temp_dir
from matching.multi_ver import (
    CompileError,
    CompilerUnavailable,
    compiler_environment,
    is_crash,
)

_OPENED = re.compile(rb'^[ \t]*#line \d+ "([^"\r\n]*)"', re.MULTILINE)
_SAID = re.compile(rb'#[ \t]*line[ \t]+\d+[ \t]+"([^"\r\n]*)"')
PREPROCESS = {"gcc.exe": "-E", "mwccps2.exe": "-E", "mwccmips.exe": "-E", "cl.exe": "/E", "icl.exe": "/E", "mwcceppc.exe": "-E"}  # to write what macros become
_COMPILES = re.compile(r"[-/](?:c|o|Fo.*)", re.DOTALL)
_LOCALE = re.compile(rb"(?:__pragma\s*\(|#[ \t]*pragma\b)\s*setlocale\b")


def can_tell(job) -> bool:
    """Whether the job's compiler is a real `cl.exe`, and not the file that stands for one in the
    checks with `header_mock`. `job` is a `HeaderCompiler` or a `CompileJob`."""
    compiler = Path(job.toolchain.command[-1])
    if compiler.name.lower() != "cl.exe" or not compiler.is_file():
        return False
    with open(compiler, "rb") as file:
        return file.read(2) == b"MZ"


def refuse_opened(job, source: bytes, folder: Path, copies: Sequence[Path]) -> str:
    """`EscapeError` if the compiler opens a file outside the snapshot `folder` for this source, or
    is given another locale. Otherwise what stopped the preprocessor before the end, or an empty
    text."""
    key = f"opened {folder} {job.build_id} {job.source_name} {source!r}"
    with short_temp_dir(key) as temp:
        names, error = _opened(job, source, temp)
        said = {text for name in _SAID.findall(source) for text in (marked_path(name), _decoded(name))}
        reach = Reach.of(job, folder, copies, temp)
        reach.refuse_opened(names, said)
        source_path, _run_dir, _src_arg, _extra = planned_source_layout(job, temp)
        if not error and not reach.names_path(names, source_path):
            raise EscapeError(f"the compiler of {job.build_id} does not tell what it reads")
    return error


def preprocessed(job, source: bytes, temp: Path, option: str = "/E") -> tuple[bytes, str]:
    """What the job's compiler makes of the source before it compiles, and what stopped it."""
    try:
        source_path, run_dir, src_arg, extra_env = stage_compile_source(job, temp, source)
    except ValueError as error:
        raise CompileError(str(error)) from error
    places = {"{src}": src_arg, "{obj}": temp / "work.obj", "{tmp}": temp}
    command = [*job.toolchain.command, option]
    if getattr(job, "source_token", None) is not None and getattr(job, "sealed_files", ()) and source_path.parent != temp:
        is_msvc = Path(job.toolchain.command[-1]).name.lower() in ("cl.exe", "icl.exe")
        command.append(f"{'/I' if is_msvc else '-I'}{temp}")
    for flag, before in zip(job.flags, ("", *job.flags)):
        if not _COMPILES.fullmatch(flag) and before != "-o":
            for mark, path in places.items():
                flag = flag.replace(mark, str(path))
            command.append(flag)
    # Files, as in `run_compiler`: a pipe held open by a helper would outlive the time limit.
    text, log = temp / "opened.i", temp / "opened.log"
    with open(text, "wb") as output, open(log, "wb") as errors:
        try:
            result = SandboxExec.run(
                command, cwd=run_dir, env=compiler_environment(job, temp, extra_env),
                stdin=subprocess.DEVNULL, stdout=output, stderr=errors, timeout=job.timeout_s,
            )  # fmt: skip
        except subprocess.TimeoutExpired:
            raise CompilerUnavailable(f"no list of opened files after {job.timeout_s:g} s") from None
        except OSError as error:
            raise CompilerUnavailable(f"cannot start {command[0]}: {error}") from error
    if is_crash(result.returncode):
        raise CompilerUnavailable(f"it crashed: exit code {result.returncode:#x}")
    told = log.read_bytes().decode("utf-8", "replace").strip()
    error = f"exit code {result.returncode}: {told[-500:]}" if result.returncode else ""
    written = text.read_bytes()
    if Path(job.toolchain.command[-1]).name.lower() == "gcc.exe":
        # Let the shared expansion scanner check GCC header paths too.
        written = re.sub(rb'(?m)^#\s+(\d+)\s+"', rb'#line \1 "', written)
    return written, error


def _opened(job, source: bytes, temp: Path) -> tuple[list[str], str]:
    written, error = preprocessed(job, source, temp)
    if _LOCALE.search(written):
        raise EscapeError(f"{job.build_id} is given another locale, which can hide an include")
    return list(map(marked_path, dict.fromkeys(_OPENED.findall(written)))), error


def _decoded(name: bytes) -> str:
    return name.decode("mbcs" if os.name == "nt" else "utf-8", "replace")


def marked_path(name: bytes) -> str:
    """The path in a mark of the preprocessor, which doubles each `\\`."""
    return re.sub(r"\\(.)", r"\1", _decoded(name))
