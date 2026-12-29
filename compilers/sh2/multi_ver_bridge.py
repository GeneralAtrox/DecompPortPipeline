"""Use SHC's private installation and relative filenames for generic matching jobs."""
import re
import shutil
from pathlib import Path

from compilers.sh2.drivers import Sh2Compiler, Stage, _install, _own_headers
from core.cleanroom import assert_clean_room_path
from core.stamp import short_temp_dir
from core.worker.sealed_text import SealedText
from matching.multi_ver import CompileError, CompileJob, CompilerUnavailable, is_crash


class _JobStage(Stage):
    includes: tuple[str, ...] = ()

    def environment(self):
        env = super().environment()
        env["SHC_INC"] = ";".join((*self.includes, env["SHC_INC"]))
        return env


def preprocess_shc(job: CompileJob, source: bytes, folder: Path) -> bytes:
    """Use the same staged inputs without removing the object being audited."""
    with short_temp_dir("shc-preprocess", folder.parent) as work:
        output = run_shc_job(job, source, work, preprocess=True)
        # SHC emits literal backslashes. Normalize only marker paths for the CL reader.
        return re.sub(rb'(?m)^#line \d+ "[^"\r\n]*"',
                      lambda m: m[0].replace(b"\\", b"\\\\"), output.read_bytes())


def run_shc_job(job: CompileJob, source: bytes, folder: Path, *, preprocess=False) -> Path:
    if getattr(job, "source_token", None) or getattr(job, "cl_dir", None) or len(job.toolchain.command) != 1:
        raise CompileError("SHC needs a native compiler and a relative work.c source")
    files = tuple(map(Path, job.toolchain.binaries))
    compiler = Sh2Compiler("shc", "shc", files, headers=_own_headers(job.toolchain.sdk_roots))
    installation = _install(compiler)
    # Generic wave jobs can carry MSVC or GCC compile-only and output placeholders.
    flags, includes, batch = [], [], []
    for flag in job.flags:
        # CompilerBackend.compile_each writes all but its first variant into the job folder.
        relative = flag.replace("\\", "/")
        if re.fullmatch(r"\{tmp\}/[\w.-]+\.(?:c|cpp|cc|cxx)", relative, re.I):
            batch.append(folder / relative[6:])
            continue
        if relative in ("{tmp}", "/Fo{tmp}/", "-object={tmp}/"):
            continue
        if flag in ("/c", "-c", "{src}", "-o", "{obj}", "/Fo{obj}", "-object={obj}"):
            continue
        if flag.startswith(("-I", "/I", "-include=")):
            includes.append(flag.removeprefix("-include=") if flag.startswith("-include=") else flag[2:])
        else:
            flags.append(flag.replace("{tmp}", "."))
    if not batch:
        stage = _JobStage(compiler, folder, job.timeout_s, installation)
        return _compile(job, source, stage, flags, includes, preprocess)
    if preprocess:
        raise CompileError("cannot preprocess a batch of SHC variants")
    # SHC accepts one output at a time. Keep successful objects even if a sibling fails.
    failure = None
    for index, path in enumerate(batch):
        content = path.read_bytes() if index else source
        with short_temp_dir("shc-variant", folder.parent) as work:
            stage = _JobStage(compiler, work, job.timeout_s, installation)
            try:
                obj = _compile(job, content, stage, flags, includes)
            except CompileError as error:
                failure = error
            else:
                shutil.copyfile(obj, path.with_suffix(".obj"))
    if failure:
        raise failure
    return batch[0].with_suffix(".obj")


def _compile(job, source, stage, flags, includes, preprocess=False):
    folder = stage.folder
    stage._write(source, {})
    for path in job.support_files:
        shutil.copyfile(assert_clean_room_path(path), folder / path.name)
    sealed = []
    for text in getattr(job, "sealed_files", ()):
        text.check(text.data, "before the compile")
        copy = SealedText.of(text.name, stage._text(text.data))
        copy.write(folder)
        sealed.append(copy)
    # Keep absolute paths with dashes out of the option parser.
    stage.includes = tuple(
        str(assert_clean_room_path((job.working_dir or Path.cwd()) / path).resolve())
        for path in includes if path not in (".", "{tmp}")
    )
    staged = SealedText.of("work.c", stage._text(source))
    command = stage._command(flags)
    if preprocess:
        command[-1] = "-preprocessor=work.i"
    try:
        code, log = stage._run(command)
    finally:
        staged.verify(folder)
        for text in sealed:
            text.verify(folder)
        # Wave audits the original seals again after SHC's CRLF copies pass.
        for original, copy in zip(getattr(job, "sealed_files", ()), sealed):
            if original.data != copy.data:
                original.write(folder)
    if is_crash(code):
        raise CompilerUnavailable(f"SHC crashed: exit code {code:#x}")
    obj = folder / ("work.i" if preprocess else "work.obj")
    if code or not obj.is_file():
        raise CompileError(f"SHC exit code {code}: {log}", log)
    return obj
