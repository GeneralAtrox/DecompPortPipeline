"""What macros make of a source, told by its own compiler: `cl /E` and `mwcceppc -E` only
preprocess. `__as##m`, a pragma's name in a macro and an argument of `__declspec` that is a macro
all stand there as the compiler will read them.

The text of a header is not judged if the header is sealed or lies in a folder that is hashed. All
other text is the source's own, under whatever name and at whatever depth it is read: a source may
include itself, and Windows knows it by many names. A file that nobody hashed is refused. So is a
source of which the compiler can't tell what it becomes.
"""
from __future__ import annotations

import ntpath
import os
import re
import threading
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import Future
from pathlib import Path

from core.cleanroom import assert_clean_room_path
from core.cxx.c_phases import joined_text
from core.headers.escape import include_folders, shown_folders
from core.headers.opened import PREPROCESS, marked_path, preprocessed
from core.worker.object_audit import extra_definition
from core.cxx.source_definitions import is_public, own_definition
from core.cxx.unit_lines import aligned
from core.wave.unit_lock import Parts, changed_unit, was_left_out
from core.worker.windows_names import names_stream, usual_path
from core.worker.wibo_paths import (
    is_wibo_toolchain,
    is_windows_drive_path,
    planned_source_layout,
    resolve_posix_ci,
    unmap_wibo_paths,
)
from core.worker.policy import STRICT, SourcePolicy, expanded_refusal, named_places, place_refusal
from formats import ObjectUnit
from formats.base import SymbolDef
from matching.multi_ver import CompileError, CompilerUnavailable, compiler_environment

_CL_MARK = re.compile(rb'^[ \t]*#line \d+ "([^"\r\n]*)"[^\r\n]*', re.MULTILINE)
_MWCC_MARK = re.compile(
    rb'^/\* #line \d+\t"([^"\r\n]*)"\t/\* stack depth (\d+) \*/', re.MULTILINE
)
_MWCC_READ = re.compile(rb"^\t(.+?) ?\\?\r?$", re.MULTILINE)  # a line of what `-M` writes


class UnsealedRead(ValueError):
    """The compiler read a file that is neither sealed nor hashed."""


class _Places:
    """Which files of a compile in `folder` are the headers that somebody vouches for."""

    def __init__(self, job, folder: Path, headers: Sequence[Path]) -> None:
        self.is_wibo = is_wibo_toolchain(getattr(job, "toolchain", None))
        source_path, run_dir, _src_arg, extra_env = planned_source_layout(job, folder)
        self.shc = Path(job.toolchain.command[-1]).name.lower() == "shc.exe"
        if self.shc:
            run_dir = folder
            # The SHC bridge stages work.c even for a generic work.cpp job.
            source_path = folder / "work.c"
        self.base = run_dir
        self.env = compiler_environment(job, folder, extra_env)
        self.shown = shown_folders(self.env)
        self.source = self._place(str(source_path))
        copied = [*(text.name for text in job.sealed_files), *(p.name for p in job.support_files)]
        self.copied = {self._place(str(folder / name)) for name in copied}
        self.temp = self._place(str(folder))
        env_upper = {k.upper(): v for k, v in job.env.items()}
        env_inc = [
            part.strip(' "')
            for key in ("INCLUDE", "EXTERNAL_INCLUDE", "MWCINCLUDES")
            for part in env_upper.get(key, "").split(";")
            if part.strip(' "')
        ]
        named = [text.replace("{tmp}", str(folder)) for text in (*include_folders(job.flags), *env_inc)]
        self.roots = [Path(place) for text in named for place in self._places(text, from_compiler=False)]
        if self.shc:
            base = job.working_dir or Path.cwd()
            self.roots.extend(Path(self._place(str(base / path))) for path in
                              (*include_folders(job.flags), *(f[9:] for f in job.flags if f.startswith("-include=")))
                              if path not in (".", "{tmp}"))
        self.roots += [Path(self._place(str(path))) for path in headers]

    def _place(self, text: str) -> str:
        if os.name == "nt":
            return os.path.realpath(usual_path(text)).casefold()
        return os.path.realpath(resolve_posix_ci(text)).casefold()

    def _unmap(self, path: str) -> str:
        """What the compiler opens for a path: of the entries of `CL6_MAP` that fit, the first."""
        for shown, real in self.shown:
            if re.match(rf"{re.escape(shown)}(?=\\|$)", path, re.IGNORECASE):
                return os.path.join(self.base, real) + path[len(shown) :]
        return path

    def _places(self, text: str, *, from_compiler: bool = True) -> list[str]:
        """The files that a path of the compiler may stand for. A `..` may be resolved before
        `CL6_MAP` is asked or after that, and so may the other names that Windows has for a file."""
        if self.is_wibo or any(k.upper().startswith("WIBO_DRIVE_") for k in self.env):
            mapped = unmap_wibo_paths(text, self.env, wibo=self.is_wibo)
            if not mapped:
                if from_compiler:
                    return []
                mapped = (text,)
        else:
            mapped = (text,)
        found: list[str] = []
        for item in mapped:
            path = item if item.startswith("/") else os.path.join(self.base, item)
            if not self.shown:
                found.append(self._place(path))
            else:
                win = path.replace("/", "\\")
                readings = (win, ntpath.normpath(win), usual_path(win))
                found.extend(self._place(self._unmap(one)) for one in readings)
        return list(dict.fromkeys(found))

    def is_header(self, text: str) -> bool:
        """False for the source itself, and for a name that is that of no file, as a `#line` of a
        header may give one."""
        places = self._places(text)
        if not places:
            if self.is_wibo and is_windows_drive_path(text):
                raise UnsealedRead(f"it reads {text}, whose drive is not mapped")
            return False
        if self.source in places:
            return False
        if not names_stream(text) and all(map(self._is_vouched, places)):
            return True
        if self.shc or any(os.path.exists(resolve_posix_ci(p)) for p in places):
            raise UnsealedRead(f"it reads {text}, which is in no folder of headers that is hashed")
        return False

    def _is_vouched(self, place: str) -> bool:
        assert_clean_room_path(resolve_posix_ci(place))
        if place in self.copied:
            return True
        is_beside = os.path.dirname(place) == self.temp
        return not is_beside and any(Path(place).is_relative_to(root) for root in self.roots)


def _parts_of_cl(written: bytes, places: _Places) -> Iterator[tuple[bool, bytes]]:
    """The preprocessor's output in parts, and whether each is the source's own and no header's.
    What stands before the first mark counts as its own."""
    marks = list(_CL_MARK.finditer(written))
    yield True, written[: marks[0].start()] if marks else written
    known: dict[bytes, bool] = {}
    for mark, end in zip(marks, [*(m.start() for m in marks[1:]), len(written)]):
        if mark[1] not in known:
            known[mark[1]] = places.is_header(marked_path(mark[1]))
        yield not known[mark[1]], written[mark.end() : end]


def _parts_of_mwcc(written: bytes, source_name: str) -> Iterator[tuple[bool, bytes]]:
    """The same for CodeWarrior, whose marks give a file's name without its folder. `_check_reads`
    has seen to it that all but the source are headers."""
    marks = list(_MWCC_MARK.finditer(written))
    yield True, written[: marks[0].start()] if marks else written
    for mark, end in zip(marks, [*(m.start() for m in marks[1:]), len(written)]):
        is_own = int(mark[2]) == 0 or usual_path(marked_path(mark[1])) == usual_path(source_name)
        yield is_own, written[mark.end() : end]


def _check_reads(listed: bytes, places: _Places) -> None:
    """`-M` lists every file that CodeWarrior reads, with its full path."""
    for read in _MWCC_READ.finditer(listed):
        text = read[1].decode("mbcs" if os.name == "nt" else "utf-8", "replace").replace("\\ ", " ")
        if not places.is_header(text):
            raise UnsealedRead(f"it includes itself as {text}")


_BASELINES = 32
# What each became, only in memory. The builds of a unit, and tries at its functions, ask at once.
_baselines: dict[tuple[str, tuple[Path, ...]], Future[Parts]] = {}
_baselines_lock = threading.Lock()


def _expanded(job, source: bytes, folder: Path, places: _Places, plain: bytes = b"") -> Parts:
    """The source as its compiler expands it. `CompileError` if that can't be told. `plain` is the
    source without the `#line` of `aligned`, for which CodeWarrior would list it as a header."""
    name = Path(job.toolchain.command[-1]).name.lower()
    is_mwcc = name in ("mwcceppc.exe", "mwccps2.exe", "mwccmips.exe")
    if name == "shc.exe":
        from compilers.sh2.multi_ver_bridge import preprocess_shc

        written, error = preprocess_shc(job, source, folder), ""
    else:
        written, error = preprocessed(job, source, folder, PREPROCESS[name])
    if is_mwcc and not error:
        listed, error = preprocessed(job, plain or source, folder, "-M")
        _check_reads(listed, places)
    written = written.replace(b"\r\r\n", b"\r\n")  # MSVC's end of a line behind a `\\` that it keeps
    found = _parts_of_mwcc(written, job.source_name) if is_mwcc else _parts_of_cl(written, places)
    shown = str(folder).encode()  # in what `__FILE__` becomes, and another one for every compile
    spelled: list[bytes] = [shown.replace(b"\\", b"\\\\"), shown]
    if places.is_wibo and str(folder).startswith("/"):
        z_shown = ("Z:" + str(folder).replace("/", "\\")).encode()
        spelled.extend((z_shown.replace(b"\\", b"\\\\"), z_shown, z_shown.lower().replace(b"\\", b"\\\\"), z_shown.lower()))
    parts = tuple((is_own, _with_any_folder(text, spelled)) for is_own, text in found)
    if error:
        raise CompileError(f"it could not be shown what the macros become: {error}")
    return parts


def _with_any_folder(text: bytes, spelled: Sequence[bytes]) -> bytes:
    for folder in spelled:
        text = text.replace(folder, b"{tmp}")
    return text


def _baseline(job, before: bytes, source: bytes, folder: Path, places: _Places) -> Parts:
    """The same for what a unit was before, with the line numbers that it has in `source`. Every try
    at its functions asks for that again: the first compiles and the others wait for it. A failure
    is kept for nobody, so that each of them then asks the compiler itself."""
    text = aligned(before, source, job, folder)
    key = job.key(text), tuple(sorted(places.roots))
    while True:
        with _baselines_lock:
            found = _baselines.get(key)
            if found is None:
                while len(_baselines) >= _BASELINES:
                    del _baselines[next(iter(_baselines))]
                mine = _baselines[key] = Future()
        if found is None:
            break
        if found.exception() is None:
            return found.result()
    try:
        parts = _expanded(job, text, folder, places, before)
    except BaseException as error:
        with _baselines_lock:
            if _baselines.get(key) is mine:
                del _baselines[key]
        mine.set_exception(error)
        raise
    mine.set_result(parts)
    return parts


def left_out_before(
    job, baseline_source: bytes, source: bytes, folder: Path, headers: Sequence[Path] = ()
) -> Callable[[SymbolDef], bool]:
    """What `was_left_out` tells of a unit. Its compiler is only asked once that matters. Whether
    the source has a new overload of such a `static` is told by `expansion_refusal`."""

    def before() -> Parts:
        try:
            return _baseline(job, baseline_source, source, folder, _Places(job, folder, headers))
        except UnsealedRead as failure:
            raise CompileError(str(failure)) from failure

    return was_left_out(before)


def expansion_refusal(
    job, source: bytes, folder: Path, policy: SourcePolicy = STRICT, *,
    headers: Sequence[Path] = (), unit: ObjectUnit | None = None, symbol: str = "",
    baseline_source: bytes | None = None, baseline_unit: ObjectUnit | None = None,
    is_proven: Callable[[str], bool] = lambda name: False, targets: Sequence[str] | None = None,
) -> str | None:  # fmt: skip
    """Why the expanded source may not count as a match, or None. `folder` is that of the compile,
    with every file in it that the source includes. `headers` are the files and folders that are
    hashed beside those that the flags name. With its object `unit`, the source may define nothing
    in it but `symbol`.

    `baseline_source` is a whole unit from before `symbol` was filled in, and `baseline_unit` the
    object of that, compiled as `aligned` with the source. Only what differs from them is judged,
    and all else that they declare has to stay. `is_proven` is for `extra_definition`."""
    name = Path(job.toolchain.command[-1]).name.lower()
    if name != "shc.exe" and name not in PREPROCESS:
        return f"{name} cannot show what the macros become"
    if why := place_refusal(source, baseline_source):
        return why
    text = source.decode("latin-1")
    if name in ("mwcceppc.exe", "mwccps2.exe", "mwccmips.exe") and ("stack depth" in text or "stack depth" in joined_text(text)):
        return "text that looks like a mark of the preprocessor"
    places = _Places(job, folder, headers)
    before: Parts | None = None
    try:
        for text in named_places(source):  # those that it had before
            if places.is_header(text.replace("\\\\", "\\")):
                return f"a `#line` that names a header: {text}"
        if baseline_source is not None:  # first, as it is written where the source then stands
            before = _baseline(job, baseline_source, source, folder, places)
        parts = _expanded(job, source, folder, places)
    except CompilerUnavailable:
        raise  # that says nothing of the source
    except (CompileError, UnsealedRead) as failure:
        return str(failure)
    if not any(is_own and text.strip() for is_own, text in parts):
        return "the preprocessor does not show the source"
    left = Counter(text for is_own, text in before or () if is_own)
    changed = []
    for text in (text for is_own, text in parts if is_own):
        left[text] -= 1
        if left[text] < 0:
            changed.append(text)
    if why := expanded_refusal(b"\n".join(changed), policy):
        return f"its macros become {why}"
    if unit is None:
        return None
    left_out = None if before is None else was_left_out(
        lambda: before, parts, symbol, is_public=is_public(unit, symbol)
    )  # fmt: skip
    extra = baseline_unit and extra_definition(unit, symbol, baseline_unit, left_out, is_proven)
    extra = extra or own_definition(
        unit, symbol, parts, allow_tu_local_inline=policy.allow_tu_local_inline,
        baseline_parts=before, targets=targets,
    )  # fmt: skip
    if extra:
        return f"the source also defines {extra}"
    if before is None:
        return None
    changed = changed_unit(parts, before, symbol, policy, is_public=is_public(unit, symbol))
    return f"the source changes more than its function: {changed}" if changed else None
