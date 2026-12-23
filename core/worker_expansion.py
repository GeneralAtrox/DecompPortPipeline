"""What macros make of a source, told by its own compiler: `cl /E` and `mwcceppc -E` only
preprocess. `__as##m`, a pragma's name in a macro and an argument of `__declspec` that is a macro
all stand there as the compiler will read them.

The text of a header is not judged if the header is sealed or lies in a folder that is hashed. All
other text is the source's own, under whatever name and at whatever depth it is read: a source may
include itself, and Windows knows it by many names. A file that nobody hashed is refused. So is a
source of which the compiler can't tell what it becomes.
"""
from __future__ import annotations

import os
import re
from collections.abc import Iterator, Sequence
from pathlib import Path

from core.header_escape import include_folders
from core.header_opened import marked_path, preprocessed
from core.source_definitions import own_definition
from core.windows_names import names_stream, usual_path
from core.worker_policy import STRICT, SourcePolicy, expanded_refusal
from formats import ObjectUnit
from matching.multi_ver import CompileError, CompilerUnavailable

_CL_MARK = re.compile(rb'^[ \t]*#line \d+ "([^"\r\n]*)"[^\r\n]*', re.MULTILINE)
_MWCC_MARK = re.compile(
    rb'^/\* #line \d+\t"([^"\r\n]*)"\t/\* stack depth (\d+) \*/[^\r\n]*', re.MULTILINE
)
_MWCC_READ = re.compile(rb"^\t(.+?) ?\\?\r?$", re.MULTILINE)  # a line of what `-M` writes
_OPTIONS = {"cl.exe": "/E", "icl.exe": "/E", "mwcceppc.exe": "-E"}


class UnsealedRead(ValueError):
    """The compiler read a file that is neither sealed nor hashed."""


class _Places:
    """Which files of a compile in `folder` are the headers that somebody vouches for."""

    def __init__(self, job, folder: Path, headers: Sequence[Path]) -> None:
        self.base = job.working_dir or folder
        self.source = self._real(str(folder / job.source_name))
        copied = [*(text.name for text in job.sealed_files), *(p.name for p in job.support_files)]
        self.copied = {self._real(str(folder / name)) for name in copied}
        self.temp = self._real(str(folder))
        named = [text.replace("{tmp}", str(folder)) for text in include_folders(job.flags)]
        self.roots = [Path(self._real(text)) for text in (*named, *map(str, headers))]

    def _real(self, text: str) -> str:
        return os.path.realpath(usual_path(os.path.join(self.base, text))).casefold()

    def is_header(self, text: str) -> bool:
        """False for the source itself, and for a name that is that of no file, as a `#line` of a
        header may give one."""
        place = self._real(text)
        if place == self.source:
            return False
        if not names_stream(text):
            if place in self.copied:
                return True
            is_beside = os.path.dirname(place) == self.temp
            if not is_beside and any(Path(place).is_relative_to(root) for root in self.roots):
                return True
        if os.path.exists(place):
            raise UnsealedRead(f"it reads {text}, which is in no folder of headers that is hashed")
        return False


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


def expansion_refusal(
    job, source: bytes, folder: Path, policy: SourcePolicy = STRICT, *,
    headers: Sequence[Path] = (), unit: ObjectUnit | None = None, symbol: str = "",
) -> str | None:  # fmt: skip
    """Why the expanded source may not count as a match, or None. `folder` is that of the compile,
    with every file in it that the source includes. `headers` are the files and folders that are
    hashed beside those that the flags name. With its object `unit`, the source may define nothing
    in it but `symbol`."""
    name = Path(job.toolchain.command[-1]).name.lower()
    if name not in _OPTIONS:
        return f"{name} cannot show what the macros become"
    is_mwcc = name == "mwcceppc.exe"
    if is_mwcc and b"stack depth" in source or _CL_MARK.search(source):
        return "text that looks like a mark of the preprocessor"
    places = _Places(job, folder, headers)
    try:
        written, error = preprocessed(job, source, folder, _OPTIONS[name])
        if is_mwcc and not error:
            listed, error = preprocessed(job, source, folder, "-M")
            _check_reads(listed, places)
        parts = list(
            _parts_of_mwcc(written, job.source_name) if is_mwcc else _parts_of_cl(written, places)
        )
    except CompilerUnavailable:
        raise  # that says nothing of the source
    except (CompileError, UnsealedRead) as failure:
        return str(failure)
    if error:
        return f"it could not be shown what the macros become: {error}"
    own = b"\n".join(text for is_own, text in parts if is_own)
    if not own.strip():
        return "the preprocessor does not show the source"
    if why := expanded_refusal(own, policy):
        return f"its macros become {why}"
    if unit is not None and (extra := own_definition(
        unit, symbol, parts, allow_tu_local_inline=policy.allow_tu_local_inline
    )):  # fmt: skip
        return f"the source also defines {extra}"
    return None
