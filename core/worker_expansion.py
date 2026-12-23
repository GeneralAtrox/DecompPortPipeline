"""What macros make of a source, told by its own compiler: `cl /E` and `mwcceppc -E` only
preprocess. `__as##m`, a pragma's name in a macro and an argument of `__declspec` that is a macro
all stand there as the compiler will read them.

Only what belongs to the source itself is judged, not the text of the headers. A compiler that
can't tell means that the source is refused.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from core.header_opened import marked_path, preprocessed
from core.worker_policy import STRICT, SourcePolicy, expanded_refusal
from matching.multi_ver import CompileError

_CL_MARK = re.compile(rb'^[ \t]*#line \d+ "([^"\r\n]*)"[^\r\n]*', re.MULTILINE)
_MWCC_MARK = re.compile(
    rb'^/\* #line \d+\t"([^"\r\n]*)"\t/\* stack depth (\d+) \*/[^\r\n]*', re.MULTILINE
)
_OPTIONS = {"cl.exe": "/E", "icl.exe": "/E", "mwcceppc.exe": "-E"}


def _own_text(written: bytes, source: Path, is_mwcc: bool) -> Iterator[bytes]:
    """The parts of the preprocessor's output that come from `source`. What stands before the first
    mark counts as its own too."""
    marks = list((_MWCC_MARK if is_mwcc else _CL_MARK).finditer(written))
    yield written[: marks[0].start()] if marks else written
    for mark, end in zip(marks, [*(m.start() for m in marks[1:]), len(written)]):
        if is_mwcc:
            is_own = int(mark[2]) == 0
        else:
            is_own = marked_path(mark[1]).lower() == str(source).lower()
        if is_own:
            yield written[mark.end() : end]


def expansion_refusal(
    job, source: bytes, folder: Path, policy: SourcePolicy = STRICT
) -> str | None:
    """Why the expanded source may not count as a match, or None. `folder` is that of the compile,
    with every file in it that the source includes."""
    name = Path(job.toolchain.command[-1]).name.lower()
    if name not in _OPTIONS:
        return f"{name} cannot show what the macros become"
    is_mwcc = name == "mwcceppc.exe"
    if is_mwcc and b"stack depth" in source:
        return "text that looks like a mark of the preprocessor"
    try:
        written, error = preprocessed(job, source, folder, _OPTIONS[name])
    except CompileError as failure:
        written, error = b"", str(failure)
    if error:
        return f"it could not be shown what the macros become: {error}"
    own = b"\n".join(_own_text(written, folder / job.source_name, is_mwcc))
    if not own.strip():
        return "the preprocessor does not show the source"
    why = expanded_refusal(own, policy)
    return f"its macros become {why}" if why else None
