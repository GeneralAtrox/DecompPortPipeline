"""The file that Windows opens for a name: it leaves out dots and blanks at the end of each part, and
`name::$DATA` is `name` itself. So one file has many names, and a comparison of texts sees none."""
from __future__ import annotations

import ntpath


def _split(text: str) -> tuple[str, str]:
    return ntpath.splitdrive(text.replace("/", "\\"))


def names_stream(text: str) -> bool:
    """Whether it names a stream of a file, whose bytes no hash of that file covers."""
    return ":" in _split(text)[1]


def usual_path(text: str) -> str:
    """The same path in small letters, with no stream and no part that Windows would read as another."""
    drive, rest = _split(text)
    parts = (
        part if part in (".", "..") else part.partition(":")[0].rstrip(" .")
        for part in rest.split("\\")
    )
    return ntpath.normpath(drive + "\\".join(parts)).casefold()
