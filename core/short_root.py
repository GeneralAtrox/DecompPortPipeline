"""The rule for folders that compilers may use as a temp root."""
from __future__ import annotations

import os
from pathlib import Path

from core.codec import SchemaError

DEFAULT_SHORT_ROOT = r"C:\tmp" if os.name == "nt" else "/tmp"
MAX_SHORT_PATH = 32
TEMP_NAME_LENGTH = len("dp-") + 8


class ShortTempError(SchemaError):
    """The temp root would give compilers an unsuitable path."""


def check_short_root(root: str | os.PathLike[str]) -> Path:
    """Return `root` as a Path, or raise ShortTempError if it is unsuitable for compilers.

    Path length feeds into MSVC 6 RTTI COMDAT ordering, so user temp folders are refused.
    """
    if not os.path.isabs(root):
        raise ShortTempError(f"temp root {os.fspath(root)!r} is not an absolute path")
    base = Path(os.path.abspath(root))
    if base == base.parent:
        raise ShortTempError(f"{base} is a drive root; use a folder such as {DEFAULT_SHORT_ROOT}")
    if "appdata" in (part.lower() for part in base.parts):
        raise ShortTempError(f"{base} is a user temp folder; use {DEFAULT_SHORT_ROOT}")
    length = len(str(base)) + 1 + TEMP_NAME_LENGTH
    if length > MAX_SHORT_PATH:
        raise ShortTempError(f"{base} gives {length}-char paths; the limit is {MAX_SHORT_PATH}")
    return base
