"""Per-file content cache for repeated wave checks. Directory membership is always checked.

A size and mtime alone miss an in-place edit followed by utime. Unix ctime and Windows
FileBasicInfo.ChangeTime track that edit too. Where unavailable, read the bytes each time.
"""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from core.stamp import hash_file

if os.name == "nt":
    import ctypes
    import msvcrt

    class _BasicInfo(ctypes.Structure):
        _fields_ = [
            ("created", ctypes.c_int64), ("accessed", ctypes.c_int64),
            ("written", ctypes.c_int64), ("changed", ctypes.c_int64),
            ("attributes", ctypes.c_uint32),
        ]

    _info = ctypes.WinDLL("kernel32").GetFileInformationByHandleEx
    _info.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    _info.restype = ctypes.c_int


def _stamp(path: Path) -> tuple[int, ...] | None:
    stat = path.stat()
    if os.name == "nt":
        basic = _BasicInfo()
        with path.open("rb") as handle:
            if not _info(msvcrt.get_osfhandle(handle.fileno()), 0, ctypes.byref(basic), ctypes.sizeof(basic)):
                return None
        changed = basic.changed
    else:
        changed = stat.st_ctime_ns
    if changed and stat.st_ino:
        return stat.st_mtime_ns, stat.st_size, stat.st_dev, stat.st_ino, changed
    return None


@lru_cache(maxsize=65536)
def _digest(path: Path, stamp: tuple[int, ...]) -> str:
    digest = hash_file(path)
    if _stamp(path) != stamp:
        raise OSError(f"{path} changed while being hashed")
    return digest


def stamped_hash(path: Path) -> str:
    path = path.absolute()
    stamp = _stamp(path)
    return _digest(path, stamp) if stamp else hash_file(path)
