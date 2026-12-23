"""Content-addressed stamps and short temp directories for compiler runs.

Stamps hash content only. File times and absolute locations never enter a hash, so a copied or
renamed workspace keeps every cached verdict.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from core.filelock import FileLock, retry_permission_error
from core.schema import SliceRecord

DEFAULT_SHORT_ROOT = r"C:\tmp" if os.name == "nt" else "/tmp"
MAX_SHORT_PATH = 32


class ShortTempError(ValueError):
    """The requested temp root would give compilers a path that is too long."""


def _digest(label: str, parts: Iterable[bytes]) -> str:
    """Hash length-prefixed parts, so moving bytes between neighbouring parts changes the result."""
    digest = hashlib.sha256()
    for part in (label.encode("utf-8"), *parts):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def hash_file(path: str | os.PathLike[str]) -> str:
    """SHA-256 of the file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def hash_tree(root: str | os.PathLike[str]) -> str:
    """Hash every file under `root` by its relative path and content."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"cannot stamp a tree that is not a directory: {root}")
    files = {
        path.relative_to(root).as_posix(): path for path in root.rglob("*") if path.is_file()
    }
    parts: list[bytes] = []
    for name in sorted(files):
        parts += (name.encode("utf-8"), hash_file(files[name]).encode("ascii"))
    return _digest("tree/1", parts)


def compiler_identity_stamp(
    binaries: Sequence[str | os.PathLike[str]],
    sdk_roots: Sequence[str | os.PathLike[str]] = (),
) -> str:
    """Identify a toolchain by the content of its binaries and SDK header trees.

    Pass every binary that affects code generation (for MSVC: `cl.exe`, `c1xx.dll`, `c2.dll`).
    SDK roots stay in the given order because include search order matters.
    """
    if not binaries:
        raise ValueError("compiler_identity_stamp needs at least one compiler binary")
    tools = sorted((Path(path).name.lower(), hash_file(path)) for path in binaries)
    trees = [hash_tree(root) for root in sdk_roots]
    return _digest("compiler/1", [json.dumps([tools, trees]).encode("utf-8")])


def _strip_roots(flag: str, roots: Sequence[str | os.PathLike[str]]) -> str:
    """Replace each root's absolute path in a flag with a position token."""
    for index, root in enumerate(roots):
        names = re.split(r"[\\/]+", os.path.abspath(root))
        pattern = r"[\\/]+".join(map(re.escape, names)) + r"""(?=[\\/"';,]|$)"""
        case = re.IGNORECASE if os.name == "nt" else 0
        flag = re.sub(pattern, f"\0root{index}\0", flag, flags=case)
    return flag


def verdict_key(
    *,
    compiler_stamp: str,
    header_stamp: str,
    verifier_stamp: str,
    flags: Sequence[str],
    source: bytes,
    target: SliceRecord,
    path_roots: Sequence[str | os.PathLike[str]] = (),
) -> str:
    """Key for one "this source matches this target" verdict.

    `header_stamp` covers the frozen PCH and projected headers. `verifier_stamp` identifies the
    comparison rules, so a changed verifier never reuses an older PASS. `path_roots` lists the
    workspace and temp directories that may appear inside flags; their location is left out.

    The target's build, binary and address are left out: byte-identical twins share a verdict.
    Its symbol stays in because it selects which compiled function is compared.
    """
    target_facts = {
        "symbol_id": target.symbol_id,
        "section": target.section,
        "relocs": [reloc.to_json() for reloc in target.relocs],
        "frame_bytes": target.frame_bytes,
        "saved_regs": target.saved_regs,
    }
    return _digest(
        "verdict/1",
        [
            compiler_stamp.encode("utf-8"),
            header_stamp.encode("utf-8"),
            verifier_stamp.encode("utf-8"),
            json.dumps([_strip_roots(flag, path_roots) for flag in flags]).encode("utf-8"),
            source,
            target.raw_bytes,
            json.dumps(target_facts, sort_keys=True).encode("utf-8"),
        ],
    )


def short_temp_path(key: str, root: str | os.PathLike[str] = DEFAULT_SHORT_ROOT) -> Path:
    """The `dp-<8hex>` path for `key`, or ShortTempError if it is unsuitable for compilers.

    Path length feeds into MSVC 6 RTTI COMDAT ordering, so user temp folders are refused.
    """
    base = Path(os.path.abspath(root))
    path = base / f"dp-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:8]}"
    if "appdata" in (part.lower() for part in base.parts):
        raise ShortTempError(f"{base} is a user temp folder; use a short root such as C:\\tmp")
    if len(str(path)) > MAX_SHORT_PATH:
        raise ShortTempError(f"{path} is {len(str(path))} chars; the limit is {MAX_SHORT_PATH}")
    return path


@contextmanager
def short_temp_dir(
    key: str, root: str | os.PathLike[str] = DEFAULT_SHORT_ROOT, *, timeout_s: float = 30.0
) -> Iterator[Path]:
    """Create an empty `<root>/dp-<8hex>` for the `with` block, then delete it.

    The same key always gives the same path. A lock beside it makes a second user of that key
    wait, and lets a directory left by a crashed run be cleared safely.
    """
    path = short_temp_path(key, root)
    with FileLock(path.with_name(path.name + ".lock"), timeout_s, remove_on_release=True):
        _remove_tree(path)
        path.mkdir()
        try:
            yield path
        finally:
            _remove_tree(path)


def _remove_tree(path: Path) -> None:
    def clear_read_only(function, failed_path, error):
        if not isinstance(error, PermissionError):
            raise error
        os.chmod(failed_path, stat.S_IRWXU)
        function(failed_path)

    if path.exists():
        retry_permission_error(lambda: shutil.rmtree(path, onexc=clear_read_only))
