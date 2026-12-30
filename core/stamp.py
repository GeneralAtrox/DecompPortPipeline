"""Content-addressed stamps and short temp directories for compiler runs.

Stamps hash content only. File times and absolute locations never enter a hash, so a copied or
renamed workspace keeps every cached verdict.
"""
from __future__ import annotations

import hashlib
import itertools
import json
import os
import re
import secrets
import shutil
import stat
import warnings
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable, Iterator, Mapping, Sequence

from core.filelock import PERMISSION_RETRY_S, FileLock, retry_permission_error
from core.run_scope import TEMP_SCOPE
from core.schema import SliceRecord
from core.short_root import DEFAULT_SHORT_ROOT, check_short_root, new_child_temp

CLEANUP_RETRY_S = 2.0


def _digest(label: str, parts: Iterable[bytes]) -> str:
    """Hash length-prefixed parts, so moving bytes between neighbouring parts changes the result."""
    digest = hashlib.sha256()
    for part in (label.encode("utf-8"), *parts):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def slug(text: str) -> str:
    """A file name that is safe on any system and differs for different texts."""
    plain = re.sub(r"[^A-Za-z0-9_-]+", "_", text).strip("_")[:40] or "x"
    return f"{plain}-{hashlib.sha1(text.encode('utf-8', 'surrogateescape')).hexdigest()[:8]}"


def hash_file(path: str | os.PathLike[str]) -> str:
    """SHA-256 of the file's bytes."""
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def _raise(error: OSError) -> None:
    raise error


def tree_files(root: Path) -> Iterator[Path]:
    """Every file under `root`. Anything that cannot be read or followed raises, never skips."""
    for folder, dirs, names in os.walk(root, onerror=_raise, followlinks=False):
        for path in (Path(folder, name) for name in dirs):
            if os.path.islink(path):
                raise ValueError(f"cannot stamp {root}: {path} is a symbolic link to a folder")
            if os.path.isjunction(path):  # os.walk enters junctions, so only a loop is a problem
                above = [parent for parent in path.parents if parent.is_relative_to(root)]
                if any(os.path.samefile(path, parent) for parent in above):
                    raise ValueError(f"cannot stamp {root}: {path} links to a folder above it")
        for path in (Path(folder, name) for name in names):
            if not stat.S_ISREG(os.stat(path).st_mode):
                raise ValueError(f"cannot stamp {root}: {path} is not a regular file")
            yield path


def hash_tree(root: str | os.PathLike[str]) -> str:
    """Hash every file under `root` by its relative path and content."""
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"cannot stamp a tree that is not a directory: {root}")
    return tree_digest(
        {path.relative_to(root).as_posix(): hash_file(path) for path in tree_files(root)}
    )


def tree_digest(files: Mapping[str, str]) -> str:
    """What `hash_tree` says of a folder with these files, given by their name and hash."""
    parts: list[bytes] = []
    for name in sorted(files):
        parts += (name.encode("utf-8"), files[name].encode("ascii"))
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

    Byte-identical twins can share a verdict across builds. The symbol selects the compiled
    function. SuperH also needs the section offset or linked placement modulo its maximum
    alignment because long literal loads round the PC down.
    """
    stamps = (compiler_stamp, header_stamp, verifier_stamp)
    if not all(stamps):
        raise ValueError("verdict_key needs a compiler, a header and a verifier stamp")
    target_facts = {
        "arch": target.arch,
        "symbol_id": target.symbol_id,
        "section": target.section,
        "relocs": [reloc.to_json() for reloc in target.relocs],
        "frame_bytes": target.frame_bytes,
        "saved_regs": target.saved_regs,
        "linked": target.linked,
        "alignment_nops": target.alignment_nops,
    }
    if target.arch in ("sh2_be", "sh4_le"):
        target_facts["sh_va_mod"] = target.va % 32 if target.linked else target.va
        target_facts["section_alignment"] = target.section_alignment
    return _digest(
        "verdict/2",
        [
            *(stamp.encode("utf-8") for stamp in stamps),
            json.dumps([_strip_roots(flag, path_roots) for flag in flags]).encode("utf-8"),
            source,
            target.raw_bytes,
            json.dumps(target_facts, sort_keys=True).encode("utf-8"),
        ],
    )


def short_temp_path(key: str, root: str | os.PathLike[str] = DEFAULT_SHORT_ROOT) -> Path:
    """The `dp-<8hex>` path for `key`, or ShortTempError if `root` is unsuitable for compilers. A run
    with a scope of its own, see `core.run_scope`, has other paths than the rest of the host."""
    scoped = f"{key}\0{scope}" if (scope := os.environ.get(TEMP_SCOPE)) else key
    name = f"dp-{hashlib.sha256(scoped.encode('utf-8')).hexdigest()[:8]}"
    return check_short_root(root) / name


_serial = itertools.count()
_nonce = secrets.token_hex(8)


@contextmanager
def short_temp_dir(
    key: str, root: str | os.PathLike[str] = DEFAULT_SHORT_ROOT, *,
    timeout_s: float = 30.0, shared: bool = False,
) -> Iterator[Path]:
    """Private fixed-width workspace. Only immutable caches opt into a persistent locked name.

    A cache has its own namespace so even a truncated hash collision cannot reclaim live work.
    """
    if shared:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        path = check_short_root(root) / f"dc-{digest[:8]}"
        with FileLock(path.with_suffix(".lock"), timeout_s, remove_on_release=True):
            path.mkdir(mode=0o700, exist_ok=True)
            yield path
        return

    base = check_short_root(root)
    base.mkdir(parents=True, exist_ok=True)
    while True:
        path = short_temp_path(f"{_nonce}:{os.getpid()}:{next(_serial)}:{key}", base)
        try:
            path.mkdir(mode=0o700)
            break
        except FileExistsError:
            continue  # even a hash collision cannot authorize removing someone else's tree
    with _owned(path):
        yield path


@contextmanager
def child_temp_dir() -> Iterator[Path]:
    """Private TMP/TEMP, independent of the workspace root and its length."""
    with _owned(new_child_temp()) as path:
        yield path


@contextmanager
def _owned(path: Path) -> Iterator[Path]:
    try:
        yield path
    except BaseException as error:
        if left := _try_remove_tree(path):
            error.add_note(left)
        raise
    if left := _try_remove_tree(path):
        warnings.warn(left, RuntimeWarning, stacklevel=3)


def _try_remove_tree(path: Path) -> str | None:
    """Delete `path`; returns a message instead of raising when it cannot be deleted."""
    try:
        _remove_tree(path, CLEANUP_RETRY_S)
    except OSError as error:
        return f"temp folder {path} was left behind: {error}"
    return None


def _remove_tree(path: Path, max_wait_s: float = PERMISSION_RETRY_S) -> None:
    def clear_read_only(function, failed_path, error):
        if not isinstance(error, PermissionError):
            raise error
        os.chmod(failed_path, stat.S_IRWXU)
        function(failed_path)

    if path.exists():
        retry_permission_error(lambda: shutil.rmtree(path, onexc=clear_read_only), max_wait_s)
