"""What keeps a worker's sandbox sealed: the manifest, path checks and source checks.

The manifest stays in the host's memory, where a worker cannot reach it. The sandbox holds exactly
the sealed files and `work.cpp`, each a plain file of one name. Anything else is tampering.
"""
from __future__ import annotations

import hashlib
import ntpath
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from core.c_phases import Reading, plain_text, risky_readings
from core.cleanroom import assert_clean_room_path

WORK_FILE = "work.cpp"
CORE_SEALED = ("check.py", "lean_context.h", "dossier.md")
MAX_WORK_BYTES = 1024 * 1024
_FILE_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}")
# Pragmas that only tune code generation, beyond those that `c_phases` knows to be harmless.
_TUNING = frozenset(
    "fp_contract peephole scheduling optimization_level opt_propagation opt_dead_assignments "
    "opt_strength_reduction opt_common_subs opt_loop_invariants opt_lifetimes dont_inline inline "
    "always_inline inline_bottom_up global_optimizer optimize_for_size use_lmw_stmw "
    "fp_contract_off float_control fenv_access".split()
)
_TUNING_PRAGMA = re.compile(r"\s*(?:#|%:)\s*pragma\s+(\w+)")
_TUNING_DEFINE = re.compile(rf"(?:#|%:)\s*define\s+(?:{'|'.join(sorted(_TUNING))})\b")
_ASSEMBLER_READS = re.compile(rb"\.(?:incbin|include)\b")
_READING = re.compile(r"(?:#|%:)(?:include|import|using|embed)")
_HIDING = re.compile(r"\b(?:include_alias|setlocale)\b")


class TamperError(PermissionError):
    """The sandbox was changed, or something outside it was asked for."""


@dataclass(frozen=True)
class SealedFile:
    sha256: str
    identity: tuple[int, int]  # device and file number: a replaced file has another one


@dataclass(frozen=True)
class SealManifest:
    root: Path
    real_root: str
    root_identity: tuple[int, int]
    sealed: Mapping[str, SealedFile]

    @property
    def allowed(self) -> frozenset[str]:
        return frozenset((*self.sealed, WORK_FILE))


def check_file_names(sealed: Mapping[str, bytes]) -> None:
    missing = [name for name in CORE_SEALED if name not in sealed]
    if missing:
        raise ValueError(f"a sandbox needs {', '.join(missing)}")
    folded = [name.casefold() for name in (*sealed, WORK_FILE)]
    if len(set(folded)) != len(folded):
        raise ValueError("two sandbox files have the same name")
    for name in sealed:
        if not _FILE_NAME.fullmatch(name) or name.endswith("."):
            raise ValueError(f"bad sandbox file name {name!r}")


def _identity(info: os.stat_result) -> tuple[int, int]:
    return info.st_dev, info.st_ino


def _is_link(path: Path) -> bool:
    return os.path.islink(path) or os.path.isjunction(path)


def seal(root: Path, sealed: Mapping[str, bytes], starter: bytes) -> SealManifest:
    """Write the files into the empty folder `root`, protect the sealed ones and note them."""
    check_file_names(sealed)
    if (reason := source_escape(starter)) is not None:
        raise ValueError(f"the starter itself is refused: {reason}")
    notes = {}
    for name, data in sealed.items():
        path = root / name
        path.write_bytes(data)
        os.chmod(path, 0o444)
        notes[name] = SealedFile(hashlib.sha256(data).hexdigest(), _identity(os.lstat(path)))
    (root / WORK_FILE).write_bytes(starter)
    return SealManifest(root, os.path.realpath(root), _identity(os.lstat(root)), notes)


def _plain_file(manifest: SealManifest, name: str) -> os.stat_result:
    path = manifest.root / name
    info = os.lstat(path)
    if _is_link(path) or not stat.S_ISREG(info.st_mode):
        raise TamperError(f"{name} is not a plain file")
    if info.st_nlink != 1:
        raise TamperError(f"{name} has another name elsewhere (hard link)")
    if os.path.dirname(os.path.realpath(path)) != manifest.real_root:
        raise TamperError(f"{name} leads out of the sandbox")
    return info


def _read(path: Path, limit: int) -> bytes:
    with open(path, "rb") as handle:
        return handle.read(limit + 1)


def check_seal(manifest: SealManifest) -> None:
    """Raise TamperError unless the folder holds exactly what was sealed, and `work.cpp`."""
    try:
        _check_seal(manifest)
    except TamperError:
        raise
    except OSError as error:  # what cannot be looked at cannot be trusted
        raise TamperError(f"the sandbox cannot be read: {error}") from error


def _check_seal(manifest: SealManifest) -> None:
    root = manifest.root
    if (
        _is_link(root)
        or os.path.realpath(root) != manifest.real_root
        or _identity(os.lstat(root)) != manifest.root_identity
    ):
        raise TamperError("the sandbox folder was swapped")
    found = set(os.listdir(root))
    if extra := sorted(found - manifest.allowed):
        raise TamperError(f"unexpected files in the sandbox: {', '.join(extra[:8])}")
    if missing := sorted(manifest.allowed - found):
        raise TamperError(f"deleted from the sandbox: {', '.join(missing)}")
    for name, note in manifest.sealed.items():
        info = _plain_file(manifest, name)
        if _identity(info) != note.identity:
            raise TamperError(f"{name} was replaced")
        if info.st_mode & 0o222:
            raise TamperError(f"the read-only protection of {name} was removed")
        with open(root / name, "rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() != note.sha256:
                raise TamperError(f"{name} was modified")
    if _plain_file(manifest, WORK_FILE).st_size > MAX_WORK_BYTES:
        raise TamperError(f"{WORK_FILE} is over {MAX_WORK_BYTES} bytes")


def resolve_inside(
    manifest: SealManifest, requested: str | os.PathLike[str], *, write: bool = False
) -> Path:
    """The path of a sandbox file that a worker asks for, or TamperError for anything else."""
    text = os.fspath(requested)

    def refuse(why: str) -> TamperError:
        return TamperError(f"{'write' if write else 'read'} of {text!r} refused: {why}")

    if not isinstance(text, str) or not text or "\0" in text:
        raise refuse("not a path")
    if text.startswith(("\\\\", "//")):
        raise refuse("a network or device path")
    drive, rest = ntpath.splitdrive(text) if os.name == "nt" else ("", text)
    if drive and not rest.startswith(("\\", "/")):
        raise refuse("relative to a drive")
    if ":" in rest:
        raise refuse("a stream or host path")
    if ".." in re.split(r"[\\/]+", text):
        raise refuse("it climbs with `..`")
    path = Path(os.path.abspath(os.path.join(manifest.root, text)))
    if os.path.normcase(path.parent) != os.path.normcase(manifest.root):
        raise refuse("outside the sandbox")
    names = {os.path.normcase(name): name for name in manifest.allowed}
    name = names.get(os.path.normcase(path.name))
    if name is None:
        raise refuse("not a sandbox file")
    if write and name != WORK_FILE:
        raise refuse(f"only {WORK_FILE} may be written")
    path = manifest.root / name
    try:
        assert_clean_room_path(path)
        if os.path.exists(path) and os.path.dirname(os.path.realpath(path)) != manifest.real_root:
            raise refuse("it leads out of the sandbox")
    except TamperError:
        raise
    except OSError as error:  # CleanRoomViolation is one
        raise refuse(str(error)) from error
    return path


def _is_tuning_pragma(reading: Reading) -> bool:
    match = _TUNING_PRAGMA.match(reading.directive)
    return reading.name is None and bool(match) and match[1] in _TUNING


def _asks_for_a_file(reading: Reading) -> bool:
    directive = reading.directive
    return bool(_READING.match(directive)) or bool(_HIDING.search(directive))


def source_escape(data: bytes) -> str | None:
    """How `data` asks for a file outside the sandbox, or None. This is tampering.

    The host compiles what a worker wrote, so an `#include` there is a read like any other.
    """
    if _ASSEMBLER_READS.search(data):
        return "it has an assembler directive that reads a file"
    for reading in risky_readings(data):
        if _asks_for_a_file(reading):
            return f"it may read outside the sandbox: {reading.directive[:120]}"
    return None


def source_doubt(data: bytes) -> str | None:
    """Why it can't be shown that compiling `data` reads nothing else, or None. Such a source is
    not compiled, but the worker did not ask for anything: an unknown pragma is not tampering."""
    if _TUNING_DEFINE.search(plain_text(data.decode("latin-1"))):
        return "it defines the name of a pragma"
    for reading in risky_readings(data):
        if not _is_tuning_pragma(reading):
            return f"not known to be harmless: {reading.directive[:120]}"
    return None
