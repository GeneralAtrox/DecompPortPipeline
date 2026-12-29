"""Linux wibo + M2 drive-letter staging, path unmapping, and case-insensitive binary resolution.

Under Linux wibo, MSVC `cl.exe` sees `/` as `Z:\\` and optional `WIBO_DRIVE_<X>=<dir>` roots as
`<X>:\\`, and emits Windows-style `#line` paths from `/E`. This module keeps staging, `/Fd`
separators, `#line` unmapping, and companion DLL discovery sound on both Windows and POSIX.
"""
from __future__ import annotations

import ntpath
import os
import posixpath
import re
from collections.abc import Mapping
from pathlib import Path

_DRIVE_PATH = re.compile(r"^([A-Za-z]):(?:[\\/](.*))?$")
_DRIVE_TOKEN = re.compile(r"^([A-Za-z]):[\\/](.+)$")
_WIBO_NAMES = frozenset({"wibo", "wibo.exe"})


def is_wibo_toolchain(toolchain: object | None) -> bool:
    """Whether `toolchain` launches its compiler through `wibo`."""
    if toolchain is None:
        return False
    bins = getattr(toolchain, "binaries", None)
    if bins:
        return Path(bins[0]).name.lower() in _WIBO_NAMES
    cmd = getattr(toolchain, "command", None)
    return bool(cmd) and Path(cmd[0]).name.lower() in _WIBO_NAMES


def is_windows_drive_path(path: str) -> bool:
    return bool(_DRIVE_PATH.match(path))


def parse_drive_token(token: str) -> tuple[str, str] | None:
    """Parse a wibo drive-prefixed `source_token` like `E:\\builds\\...\\Unit.cpp`.

    Refuses drive `Z:` (wibo's host root), control characters, empty tails, and `..` traversal.
    """
    match = _DRIVE_TOKEN.fullmatch(token)
    if not match:
        return None
    drive = match[1].upper()
    if drive == "Z":
        return None
    tail = match[2].replace("\\", "/")
    if not tail or "\x00" in tail or any(ord(c) < 32 for c in tail):
        return None
    parts = [part for part in tail.split("/") if part not in ("", ".")]
    if not parts or any(part == ".." or ":" in part for part in parts):
        return None
    return drive, "/".join(parts)


def planned_source_layout(job: object, folder: Path) -> tuple[Path, Path, str | Path, dict[str, str]]:
    """Compute `(source_path, run_dir, src_arg, extra_env)` without modifying the filesystem.

    Raises ValueError on `/FC` combined with `source_token`, drive tokens without `wibo`,
    absolute `cl_dir`, or any path escaping `folder`.
    """
    token = getattr(job, "source_token", None)
    root = folder.resolve()
    if token is None:
        source_name = getattr(job, "source_name", "work.cpp")
        path = folder / source_name
        if path.parent != folder and not path.resolve().is_relative_to(root):
            raise ValueError(f"source outside staging folder: {source_name}")
        return path, getattr(job, "working_dir", None) or folder, path, {}

    if any(f.upper() in ("/FC", "-FC") for f in getattr(job, "flags", ())):
        raise ValueError("/FC cannot be combined with literal source_token")
    cl_dir = getattr(job, "cl_dir", None)
    if cl_dir is not None and (":" in cl_dir or cl_dir.startswith(("/", "\\"))):
        raise ValueError(f"cl_dir must be a relative path: {cl_dir!r}")

    if ":" in token:
        parsed = parse_drive_token(token)
        if parsed is None or not is_wibo_toolchain(getattr(job, "toolchain", None)):
            raise ValueError(f"source_token must be a relative path: {token!r}")
        drive, rel_posix = parsed
        drive_root = folder / f"drive_{drive.lower()}"
        path = drive_root / rel_posix
        if not path.resolve().is_relative_to(drive_root.resolve()):
            raise ValueError(f"source_token escapes staging folder: {token!r}")
        run_dir = (folder / cl_dir.replace("\\", "/")) if cl_dir is not None else folder
        if not run_dir.resolve().is_relative_to(root):
            raise ValueError(f"cl_dir escapes staging folder: {cl_dir!r}")
        return path, run_dir, token, {f"WIBO_DRIVE_{drive}": str(drive_root)}

    if not token or token.startswith(("/", "\\")):
        raise ValueError(f"source_token must be a relative path: {token!r}")
    rel_fs = token.replace("\\", "/")
    if cl_dir is not None:
        run_dir = folder / cl_dir.replace("\\", "/")
    else:
        up = sum(1 for part in rel_fs.split("/") if part == "..")
        run_dir = folder.joinpath(*(f"d{i}" for i in range(up))) if up else folder
    if not run_dir.resolve().is_relative_to(root):
        raise ValueError(f"cl_dir escapes staging folder: {cl_dir!r}")
    path = run_dir / rel_fs
    if not path.resolve().is_relative_to(root):
        raise ValueError(f"source_token escapes staging folder: {token!r}")
    return path, run_dir, token, {}


def stage_compile_source(
    job: object, folder: Path, source: bytes
) -> tuple[Path, Path, str | Path, dict[str, str]]:
    """Stage `source` inside `folder` according to `job.source_token`/`cl_dir` (or `source_name`)."""
    path, run_dir, src_arg, extra_env = planned_source_layout(job, folder)
    run_dir.mkdir(parents=True, exist_ok=True)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(source)
    return path, run_dir, src_arg, extra_env


def pdb_flag_for(toolchain: object | None, pdb_name: str = "vc71.pdb") -> str:
    """Emit a host/wibo-clean `/Fd{tmp}<sep><pdb_name>` flag."""
    sep = "/" if (os.name != "nt" or is_wibo_toolchain(toolchain)) else "\\"
    return f"/Fd{{tmp}}{sep}{pdb_name}"


def wibo_drive_roots(env: Mapping[str, str], *, wibo: bool) -> dict[str, str]:
    """Map single-letter uppercase drive names to host paths from `WIBO_DRIVE_*` + `Z -> /`."""
    roots: dict[str, str] = {}
    for key, value in env.items():
        upper = key.upper()
        if upper.startswith("WIBO_DRIVE_") and len(upper) == 12 and upper[11].isalpha() and value:
            roots[upper[11]] = value
    if wibo and "Z" not in roots:
        roots["Z"] = "/"
    return roots


def _join_drive_root(root: str, tail: str) -> str:
    if root.startswith("/"):
        joined = posixpath.join(root, tail.lstrip("/")) if tail else root
        return posixpath.normpath(joined)
    return os.path.normpath(os.path.join(root, tail.lstrip("/"))) if tail else os.path.normpath(root)


def unmap_wibo_paths(path: str, env: Mapping[str, str], *, wibo: bool) -> tuple[str, ...]:
    """Translate a Windows-style path reported under `wibo` into candidate host path(s).

    Returns `()` for a drive-prefixed path whose drive is not mapped in `env` (or `Z:` under wibo),
    preventing unmapped drives from silently falling through as relative paths.
    """
    match = _DRIVE_PATH.fullmatch(path)
    if match:
        roots = wibo_drive_roots(env, wibo=wibo)
        root = roots.get(match[1].upper())
        if root is None:
            return ()
        raw_tail = (match[2] or "").replace("\\", "/")
        clamped = ntpath.normpath(path.replace("/", "\\"))
        clamped_tail = clamped[2:].lstrip("\\").replace("\\", "/")
        candidates = (_join_drive_root(root, raw_tail), _join_drive_root(root, clamped_tail))
        return tuple(dict.fromkeys(candidates))
    if wibo and "\\" in path:
        return (path.replace("\\", "/"),)
    return (path,)


def resolve_posix_ci(path: str) -> str:
    """On POSIX, resolve case-folded compiler paths (e.g. `z:\\opt\\vc71_3077`) to on-disk case."""
    if os.name == "nt" or os.path.exists(path):
        return path
    parts = Path(path).parts
    if not parts:
        return path
    cur = Path(parts[0])
    if not cur.exists():
        return path
    for part in parts[1:]:
        direct = cur / part
        if direct.exists():
            cur = direct
            continue
        if not cur.is_dir():
            return path
        folded = part.casefold()
        try:
            hit = next((e.name for e in os.scandir(cur) if e.name.casefold() == folded), None)
        except OSError:
            return path
        if hit is None:
            return path
        cur = cur / hit
    return str(cur)


def _walk_ci(folder: Path, rel_parts: tuple[str, ...]) -> Path | None:
    cur = folder
    for part in rel_parts:
        direct = cur / part
        if direct.exists():
            cur = direct
            continue
        if not cur.is_dir():
            return None
        folded = part.casefold()
        try:
            hit = next((e.name for e in os.scandir(cur) if e.name.casefold() == folded), None)
        except OSError:
            return None
        if hit is None:
            return None
        cur = cur / hit
    return cur if cur.is_file() else None


def resolve_case_insensitive(folder: Path, rel_name: str, *, allow_parent_dll: bool = False) -> Path | None:
    """Resolve a compiler binary/DLL in `folder` case-insensitively (plus VC71 sibling dirs)."""
    exact = folder / rel_name
    if exact.is_file():
        return exact
    parts = Path(rel_name).parts
    if hit := _walk_ci(folder, parts):
        return hit
    if allow_parent_dll and len(parts) == 1 and rel_name.lower().endswith(".dll") and folder.name.lower() == "bin":
        for extra in (folder.parent, folder.parent / "Common7" / "IDE"):
            if hit := _walk_ci(extra, parts):
                return hit
    return None
