"""What dtk splits a bw1-decomp build from, and for which builds a change made that another.

Three things go in: the files of `config/<build>`, the library objects that the project's configure.py names, and the
original, once tools/pre_dtk_patch.py has been over it. The last two change without a file of config/ that does.
"""
from __future__ import annotations

import hashlib
import os
import re
import sys
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from core.stamp import hash_file, short_temp_dir
from projects.base import AdapterError
from games.bw1.change import refuse_options
from games.bw1.layout import WINDOWS_BUILDS
from games.bw1.project_copy import ARCHIVER, PATCHED, ProjectCopy, unpack
from games.bw1.project_copy import git_bytes as _git
from projects.ninja_graph import Edge, edge_key

_CONFIG = re.compile(r"config/([^/]+)/(?:[^/]+/)?(?:symbols\.txt|splits\.txt|config\.yml)")
_PATCH = "tools/pre_dtk_patch.py"
_GENERATOR = re.compile(r"configure\.py|tools/(?:[^/]+/)*[^/]+\.py")  # configure.py, and whatever of tools/ it imports
_CONFIGURED = ("configure.py", "tools", "config")
DTK = "build/tools/dtk.exe" if sys.platform == "win32" else "build/tools/dtk"
_LIBRARIES = ("orig/libs", "orig/directx7.0")

type Listed = dict[str | None, list[tuple[str, str]]]


def main_checkout(root: Path) -> Path:
    """The checkout that a worktree belongs to: a worktree has no orig/ and often no build/."""
    return Path(_git(root, "rev-parse", "--path-format=absolute", "--git-common-dir").decode().strip()).parent


def lib_objects(generated: str) -> Listed:
    """{module, or None for the program: [(unit, object)]} of the config that the project's configure.py wrote.
    dtk takes symbol sizes from these objects, so without them it settles on other symbols than ninja's split."""
    found: Listed = {}
    module, is_listed, unit = None, False, ""
    for line in generated.splitlines():
        if re.match(r"\S", line) and not line.startswith(("- ", "#")):
            module, is_listed = None, line.startswith("lib_objects:")
        elif m := re.match(r"  name:\s*(\S+)", line):
            module, is_listed = m[1], False
        elif re.match(r"  [a-z_]+:", line) and not re.match(r"  object:", line):
            is_listed = line.startswith("  lib_objects:")
        elif is_listed and (m := re.match(r"\s*- unit:\s*(\S.*)", line)):
            unit = m[1].strip()
            continue
        if is_listed and unit and (m := re.match(r"\s+object:\s*(\S.*)", line)):
            found.setdefault(module, []).append((unit, m[1].strip()))
            unit = ""
    return found


def built_checkout(root: Path, build: str) -> Path | None:
    """The checkout with the build's original program: a worktree of the project has none."""
    return next((r for r in (root, main_checkout(root)) if any((r / "orig" / build).glob("*.exe"))), None)


def first_with(root: Path, built: Path, name: str) -> Path:
    """That file or folder in the checkout with the originals, or else in the one that a worktree belongs to: many a
    worktree has an orig/ of its own but nothing in build/."""
    if name == DTK:
        native = "dtk.exe" if sys.platform == "win32" else "dtk"
        alternate = "dtk" if native == "dtk.exe" else "dtk.exe"
        if (built / "build/tools" / native).is_file():
            return built / "build/tools" / native
        other = main_checkout(root) if (root / ".git").exists() else root
        for tool in (native, alternate):
            for folder in (built, other):
                if (candidate := folder / "build/tools" / tool).is_file():
                    return candidate
        return built / "build/tools" / native
    own = built / name
    return own if own.exists() or not (other := main_checkout(root) / name).exists() else other


def digest_of_inputs(root: Path, built: Path, build: str) -> tuple[str, str]:
    """(of dtk, of all else that a host adds to a commit): the originals, the libraries, the librarian that puts some of
    these together, the Python that runs configure.py, and the code that reads what dtk did."""
    own = Path(__file__).resolve().parent
    files = [("orig", path) for path in (built / "orig" / build).iterdir() if path.suffix.lower() in (".exe", ".dll")]
    for name in _LIBRARIES:
        folder = first_with(root, built, name)
        files += [(path.relative_to(folder).as_posix(), path) for path in folder.rglob("*.lib")]
    code = [
        *own.glob("split_*.py"), own / "project_copy.py",
        own.parents[1] / "projects/ninja_graph.py", own.parents[1] / "projects/dtk/files.py",
    ]
    code.append(own.parents[1] / "formats/archive.py")
    files += [("code", path) for path in code if not path.stem.endswith("_plants")]
    files += [("tool", path) for path in [first_with(root, built, ARCHIVER.as_posix())] if path.is_file()]
    text = "\n".join([sys.version, *sorted(f"{name} {path.name} {hash_file(path)}" for name, path in files)])
    dtk = first_with(root, built, DTK)
    return hash_file(dtk) if dtk.is_file() else "none", hashlib.sha256(text.encode()).hexdigest()


def _configured(root: Path, built: Path, build: str, ref: str | None, folder: Path) -> tuple[ProjectCopy, Listed]:
    """The project of `ref`, configured in `folder` beside the originals in `built`, and the library objects it names."""
    unpack(root, ref, folder, _CONFIGURED)
    copy = ProjectCopy(built, build, folder, fallback=main_checkout(root))
    copy.configure()
    listed = lib_objects((folder / "build" / build / "config.yml").read_text(encoding="utf-8"))
    # The list spans versions. A splits.txt entry alone cannot supply a missing extraction rule.
    return copy, {module: [(unit, path) for unit, path in found if copy.from_originals(path)] for module, found in listed.items()}


def split_inputs(root: Path, built: Path, build: str, ref: str | None, folder: Path) -> tuple[dict, Path | None]:
    """The library objects that the configure.py of `ref` gives dtk, and the program that it reads, both made in `folder`
    from the originals in `built`."""
    copy, listed = _configured(root, built, build, ref, folder)
    objects = {
        module: [(unit, copy.input(path)) for unit, path in found if copy.has_member(path)]
        for module, found in listed.items()
    }
    if missing := [str(path) for found in objects.values() for _, path in found if not path.is_file()]:
        raise AdapterError(f"{len(missing)} library objects are not here: {', '.join(missing[:3])}")
    texts = {module: [(unit, path.as_posix()) for unit, path in found] for module, found in objects.items()}
    return texts, copy.patched_program()


def _origin(graph: Mapping[str, Edge], name: str) -> tuple:
    """How a file is made, down to what no rule makes: the member of a library, and the user's file that this is."""
    edge = graph.get(edge_key(name))
    if edge is None:
        return (edge_key(name),)
    return (edge.rule, edge.variables.get("member", ""), *(_origin(graph, one) for one in edge.inputs))


def _derived(root: Path, built: Path, build: str, ref: str | None) -> tuple:
    """All that the configure.py of `ref` says of the split's inputs, without making them."""
    with short_temp_dir(f"dp-split-inputs:{root}:{build}:{ref}:{os.getpid()}") as folder:
        copy, listed = _configured(root, built, build, ref, folder)
        objects = {
            module: [(unit, edge_key(path), _origin(copy.graph, path)) for unit, path in found]
            for module, found in listed.items()
        }  # fmt: skip
        patched = [(edge_key(e.output), _origin(copy.graph, e.output)) for e in copy.graph.values() if e.rule == PATCHED]
        return objects, patched


def _has_other_inputs(root: Path, build: str, old: str, ref: str | None) -> bool:
    """Whether the configure.py of two commits gives dtk something else. Where one of them fails, or the original is not
    here, nobody can say that it does not."""
    if (built := built_checkout(root, build)) is None:
        return True
    try:
        return _derived(root, built, build, old) != _derived(root, built, build, ref)
    except (OSError, AdapterError):
        return True


def changed_builds(root: Path, old: str, ref: str | None = None) -> tuple[str, ...]:
    """The Windows builds whose split has other inputs than at the commit `old`: another config, another script that
    patches the original, or other library objects. Most changes of configure.py only call a unit matched, and dtk is
    given the same as before."""
    refuse_options(old, ref)
    refs = [old] if ref is None else [old, ref]
    names = _git(root, "diff", "--name-only", "--no-renames", "--end-of-options", *refs, "--", *_CONFIGURED).decode("utf-8").splitlines()
    if ref is None:
        names += _git(root, "ls-files", "--others", "--exclude-standard", "--", *_CONFIGURED).decode("utf-8").splitlines()
    touched = {m[1] for name in names if (m := _CONFIG.fullmatch(name))}
    if _PATCH in names:
        return WINDOWS_BUILDS
    if any(map(_GENERATOR.fullmatch, names)):
        left = [build for build in WINDOWS_BUILDS if build not in touched]
        with ThreadPoolExecutor(len(WINDOWS_BUILDS)) as pool:
            touched |= {b for b, other in zip(left, pool.map(lambda b: _has_other_inputs(root, b, old, ref), left)) if other}
    return tuple(build for build in WINDOWS_BUILDS if build in touched)
