"""A copy of bw1-decomp's project files as one commit or the working tree has them, configured for one build.

`configure.py` says how a build is split and linked, and its answers change with the commit. So it runs in the copy,
and what a host's `build/` holds of another commit is not asked. `build/lib` belongs to whatever build was made last:
its libraries are made again from `orig`. The checkout is only read.
"""
from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tarfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path, PureWindowsPath

from core.run_scope import compiler_timeout
from core.worker.sandbox_exec import SandboxExec
from formats.archive import archive_members
from projects.base import AdapterError
from projects.ninja_graph import Edge, edge_key, read_graph
from projects.wave_judge import execute

_EXPORTS = ("lhlogr.dll", "lhaudiodllr.dll")  # configure.py reads what these export
ARCHIVER = Path("build/compilers/MSVC/6.5/lib.exe")
_REMADE = frozenset({"copy_lib", "extract_lib_obj", "archive"})
PATCHED = "predtk"  # the rule that makes the program that dtk reads, by a script of the project
_TIMEOUT_S = 120.0


def run(command: Sequence[str | Path], folder: Path, timeout_s: float | None = None) -> None:
    """A tool of the project, which has to end well."""
    code, text = execute(command, folder, compiler_timeout(_TIMEOUT_S) if timeout_s is None else timeout_s)
    if code:
        raise AdapterError(f"{Path(command[0]).name} gave code {code}: {text[-400:]}")


def git_bytes(root: Path, *words: str, ok: tuple[int, ...] = (0,)) -> bytes:
    """What git prints, with the line endings of the commit."""
    env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_NO_LAZY_FETCH": "1"}
    command = ["git", "-c", "core.quotepath=off", "-c", "core.autocrlf=false", *words]
    done = SandboxExec.run(
        command, cwd=root, env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=_TIMEOUT_S
    )
    if done.returncode not in ok:
        raise AdapterError(f"git {' '.join(words)}: {done.stderr.decode('utf-8', 'replace').strip()}")
    return done.stdout


def uncommitted(root: Path, paths: Sequence[str]) -> tuple[str, ...]:
    """The files below `paths` that differ from HEAD or that git does not know, deleted ones too."""
    changed = git_bytes(root, "diff", "--name-only", "--no-renames", "-z", "HEAD", "--", *paths)
    new = git_bytes(root, "ls-files", "--others", "--exclude-standard", "-z", "--", *paths)
    names = (changed + new).decode("utf-8", "replace").split("\0")
    return tuple(sorted({name for name in names if name}))


def unpack(root: Path, ref: str | None, folder: Path, paths: Sequence[str]) -> tuple[str, int]:
    """`paths` of a commit, or of the working tree with ref=None: (commit, uncommitted files on top of it).
    A revision that came from outside is checked by the caller, as git would take `--output=` for an option."""
    commit = git_bytes(root, "rev-parse", "--verify", "--end-of-options", f"{ref or 'HEAD'}^{{commit}}").decode().strip()
    listed = git_bytes(root, "ls-tree", "--name-only", "-z", commit, "--", *paths).decode("utf-8")
    if present := [name for name in listed.split("\0") if name]:
        with tarfile.open(fileobj=io.BytesIO(git_bytes(root, "archive", "--format=tar", commit, *present))) as packed:
            packed.extractall(folder, filter="data")
    changed = uncommitted(root, paths) if ref is None else ()
    for name in changed:
        copy = folder / name
        copy.unlink(missing_ok=True)
        if (root / name).is_file():
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / name, copy)
    return commit, len(changed)


@dataclass
class ProjectCopy:
    """`root` is the checkout that has the originals and `build/`. `folder` holds the copy, see `unpack`, and all that
    is made anew for it. `fallback` is a checkout that has what `root` lacks: that of a worktree has no `build/`."""

    root: Path
    build: str
    folder: Path
    _made: dict[str, Path] = field(default_factory=dict, repr=False)
    _members: dict[Path, dict[str, bytes]] = field(default_factory=dict, repr=False)
    fallback: Path | None = field(default=None, kw_only=True)

    def host(self, name: str | Path) -> Path:
        """What the checkout holds by this name, or else the fallback."""
        own = self.root / name
        return own if self.fallback is None or own.exists() else self.fallback / name

    def configure(self) -> None:
        """Run the copy's own configure.py, beside the originals that it reads."""
        for name, suffix in (("libs", ".lib"), ("directx7.0", ".lib"), (self.build, ".dll")):
            folder = self.host(Path("orig", name))
            for path in folder.rglob(f"*{suffix}"):
                if suffix == ".dll" and (path.parent != folder or path.name.lower() not in _EXPORTS):
                    continue
                copy = self.folder / "orig" / name / path.relative_to(folder)
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, copy)
        run([sys.executable, "-B", "configure.py", "--version", self.build], self.folder)

    @cached_property
    def graph(self) -> dict[str, Edge]:
        return read_graph((self.folder / "build.ninja").read_text(encoding="utf-8"))

    def from_originals(self, name: str) -> bool:
        """Can the split make this object without borrowing any of the host's build outputs?"""
        edge = self.graph.get(edge_key(name))
        if edge is None:
            return edge_key(name).startswith("orig/")
        if edge.rule == "copy_lib":
            return edge_key(edge.inputs[0]).startswith("orig/")
        return edge.rule in _REMADE and all(self.from_originals(part) for part in edge.inputs)

    def has_member(self, name: str) -> bool:
        """Some versions list extra extraction rules for members of a different version's CRT."""
        edge = self.graph.get(edge_key(name))
        if edge is None or edge.rule != "extract_lib_obj":
            return True
        return edge.variables["member"] in self._library(self.input(edge.inputs[0]))

    def input(self, name: str) -> Path:
        """A file that the build reads: that of the checkout, or one of the shared libraries, made again."""
        edge = self.graph.get(edge_key(name))
        if edge is None or edge.rule not in _REMADE:
            return self.host(name)
        key = edge_key(name)
        if key in self._made:
            return self._made[key]
        made = self._made[key] = self.folder / PureWindowsPath(name)
        made.parent.mkdir(parents=True, exist_ok=True)
        match edge.rule:
            case "copy_lib":
                shutil.copyfile(self.host(edge.inputs[0]), made)
            case "extract_lib_obj":
                members, member = self._library(self.input(edge.inputs[0])), edge.variables["member"]
                if member not in members:
                    raise AdapterError(f"{edge.inputs[0]} has no {member}")
                made.write_bytes(members[member])
            case "archive":
                self.archive(made, [self.input(part) for part in edge.inputs])
        return made

    def archive(self, made: Path, objects: Sequence[Path]) -> None:
        """A library of these objects, by the project's own librarian."""
        made.parent.mkdir(parents=True, exist_ok=True)
        made.unlink(missing_ok=True)  # it would add to a library that is there
        parts = made.with_suffix(".rsp")
        parts.write_text("\n".join(map(str, objects)), encoding="utf-8")
        run([self.host(ARCHIVER), "/nologo", "/ignore:4078", f"/out:{made}", f"@{parts}"], self.folder)

    def _library(self, path: Path) -> dict[str, bytes]:
        if path not in self._members:
            members = self._members[path] = {}
            for name, content in archive_members(path.read_bytes()):
                members.setdefault(name, content)
        return self._members[path]

    def patched_program(self) -> Path | None:
        """The program that dtk reads, made from the original by the copy's own script. None if this commit has no such
        step."""
        edge = next((e for e in self.graph.values() if e.rule == PATCHED), None)
        if edge is None:
            return None
        made = self.folder / PureWindowsPath(edge.output)
        made.parent.mkdir(parents=True, exist_ok=True)
        run([sys.executable, "-B", "tools/pre_dtk_patch.py", self.host(edge.inputs[0]), made], self.folder)
        return made
