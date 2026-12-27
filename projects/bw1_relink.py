"""The five Windows builds of bw1-decomp, linked again with the project's own linker.

Everything is written into a temp folder; the checkout is only read. Its `build.ninja` is that of
one build, so each build gets a graph of its own from the project's `configure.py`, run in a copy
of the commit that the objects of the build were made at. The libraries that all builds share in
`build/lib` are made again too, since they are those of the last build.
"""
from __future__ import annotations

import io
import re
import shutil
import sys
import tarfile
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cached_property
from pathlib import Path, PureWindowsPath

from core.run_scope import compiler_timeout
from core.stamp import short_temp_dir
from formats import load_object
from formats.archive import archive_members
from projects.base import AdapterError, GateCheck, read_input, sha1_of
from projects.bw1_gates import Relinked, expected_hashes
from projects.bw1_layout import WINDOWS_BUILDS
from projects.ninja_graph import Edge, edge_key, read_graph
from projects.wave_judge import execute, mutated
from projects.waves import _git

PROGRAM = "runblack-linked.exe"
MODULES = (
    "LHAudio-linked.dll", "LHLog-linked.dll", "LHMultiplayer-linked.dll", "LHDialog-linked.dll",
    PROGRAM,  # the last: the project's post-link step reads all of them
)  # fmt: skip
# The original's own object is linked for these. configure.py calls the unit Matching, but no object
# of it links to the original's bytes: not the one in build/, and not a fresh compile.
SPLIT_INSTEAD: Mapping[str, tuple[str, ...]] = {"BW1W120": ("Black/GJPersistent",)}
_MUTANT = ("BW1WCI", "Black/Camera")  # the smallest link, and an object of the project's source in it
_COPIED = ("configure.py", "tools", "config", "src")
_EXPORTS = ("lhlogr.dll", "lhaudiodllr.dll")  # configure.py reads what these export
LINKER = Path("build/tools/llvm/bin/lld-link.exe")
_DTK = Path("build/tools/dtk.exe")
_ARCHIVER = Path("build/compilers/MSVC/6.5/lib.exe")
_REMADE = frozenset({"copy_lib", "extract_lib_obj", "archive"})
_UNIT = re.compile(r"(?:^|/)build/[^/]+/(?:[^/]+/)?(?:src|obj)/(.+?)(?:\.fold)?\.o$", re.IGNORECASE)
_TIMEOUT_S = 120.0


def run(command: Sequence[str | Path], folder: Path, timeout_s: float | None = None) -> None:
    """A tool of the project, which has to end well."""
    code, text = execute(command, folder, compiler_timeout(_TIMEOUT_S) if timeout_s is None else timeout_s)
    if code:
        raise AdapterError(f"{Path(command[0]).name} gave code {code}: {text[-400:]}")


def unit_of(path: str) -> str:
    """`Black/Camera` for its object, compiled, folded or split; empty for any other file."""
    found = _UNIT.search(path.replace("\\", "/"))
    return found[1] if found else ""


def built_at(root: Path, build: str) -> str:
    """The commit that the checkout stood at when the build was last configured."""
    stamps = [(root / "build" / build / "config.json").stat().st_mtime]
    graph = root / "build.ninja"
    if graph.is_file() and f"post_link_patch.py --version {build} " in read_input(graph):
        stamps.append(graph.stat().st_mtime)
    when = datetime.fromtimestamp(max(stamps), UTC).strftime("%Y-%m-%d %H:%M:%S +0000")
    return _git(root, "rev-parse", "--verify", f"HEAD@{{{when}}}").decode("ascii").strip()


@dataclass
class BuildLink:
    """How one build is linked. `folder` is its own, for the copy of the project and all that is
    made anew for it."""

    root: Path
    build: str
    folder: Path
    commit: str = ""
    _made: dict[str, Path] = field(default_factory=dict)
    _members: dict[Path, dict[str, bytes]] = field(default_factory=dict)

    def prepare(self) -> BuildLink:
        self.commit = built_at(self.root, self.build)
        data = _git(self.root, "archive", "--format=tar", self.commit, *_COPIED)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            archive.extractall(self.folder, filter="data")
        original = self.root / "orig"
        libraries = [p for name in ("libs", "directx7.0") for p in (original / name).rglob("*.lib")]
        dlls = [p for p in (original / self.build).glob("*.dll") if p.name.lower() in _EXPORTS]
        config = self.root / "build" / self.build / "config.json"
        for path in (*libraries, *dlls, config):
            copy = self.folder / path.relative_to(self.root)
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, copy)
        run([sys.executable, "-B", "configure.py", "--version", self.build], self.folder)
        for name in self.libraries:
            self.input(name)
        for module in MODULES:
            for path in self.edge(module).inputs:
                self.input(path)
        return self

    @cached_property
    def graph(self) -> dict[str, Edge]:
        return read_graph((self.folder / "build.ninja").read_text(encoding="utf-8"))

    @cached_property
    def wanted(self) -> dict[str, str]:
        """{file: SHA-1} of what the project's list says is built."""
        listed = expected_hashes(self.root, self.build)
        return {name: digest for name, digest in listed.items() if name.startswith("build/")}

    @property
    def libraries(self) -> list[str]:
        return [name for name in self.wanted if name.startswith("build/lib/")]

    def edge(self, module: str) -> Edge:
        return self.graph[f"build/{self.build}/{module}".casefold()]

    def input(self, name: str) -> Path:
        """The file to link: that of the checkout, or one of the shared libraries, made again."""
        edge = self.graph.get(edge_key(name))
        if edge is None or edge.rule not in _REMADE:
            return self.root / name
        if name in self._made:
            return self._made[name]
        made = self._made[name] = self.folder / PureWindowsPath(name)
        made.parent.mkdir(parents=True, exist_ok=True)
        match edge.rule:
            case "copy_lib":
                shutil.copyfile(self.root / edge.inputs[0], made)
            case "extract_lib_obj":
                made.write_bytes(self._library(self.input(edge.inputs[0]))[edge.variables["member"]])
            case "archive":
                parts = made.with_suffix(".rsp")
                parts.write_text("\n".join(str(self.input(part)) for part in edge.inputs))
                tool = self.root / _ARCHIVER
                run([tool, "/nologo", "/ignore:4078", f"/out:{made}", f"@{parts}"], self.folder)
        return made

    def _library(self, path: Path) -> dict[str, bytes]:
        if path not in self._members:
            members = self._members[path] = {}
            for name, content in archive_members(path.read_bytes()):
                members.setdefault(name, content)
        return self._members[path]

    def fold(self, unit: str, compiled: Path, out: Path) -> bool:
        """What the project does with a compiled object before the link, for the builds that need
        it. False if this build links the object as it is."""
        found = [
            edge for module in MODULES for name in self.edge(module).inputs
            if unit_of(name).casefold() == unit.casefold()
            and (edge := self.graph.get(edge_key(name))) and edge.rule == "fold"
        ]  # fmt: skip
        if not found:
            return False
        config = self.folder / PureWindowsPath(found[0].variables["config"])
        words = ["--unit", found[0].variables["unit"], *found[0].words("fold_args")]
        run([self.root / _DTK, "coff", "fold", compiled, config, *words, "-o", out], self.folder)
        return True

    def commands(
        self, out: Path, linker: Path, objects: Mapping[str, Path] | None = None,
        modules: Sequence[str] = MODULES,
    ) -> tuple[tuple[str, ...], ...]:  # fmt: skip
        """The link of each module into `out/build/<build>`. `objects` stand in for the project's
        own, by `unit_of`; each of them has to be linked somewhere."""
        target = out / "build" / self.build
        target.mkdir(parents=True, exist_ok=True)
        given = {unit.casefold(): path for unit, path in (objects or {}).items()}
        split = {unit.casefold() for unit in SPLIT_INSTEAD.get(self.build, ())} - given.keys()
        used, found = set(), []
        for module in modules:
            edge, paths = self.edge(module), []
            for name in edge.inputs:
                path, unit = self.input(name), unit_of(name).casefold()
                if unit in given:
                    path = given[unit]
                    used.add(unit)
                elif unit in split:
                    path = self.root / "build" / self.build / "obj" / f"{unit_of(name)}.o"
                paths.append(str(path))
            listed = target / f"{module}.rsp"
            listed.write_text("\n".join([*paths, edge.variables.get("rspflags", "")]), encoding="utf-8")
            script = self.root / edge.variables["ldscript"]
            flags = edge.words("ldflags")
            found.append((str(linker), f"@{script}", *flags, f"/OUT:{target / module}", f"@{listed}"))
        if missing := sorted(given.keys() - used):
            raise AdapterError(f"{self.build} links no {', '.join(missing)}")
        return tuple(found)

    def finish(self, out: Path) -> None:
        """The project's last step, which writes the files that build.sha1 names, once all modules
        are linked; and the libraries that they were linked with."""
        target = out / "build" / self.build
        shutil.copyfile(self.root / "build" / self.build / "config.json", target / "config.json")
        script = "tools/post_link_patch.py"
        last = [target / PROGRAM, target / PROGRAM.replace("-linked", "")]
        run([sys.executable, "-B", script, "--version", self.build, *last], self.folder)
        for name in self.libraries:
            (out / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(self.input(name), out / name)

    def verdicts(self, out: Path) -> dict[str, bool]:
        return {name: sha1_of(out / name) == digest for name, digest in self.wanted.items()}

    def link(self, out: Path, objects: Mapping[str, Path] | None = None) -> dict[str, bool]:
        """Link all modules into `out`: {file: whether it is the original}."""
        commands = self.commands(out, self.root / LINKER, objects)
        with ThreadPoolExecutor(len(commands)) as pool:
            list(pool.map(lambda command: run(command, out), commands))
        self.finish(out)
        return self.verdicts(out)


def prepare_links(root: Path, folder: Path, builds: Sequence[str]) -> dict[str, BuildLink]:
    with ThreadPoolExecutor(len(builds)) as pool:
        links = [BuildLink(root, build, folder / "s" / build) for build in builds]
        for link in links:
            link.folder.mkdir(parents=True)
        return dict(zip(builds, pool.map(BuildLink.prepare, links)))


# --- the gate ----------------------------------------------------------------------------------


def refuses_a_mutant(link: BuildLink, unit: str, folder: Path) -> GateCheck:
    """One bit of one object, in a copy of it. The program that is linked with it has to be another,
    and all others the same: so the hashes speak of this link and of these objects."""
    path = link.root / "build" / link.build / "src" / f"{unit}.o"
    data, found = path.read_bytes(), load_object(path, link.build)
    one = next(symbol for symbol in found.symbols if symbol.is_function and symbol.section_index)
    copy = folder / "mutant" / f"{unit}.o"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(mutated(data, found.slice_symbol(one.name).raw_bytes))
    started = time.perf_counter()
    verdicts = link.link(folder / "mutant" / "o", {unit: copy})
    wrong = [name for name, same in verdicts.items() if not same]
    is_refused = wrong == [f"build/{link.build}/runblack.exe"]
    detail = f"one bit of {unit}.o changed, and not the original: {', '.join(wrong) or 'nothing'}"
    return GateCheck("a mutated object is refused", is_refused, detail, time.perf_counter() - started)


def relink_with(links: Mapping[str, BuildLink], folder: Path) -> Relinked:
    """Link every build from the checkout's objects, and one of them with a mutant."""
    build, unit = _MUTANT
    with ThreadPoolExecutor(len(links) + 1) as pool:
        futures = {b: pool.submit(link.link, folder / "o" / b) for b, link in links.items()}
        mutant = pool.submit(refuses_a_mutant, links[build], unit, folder)
        found = {b: future.result() for b, future in futures.items()}
        checks = [mutant.result()]
    sha1: dict[str, bool] = {}
    for b, verdicts in found.items():
        shared = [verdicts.pop(name) for name in links[b].libraries]
        checks.append(GateCheck(f"{b} build/lib", all(shared), f"{sum(shared)}/{len(shared)}"))
        sha1 |= verdicts
    split = [f"{b} {name}" for b, names in SPLIT_INSTEAD.items() for name in names]
    commits = ", ".join(f"{b} {link.commit[:9]}" for b, link in links.items())
    detail = f"linked by lld-link from the objects in build/, with the project files of {commits}"
    detail += f"; from the split original instead: {', '.join(split)}"
    return Relinked(sha1, tuple(checks), detail)


def relink_checkout(root: Path) -> Relinked:
    """All five builds in a temp folder, which is gone afterwards."""
    with short_temp_dir(f"dp-relink:{root}") as folder:
        return relink_with(prepare_links(root, folder, WINDOWS_BUILDS), folder)
