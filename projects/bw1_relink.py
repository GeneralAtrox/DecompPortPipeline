"""The five Windows builds of bw1-decomp, linked again with the project's own linker.

Everything is written into a temp folder; the checkout is only read. Its `build.ninja` is that of
one build, so each build gets a graph of its own from the project's `configure.py`, run in a copy
of the commit that is checked out, with what is not committed on top. The libraries that all builds
share in `build/lib` are made again too, since they are those of the last build.

The objects are those of the checkout's `build/`. The gate says which of them are older than what
they are made from, by the rule of ninja, and does not link such a build: that would judge another
source than the one that stands there.
"""
from __future__ import annotations

import shutil
import sys
import time
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath

from core.stamp import short_temp_dir
from formats import load_object
from projects.base import AdapterError, GateCheck, sha1_of
from projects.bw1_gates import Relinked, expected_hashes
from projects.bw1_layout import WINDOWS_BUILDS
from projects.bw1_link_inputs import StaleBuild, newer_headers, stale_config, stale_objects, unit_of
from projects.bw1_project_copy import ProjectCopy, run, unpack
from projects.ninja_graph import Edge, edge_key
from projects.wave_judge import mutated

PROGRAM = "runblack-linked.exe"
MODULES = (
    "LHAudio-linked.dll", "LHLog-linked.dll", "LHMultiplayer-linked.dll", "LHDialog-linked.dll",
    PROGRAM,  # the last: the project's post-link step reads all of them
)  # fmt: skip
_MUTANT = ("BW1WCI", "Black/Camera")  # the smallest link, and an object of the project's source in it
_COPIED = ("configure.py", "tools", "config", "src")
LINKER = Path("build/tools/llvm/bin/lld-link.exe")
_DTK = Path("build/tools/dtk.exe")


@dataclass
class BuildLink(ProjectCopy):
    """How one build is linked. `folder` is its own, for the copy of the project and all that is
    made anew for it. `edited` counts the files of the copy that no commit has."""

    commit: str = ""
    edited: int = 0

    def prepare(self) -> BuildLink:
        self.commit, self.edited = unpack(self.root, None, self.folder, _COPIED)
        config = self.root / "build" / self.build / "config.json"
        if not config.is_file():
            raise AdapterError(f"no build/{self.build}/config.json: run configure.py --version {self.build} and ninja")
        copy = self.folder / config.relative_to(self.root)
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(config, copy)
        self.configure()
        for name in self.libraries:
            self.input(name)
        for path in self.inputs:
            self.input(path)
        return self

    @property
    def inputs(self) -> list[str]:
        """All that the modules are linked from, as the graph names it."""
        return [name for module in MODULES for name in self.edge(module).inputs]

    @property
    def wanted(self) -> dict[str, str]:
        """{file: SHA-1} of what the project's list says is built."""
        listed = expected_hashes(self.root, self.build)
        return {name: digest for name, digest in listed.items() if name.startswith("build/")}

    @property
    def libraries(self) -> list[str]:
        return [name for name in self.wanted if name.startswith("build/lib/")]

    def edge(self, module: str) -> Edge:
        found = self.graph.get(f"build/{self.build}/{module}".casefold())
        if found is None:
            raise AdapterError(f"{self.build}: configure.py gives no link of {module}; its split is that of another commit")
        return found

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
        used, found = set(), []
        for module in modules:
            edge, paths = self.edge(module), []
            for name in edge.inputs:
                path, unit = self.input(name), unit_of(name).casefold()
                if unit in given:
                    path = given[unit]
                    used.add(unit)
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


def relink_with(links: Mapping[str, BuildLink], folder: Path, stale: Sequence[StaleBuild] = ()) -> Relinked:
    """Link every build from the checkout's objects, and one of them with a mutant. `stale` are the
    builds that are not in `links`, each of which is a check that fails."""
    build, unit = _MUTANT
    checks = [GateCheck(f"{one.build} is up to date", False, str(one)) for one in stale]
    with ThreadPoolExecutor(len(links) + 1) as pool:
        futures = {b: pool.submit(link.link, folder / "o" / b) for b, link in links.items()}
        if build in links:
            mutant = pool.submit(refuses_a_mutant, links[build], unit, folder)
        found = {b: future.result() for b, future in futures.items()}
        why = f"{build} is stale and was not linked"
        checks.append(mutant.result() if build in links else GateCheck("a mutated object is refused", None, why))
    sha1: dict[str, bool] = {}
    for b, verdicts in found.items():
        shared = [verdicts.pop(name) for name in links[b].libraries]
        checks.append(GateCheck(f"{b} build/lib", all(shared), f"{sum(shared)}/{len(shared)}"))
        sha1 |= verdicts
    if not links:
        return Relinked(sha1, tuple(checks), f"nothing was linked: {len(stale)} stale builds")
    commits = ", ".join(sorted({link.commit[:9] for link in links.values()}))
    detail = f"{len(links)} builds linked by lld-link from the objects in build/, with the project files of {commits}"
    if edited := max(link.edited for link in links.values()):
        detail += f" and {edited} uncommitted files on top"
    if stale:
        detail += f"; not linked, as stale: {', '.join(one.build for one in stale)}"
    for b, link in links.items():
        if newer := newer_headers(link.root, link.graph, link.inputs):
            detail += f"; {b}: {newer}"
    return Relinked(sha1, tuple(checks), detail)


def relink_checkout(root: Path) -> Relinked:
    """All five builds in a temp folder, which is gone afterwards. A build whose objects or whose
    split are older than what they are made from is not linked."""
    with short_temp_dir(f"dp-relink:{root}") as folder:
        stale = [one for build in WINDOWS_BUILDS if (one := stale_config(root, build))]
        fresh = [build for build in WINDOWS_BUILDS if build not in {one.build for one in stale}]
        links = prepare_links(root, folder, fresh) if fresh else {}
        for build in fresh:
            if one := stale_objects(root, build, links[build].graph, links[build].inputs):
                stale.append(one)
                del links[build]
        return relink_with(links, folder, stale)
