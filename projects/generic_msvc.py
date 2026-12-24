"""Any 32-bit Windows project built with Visual C++ whose build writes a `compile_commands.json`.

The units, their compilers and flags come from that database, the programs and the names of their
addresses from what the linker left in the build folder: see `msvc_layout`. `msvc_compile` compiles
single units and compares them.
"""
from __future__ import annotations

import os
from collections import Counter
from collections.abc import Callable
from pathlib import Path

from compilers.fingerprint import fingerprint_file
from compilers.registry import load_registry
from core.onboard_headers import outermost
from core.schema import PROJECT_SCHEMA, BinarySpec, BuildSpec, ProjectConfig
from modes.mode_a_lint import LintPolicy
from projects.base import (
    MODE_B,
    AdapterError,
    AdapterUnit,
    Folder,
    GateCheck,
    LinkGateResult,
    StyleCard,
    read_hash_lists,
    sha1_of,
    workspace_path,
)
from projects.msvc_compile import compiler_id_of, shaping_flags
from projects.msvc_layout import HEADERS, CompileEntry, LinkedProgram, MsvcLayout, read_layout
from projects.waves import LinkedWave, WaveClaim, open_wave

_STYLE = StyleCard((
    "Types, names and macros as the project's own headers have them.",
    "Members by name; no casts of addresses to pointers, no made-up padding.",
    "No inline assembly, no #pragma optimize or #line in a finished function.",
    "Locals and loops as a person writes them; no comments about matching.",
    "Helpers only where the original has them: change nothing outside the function.",
))  # fmt: skip


class MsvcAdapter:
    adapter_id = "generic_msvc"

    def layout(self, workspace: Folder) -> MsvcLayout:
        return read_layout(workspace_path(workspace))

    def discover_project(self, workspace: Folder) -> ProjectConfig:
        layout = self.layout(workspace)
        if not layout.programs:
            raise AdapterError(f"{layout.name} has no linked program with a map below {layout.database.parent}")
        builds: dict[str, BuildSpec] = {}
        for program in layout.programs:
            build = self._build(layout, program)
            if build.id in builds:  # one name in two folders
                raise AdapterError(f"two programs are called {build.id}: name one in project.json")
            builds[build.id] = build
        roots = tuple(path.as_posix() for path in self._header_folders(layout))
        return ProjectConfig(
            PROJECT_SCHEMA, layout.name, self.adapter_id, next(iter(builds)), tuple(builds.values()),
            header_roots=roots,
        )  # fmt: skip

    def _build(self, layout: MsvcLayout, program: LinkedProgram) -> BuildSpec:
        units = layout.units_of(program)
        compilers = {name: compiler_id_of(entry.compiler) for name, entry in units.items()}
        usual = _most_common(name for name in compilers.values() if name)
        usual = usual or fingerprint_file(program.path).compiler_id
        others = {unit: name for unit, name in compilers.items() if name and name != usual}
        digest = dict(layout.hashes).get(program.path)
        binary = BinarySpec(program.path.name, str(program.path), digest)
        flags = _most_common(shaping_flags(entry) for entry in units.values()) or ()
        return BuildSpec(
            program.build_id, "target", "pe", "x86_32", (binary,), usual, others, flags,
            symbols_hint=str(program.symbols) if program.symbols else None,
        )  # fmt: skip

    @staticmethod
    def _header_folders(layout: MsvcLayout) -> list[Path]:
        """Never the whole tree: that would freeze every source and build with the headers."""
        return outermost([path for path in layout.header_roots if path != layout.root])

    def list_units(self, workspace: Folder) -> list[AdapterUnit]:
        """`options` are the flags of a unit that the usual compile of its program does not have. The
        database does not say what is done, so no unit is given as `matching`."""
        layout = self.layout(workspace)
        caps, found = self._caps(layout), {}
        for program in layout.programs:
            units = layout.units_of(program)
            usual = _most_common(shaping_flags(entry) for entry in units.values()) or ()
            for name, entry in units.items():
                if known := found.get(name):
                    builds = (*known[0], program.build_id)
                    found[name] = builds, known[1]
                else:
                    own = tuple(flag for flag in shaping_flags(entry) if flag not in usual)
                    found[name] = (program.build_id,), own
        return [
            AdapterUnit(
                name, name, name.rpartition("/")[0], builds=builds, options=options,
                mode_cap=caps[name][0] if name in caps else None,
                compiler_gap_reason=caps[name][1] if name in caps else "",
            )
            for name, (builds, options) in found.items()
        ]  # fmt: skip

    def authorized_files(self, workspace: Folder) -> set[str]:
        """Every source that the project compiles and every header that its flags lead to."""
        layout = self.layout(workspace)
        found = {name for entry in layout.entries if (name := layout.unit_name(entry))}
        folders = {entry.source.parent for entry in layout.entries if layout.unit_name(entry)}
        paths = [path for folder in folders for path in folder.iterdir()]
        paths += [path for folder in self._header_folders(layout) for path in folder.rglob("*")]
        headers = (path for path in paths if path.name.lower().endswith(HEADERS) and path.is_file())
        return found | {path.relative_to(layout.root).as_posix() for path in headers}

    def style_card(self) -> str:
        return _STYLE.render()

    def lint_policy(self) -> LintPolicy:
        return LintPolicy()

    def linked_wave(self, workspace: Folder, claim: WaveClaim) -> LinkedWave:
        layout = self.layout(workspace)
        versions = tuple(program.build_id for program in layout.programs)
        return open_wave(layout.root, claim, versions, self.lint_policy())

    def check_sha1(self, workspace: Folder) -> dict[str, bool]:
        """The hashes of project.json and of the project's own lists. A missing file is not the right
        one. Empty where nobody gave a hash."""
        layout = self.layout(workspace)
        listed = {layout.root / name: digest for name, digest in read_hash_lists(layout.root).items()}
        wanted = listed | dict(layout.hashes)
        return {
            os.path.relpath(path, layout.root).replace("\\", "/") if path.drive == layout.root.drive
            else str(path): sha1_of(path) == digest.lower()
            for path, digest in wanted.items()
        }  # fmt: skip

    def run_link_gate(
        self, workspace: Folder, *, relink: Callable[[Path], dict[str, bool]] | None = None
    ) -> LinkGateResult:
        """`relink` builds the project and hashes the programs. Without it the ones that stand there
        are looked at, and whether each map was written by the link that wrote its program."""
        layout = self.layout(workspace)
        checks = tuple(map(_map_check, layout.programs))
        if relink is not None:
            try:
                return LinkGateResult(self.adapter_id, relink(layout.root), checks, relinked=True)
            except AdapterError as error:
                return LinkGateResult(self.adapter_id, {}, checks, detail=str(error))
        verdicts, detail = self.check_sha1(workspace), "nothing was linked for this gate"
        if not verdicts:
            detail += "; no hash is known, so no program counts as the right one"
        return LinkGateResult(self.adapter_id, verdicts, checks, detail=detail)

    def preflight_mode_caps(self, workspace: Folder) -> dict[str, tuple[str, str]]:
        return self._caps(self.layout(workspace))

    @staticmethod
    def _caps(layout: MsvcLayout) -> dict[str, tuple[str, str]]:
        """Units whose compiler is neither where the database says nor among this machine's."""
        gaps = {}
        for compiler in {entry.compiler for entry in layout.entries}:
            if compiler.is_file():
                continue
            name = compiler_id_of(compiler)
            if name is None or not load_registry(layout.root).is_available(name):
                gaps[compiler] = f"{compiler} ({name or 'no known version'}) is not on this machine"
        units: dict[str, CompileEntry] = {}
        for program in layout.programs:
            units = layout.units_of(program) | units
        return {
            name: (MODE_B, gaps[entry.compiler]) for name, entry in units.items()
            if entry.compiler in gaps
        }  # fmt: skip


def _map_check(program: LinkedProgram) -> GateCheck:
    name = f"{program.path.name} and its map are of one link"
    try:
        verdict = program.has_own_map()
    except FileNotFoundError as error:
        return GateCheck(name, False, f"{error.filename} is not there")
    return GateCheck(name, verdict, "" if verdict is not None else "one of them has no time of its link")


def _most_common(values):
    counts = Counter(values).most_common(1)
    return counts[0][0] if counts else None
