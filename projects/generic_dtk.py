"""Any GameCube or Wii project built on decomp-toolkit, mwcceppc, mwldeppc, objdiff and ninja.

Nothing here names a game. What differs between projects is read from their own files.
"""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from core.schema import PROJECT_SCHEMA, BinarySpec, BuildSpec, ProjectConfig
from modes.mode_a_lint import LintPolicy
from modes.mode_a_linked import LinkedWave
from projects.base import MODE_B, AdapterError, AdapterUnit, Folder, LinkGateResult, StyleCard, workspace_path
from projects.dtk_layout import DtkLayout, DtkVersion, check_binaries, read_layout
from projects.dtk_tools import dol_check, registry
from projects.waves import WaveClaim, open_wave

_ARCH = "ppc_32_be"
_FORMATS = {".dol": "dol", ".rel": "rel", ".elf": "elf", ".o": "elf"}
_STYLE = StyleCard((
    "Types are s8..s64, u8..u64, f32, f64; BOOL is TRUE/FALSE, bool is true/false.",
    "Use the Dolphin SDK's types and calls (OSThread, GXColor, Mtx, Vec), never their addresses.",
    "C units compile with -lang=c: C89, declarations at the top of a block.",
    "No register numbers, no asm, and no #pragma that tier 6B has not proven.",
    "Struct members by name; no casts of addresses, no lbl_/fn_ names in a finished function.",
))  # fmt: skip


def _build_spec(layout: DtkLayout, version: DtkVersion) -> BuildSpec:
    binaries = tuple(BinarySpec(path.name, str(path), digest) for path, digest in version.binaries)
    form = _FORMATS.get(version.binaries[0][0].suffix.lower(), "elf")
    hint = str(version.symbols[0]) if version.symbols else None
    overrides = {unit: name for unit, name in layout.unit_compilers.items() if name != version.compiler}
    return BuildSpec(
        version.build_id, "target", form, _ARCH, binaries, version.compiler, overrides,
        version.cflags, None, hint,
    )  # fmt: skip


class DtkAdapter:
    adapter_id = "generic_dtk"

    def layout(self, workspace: Folder) -> DtkLayout:
        return read_layout(workspace_path(workspace))

    def discover_project(self, workspace: Folder) -> ProjectConfig:
        layout = self.layout(workspace)
        builds = tuple(_build_spec(layout, version) for version in layout.versions)
        return ProjectConfig(
            PROJECT_SCHEMA, layout.name, self.adapter_id, builds[0].id, builds,
            header_roots=tuple(map(str, layout.header_roots)),
        )  # fmt: skip

    def list_units(self, workspace: Folder) -> list[AdapterUnit]:
        layout = self.layout(workspace)
        caps = self._caps(layout)
        return [
            AdapterUnit(u.name, u.source, u.module, u.matching, u.builds, u.options, *caps.get(u.name, (None, "")))
            for u in layout.units
        ]

    def authorized_files(self, workspace: Folder) -> set[str]:
        """The units that the project's own lists name, and the headers that it has."""
        layout = self.layout(workspace)
        headers = {
            path.relative_to(layout.root).as_posix()
            for folder in layout.header_roots
            for path in folder.rglob("*.h*")
        }
        return {unit.source for unit in layout.units} | headers

    def style_card(self) -> str:
        return _STYLE.render()

    def lint_policy(self) -> LintPolicy:
        return LintPolicy()

    def linked_wave(self, workspace: Folder, claim: WaveClaim) -> LinkedWave:
        """The wave for `judge_mode_a`, with what its files held before it."""
        layout = self.layout(workspace)
        versions = tuple(version.build_id for version in layout.versions)
        return open_wave(layout.root, claim, versions, self.lint_policy())

    def check_sha1(self, workspace: Folder) -> dict[str, bool]:
        """Empty for a library whose originals nobody gave a hash for."""
        return check_binaries(self.layout(workspace))

    def run_link_gate(
        self, workspace: Folder, *, relink: Callable[[Path], dict[str, bool]] | None = None
    ) -> LinkGateResult:
        """`relink` builds and hashes, such as `dtk_tools.ninja_relink`."""
        layout = self.layout(workspace)
        programs = [path for version in layout.versions for path, _ in version.binaries]
        checks = tuple(dol_check(path) for path in programs if path.suffix.lower() == ".dol")
        if relink is not None:
            try:
                return LinkGateResult(self.adapter_id, relink(layout.root), checks, relinked=True)
            except AdapterError as error:
                return LinkGateResult(self.adapter_id, {}, checks, detail=str(error))
        verdicts = check_binaries(layout)
        absent = sum(not path.is_file() for path in programs)
        detail = "nothing was linked for this gate"
        if not verdicts:
            detail += f"; no hash is known, and {absent} of {len(programs)} originals are not here"
        return LinkGateResult(self.adapter_id, verdicts, checks, detail=detail)

    def preflight_mode_caps(self, workspace: Folder) -> dict[str, tuple[str, str]]:
        return self._caps(self.layout(workspace))

    @staticmethod
    def _caps(layout: DtkLayout) -> dict[str, tuple[str, str]]:
        """Units whose compiler is named but not on this machine."""
        known, gaps = registry(layout.root), {}
        for name in {layout.compiler_of(unit) for unit in layout.units} - {None}:
            try:
                found = known.resolve(name)
            except KeyError:
                gaps[name] = f"{name} is not in the catalogue of compilers"
                continue
            if not found.is_available:
                gaps[name] = f"{name} is not on this machine: {found.reason}"
        units = {unit.name: layout.compiler_of(unit) for unit in layout.units}
        return {unit: (MODE_B, gaps[name]) for unit, name in units.items() if name in gaps}
