"""openblack/bw1-decomp: five Windows builds to match, and four Mac builds to compare with.

The checkout is only read. A `workspace` here is that checkout.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import partial
from pathlib import Path

from compilers.fingerprint import fingerprint_file, fingerprint_object
from core.schema import (
    PROJECT_SCHEMA,
    BuildSpec,
    ProjectConfig,
    matching_prefix,
)
from formats import load_binary, load_object
from modes.mode_a_lint import LintPolicy
from modes.mode_a_linked import LinkedWave
from projects.base import (
    MODE_B,
    AdapterError,
    AdapterUnit,
    Folder,
    LinkGateResult,
    StyleCard,
    workspace_path,
)
from projects.bw1.data_lint import placed_in_headers
from projects.bw1.gates import Relink, expected_hashes, game_binaries, header_items, link_gate, wave_hooks
from projects.bw1.layout import (
    MAC_BUILDS,
    PRIMARY,
    THIRD_PARTY,
    WINDOWS_BUILDS,
    binary_specs,
    module_lists,
    original_files,
    source_trees,
)
from projects.bw1.lint import LINT as _LINT
from projects.bw1.ninja import Ninja
from projects.bw1.relink import relink_checkout
from projects.dtk_files import configured_units, units_of_splits
from projects.waves import WaveClaim, open_wave
from symbols.rtc_rtti_asserts import source_references

LHDLL = "Lionhead/LHDLL/ver1.0/LHDLL.cpp"
LHVERSION = "Lionhead/LHLog/ver4.0/LHVersion.cpp"
# For checkouts without the split objects, from which the fingerprint tells it by itself.
_LHDLL_GAP = (
    "built with Visual C++ 6.0 RTM or SP3 (msvc6.0_rtm_sp3), which is not in the registry; "
    "SP4 and SP5 remove cdecl arguments before a variadic call"
)
_LHVERSION_GAP = (
    "its functions match, but not the link: in 1.20 and 1.30 it comes from cl 7.0, whose order of "
    "the unit's data in the linked DLL is not reproduced"
)
_STYLE = StyleCard((
    "bool32_t is true/false, never 1/0 or TRUE/FALSE.",
    "Allocate with NEW(line), random numbers with GAME_RAND(line): the line is the original's.",
    "Path buffers are char[MAX_PATH], not a number.",
    "Vectors are LHPoint, matrices LHMatrix, with their operators; no float[3].",
    "No `extern`: include the header that declares it.",
    "No // comments but the header's address comments. No casts of `this`, no invented files.",
    "Third-party libraries (zlib, GameSpy, jpeg, CRT, DirectX) are excluded.",
))  # fmt: skip
_RTTI_NAME = re.compile(rb"\.\?A[VU](\w+)@@\x00")
_HEADER_FOLDER = "src/Black"


def retail_binaries(root: Path) -> dict[str, Path]:
    """The original main program of each Windows build."""
    found = {}
    for build in WINDOWS_BUILDS:
        names = [name for name in expected_hashes(root, build) if name.startswith("orig/")]
        found[build] = root / next(name for name in names if name.endswith(".exe"))
    return found


class Bw1Adapter:
    adapter_id = "bw1_adapter"

    def discover_project(self, workspace: Folder) -> ProjectConfig:
        root = workspace_path(workspace)
        ninja = Ninja(root, source_trees(root))
        builds = [self._windows_build(root, build, ninja) for build in WINDOWS_BUILDS]
        for build in MAC_BUILDS:
            if not (root / "config" / build / "config.yml").is_file():
                continue
            binaries = binary_specs(root, build)
            builds.append(BuildSpec(build, "reference", "pef", "ppc_32_be", binaries))
        return ProjectConfig(
            PROJECT_SCHEMA, "bw1-decomp", self.adapter_id, PRIMARY, tuple(builds),
            header_roots=(str(root / "src"), str(root / "include")),
            ignored_unit_prefixes=THIRD_PARTY,
        )  # fmt: skip

    def _windows_build(self, root: Path, build: str, ninja: Ninja) -> BuildSpec:
        binaries = binary_specs(root, build, expected_hashes(root, build))
        default = ninja.for_unit(build)
        overrides = {LHDLL: "msvc6.0_rtm_sp3"}
        for recipes in ninja.edges.values():
            for recipe in recipes.values():
                own = ninja.for_unit(build, recipe.unit)
                if own.compiler != default.compiler or own.executable != default.executable:
                    overrides[own.unit] = own.compiler_id
        return BuildSpec(
            build, "target", "pe", "x86_32", binaries, default.compiler_id, overrides,
            default.base_flags, default.pch,
        )

    def list_units(
        self, workspace: Folder, *, include_third_party: bool = False
    ) -> list[AdapterUnit]:
        root = workspace_path(workspace)
        caps = self.preflight_mode_caps(root)
        builds_of: dict[str, list[str]] = {}
        for build in WINDOWS_BUILDS:
            for row in module_lists(root, build).values():
                for name in units_of_splits(root / row.splits):
                    builds_of.setdefault(name, []).append(build)
        units = []
        for unit in configured_units(root):
            if unit.is_source and (
                include_third_party or matching_prefix(THIRD_PARTY, unit.name, unit.lib) is None
            ):
                mode, reason = caps.get(unit.name, (None, ""))
                units.append(AdapterUnit(
                    unit.name, f"src/{unit.name}", unit.lib, unit.state == "Matching",
                    tuple(dict.fromkeys(builds_of.get(unit.name, ()))), unit.options, mode, reason,
                ))  # fmt: skip
        return units

    def authorized_files(self, workspace: Folder) -> set[str]:
        """What configure.py and splits.txt name, what the programs' own `__FILE__` strings name,
        and a header for each class that has a type descriptor in them."""
        root = workspace_path(workspace)
        files = {f"src/{unit.name}" for unit in configured_units(root) if unit.is_source}
        for build in WINDOWS_BUILDS:
            for row in module_lists(root, build).values():
                files |= {f"src/{n}" for n in units_of_splits(root / row.splits) if n.endswith((".c", ".cpp"))}
        trees, binaries = source_trees(root), retail_binaries(root)
        with ThreadPoolExecutor(len(binaries)) as pool:
            for strings, classes in pool.map(self._named_in, binaries.values()):
                files |= original_files(strings, trees.values()).keys()
                files |= {f"{_HEADER_FOLDER}/{name}.h" for name in classes}
        return files

    @staticmethod
    def _named_in(path: Path) -> tuple[set[str], set[str]]:
        image = load_binary(path)
        classes = {name.decode() for name in _RTTI_NAME.findall(path.read_bytes())}
        return {ref.source_file for ref in source_references(image)}, classes

    def style_card(self) -> str:
        return _STYLE.render()

    def lint_policy(self) -> LintPolicy:
        return _LINT

    def linked_wave(self, workspace: Folder, claim: WaveClaim) -> LinkedWave:
        """The wave for `judge_mode_a`, with what its files held before it and the project's own
        checks of the change."""
        root = workspace_path(workspace)
        if claim.base is None:
            raise AdapterError("a wave of this project starts from a commit")
        policy = replace(_LINT, excuse=placed_in_headers(root))
        return header_items(open_wave(root, claim, WINDOWS_BUILDS, policy, wave_hooks, THIRD_PARTY))

    def run_link_gate(
        self, workspace: Folder, *, changed: Sequence[str] = (),
        relink: Relink | None = relink_checkout, tools: bool = True, base: str | None = None,
    ) -> LinkGateResult:  # fmt: skip
        """Links all five builds again in a temp folder. With `relink=None` it only hashes what
        stands in `build/`, and says so."""
        if relink is relink_checkout:
            relink = partial(relink_checkout, changed=tuple(changed))
        return link_gate(workspace_path(workspace), changed, relink, tools, base)

    def check_sha1(self, workspace: Folder) -> dict[str, bool]:
        return game_binaries(workspace_path(workspace))

    def preflight_mode_caps(self, workspace: Folder) -> dict[str, tuple[str, str]]:
        """Only for units that configure.py still calls NonMatching: once one of them matches, its
        cap is gone."""
        root = workspace_path(workspace)
        return self.caps_for_config(root, root)

    def caps_for_config(self, root: Path, config_root: Path) -> dict[str, tuple[str, str]]:
        """The holdout can replay an earlier configuration against the same retail inputs."""
        open_units = {unit.name for unit in configured_units(config_root) if unit.state != "Matching"}
        caps = {}
        if LHDLL in open_units:
            caps[LHDLL] = (MODE_B, self._lhdll_gap(root))
        if LHVERSION in open_units:
            caps[LHVERSION] = (MODE_B, _LHVERSION_GAP)
        return caps

    @staticmethod
    def _lhdll_gap(root: Path) -> str:
        split = root / "build" / PRIMARY / "obj" / Path(LHDLL).with_suffix(".o")
        if not split.is_file():
            return _LHDLL_GAP
        program = fingerprint_file(retail_binaries(root)[PRIMARY])
        found = fingerprint_object(load_object(split, PRIMARY), program)
        if found.mode_cap != MODE_B:
            return _LHDLL_GAP
        return f"{found.compiler_id}: {found.compiler_gap_reason}"
