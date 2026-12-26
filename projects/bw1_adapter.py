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

from compilers.catalogue import CATALOGUE
from compilers.fingerprint import fingerprint_file, fingerprint_object
from core.schema import (
    PROJECT_SCHEMA,
    BinarySpec,
    BuildSpec,
    PchSpec,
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
from projects.bw1_comments import COMMENTS
from projects.bw1_data_lint import check_wave_members, lint_bw1_data, placed_in_headers
from projects.bw1_gates import Relink, expected_hashes, game_binaries, link_gate, wave_hooks
from projects.bw1_mac_null import check_wave_mac_annotations, lint_bw1_mac_null
from projects.bw1_layout import (
    MAC_BUILDS,
    PRIMARY,
    THIRD_PARTY,
    WINDOWS_BUILDS,
    config_binaries,
    original_files,
    source_trees,
    split_units,
)
from projects.bw1_relink import relink_checkout
from projects.dtk_files import configured_units
from projects.waves import WaveClaim, open_wave
from symbols.rtc_rtti_asserts import source_references

LHDLL = "Lionhead/LHDLL/ver1.0/LHDLL.cpp"
LHVERSION = "Lionhead/LHLog/ver4.0/LHVersion.cpp"
_COMPILERS = dict(zip(WINDOWS_BUILDS, ("msvc6.4_sp4",) * 2 + ("msvc6.5_sp5",) * 3))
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
_LINT = LintPolicy(
    strict_no_quirk_comments=True,
    comments=COMMENTS,
    extra_checks=(lint_bw1_mac_null, lint_bw1_data),
    wave_checks=(check_wave_mac_annotations, check_wave_members),
    allow_tu_local_inline=False,
)
_RTTI_NAME = re.compile(rb"\.\?A[VU](\w+)@@\x00")
_HEADER_FOLDER = "src/Black"
# configure.py's `includes_project`, in its order; the build's own folder and the compiler's follow.
_INCLUDES = (
    "include", "orig/directx7.0/include", "src", "build/{build}/include",
    "src/LHALL/Released/Headers", "src/Lionhead/LH3DLib/development", "build/compilers/{msvc}/include",
)  # fmt: skip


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
        trees = source_trees(root)
        builds = [self._windows_build(root, build, trees[build].game) for build in WINDOWS_BUILDS]
        for build in MAC_BUILDS:
            path, digest = config_binaries(root, build)[0]
            binary = BinarySpec(Path(path).name, str(root / path), digest)
            hint = str(root / "config" / build / "symbols.txt")
            builds.append(BuildSpec(build, "reference", "pef", "ppc_32_be", (binary,), symbols_hint=hint))
        return ProjectConfig(
            PROJECT_SCHEMA, "bw1-decomp", self.adapter_id, PRIMARY, tuple(builds),
            header_roots=(str(root / "src"), str(root / "include")),
            ignored_unit_prefixes=THIRD_PARTY,
        )  # fmt: skip

    def _windows_build(self, root: Path, build: str, sources: str) -> BuildSpec:
        """configure.py's `cflags_gamecode`. `sources` is where the developers had the game's files:
        its headers make the paths of their `__FILE__` from it."""
        listed = expected_hashes(root, build).items()
        binaries = tuple(
            BinarySpec(Path(name).name, str(root / name), digest)
            for name, digest in listed
            if name.startswith("orig/")
        )
        version = WINDOWS_BUILDS.index(build)
        msvc = CATALOGUE[_COMPILERS[build]].places[0]
        flags = ["/nologo", "/W0", "/O2", "/Og", "/Ob1", "/MT", "/GR"]
        for folder in _INCLUDES:
            flags += ["/I", str(root / folder.format(build=build, msvc=msvc))]
        flags += [f"/DBUILD_VERSION={version}", f"/DVERSION_{build}", "/DNDEBUG=1", "/Zi"]
        flags += ["/D_GOLD", "/D_GOLD_", "/G6", *(["/Gy"] if build == "BW1W100" else [])]
        flags.append('/DSOURCE_DIRECTORY="{}"'.format(f"{sources}\\".replace("\\", "\\\\")))
        return BuildSpec(
            build, "target", "pe", "x86_32", binaries, _COMPILERS[build],
            {LHDLL: "msvc6.0_rtm_sp3"}, tuple(flags),
            PchSpec(str(root / _HEADER_FOLDER / "BlackPCH.h"), "BlackPCH.pch"),
            str(root / "config" / build / "symbols.txt"),
        )  # fmt: skip

    def list_units(
        self, workspace: Folder, *, include_third_party: bool = False
    ) -> list[AdapterUnit]:
        root = workspace_path(workspace)
        caps = self.preflight_mode_caps(root)
        builds_of: dict[str, list[str]] = {}
        for build in WINDOWS_BUILDS:
            folder = root / "config" / build
            for name in split_units(root, build):
                builds_of.setdefault(name, []).append(build)
            for module in sorted(path.parent.name for path in folder.glob("*/splits.txt")):
                for name in split_units(root, f"{build}/{module}"):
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
            files |= {f"src/{n}" for n in split_units(root, build) if n.endswith((".c", ".cpp"))}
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
        return open_wave(root, claim, WINDOWS_BUILDS, policy, wave_hooks)

    def run_link_gate(
        self, workspace: Folder, *, changed: Sequence[str] = (),
        relink: Relink | None = relink_checkout, tools: bool = True,
    ) -> LinkGateResult:  # fmt: skip
        """Links all five builds again in a temp folder. With `relink=None` it only hashes what
        stands in `build/`, and says so."""
        if relink is relink_checkout:
            relink = partial(relink_checkout, changed=tuple(changed))
        return link_gate(workspace_path(workspace), changed, relink, tools)

    def check_sha1(self, workspace: Folder) -> dict[str, bool]:
        return game_binaries(workspace_path(workspace))

    def preflight_mode_caps(self, workspace: Folder) -> dict[str, tuple[str, str]]:
        """Only for units that configure.py still calls NonMatching: once one of them matches, its
        cap is gone."""
        root = workspace_path(workspace)
        open_units = {unit.name for unit in configured_units(root) if unit.state != "Matching"}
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
