"""bw1-decomp's own checks: its hashes, its lint tools and the split coverage of its CI.

The tools run as they are, but only in the ways that write nothing. The relink is that of
`bw1_relink`, which writes into a temp folder. Without one the link gate says that it only hashed.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from core.sandbox_exec import SandboxExec
from modes.mode_a_lint import HEADERS
from modes.mode_a_linked import LinterHook, LinkedWave, lint_tool
from projects.base import AdapterError, GateCheck, LinkGateResult, read_input, read_sha1_list, sha1_of
from projects.bw1_cli import BASE
from projects.bw1_includes import Includes
from projects.bw1_layout import MAC_BUILDS, WINDOWS_BUILDS, config_binaries
from projects.bw1_lint import lint_check
from projects.bw1_minmax_check import scanned
from projects.bw1_ninja import Ninja
from projects.bw1_split_check import TIMEOUT_S as _SPLIT_TIMEOUT_S
from projects.dtk_files import configured_units


@dataclass(frozen=True)
class Relinked:
    """What a link of all builds gave: {file of build.sha1: whether it is the original}."""

    sha1: dict[str, bool]
    checks: tuple[GateCheck, ...] = ()
    detail: str = ""


type Relink = Callable[[Path], Relinked]

WRITING = frozenset({"--fix", "--apply", "--verify"})  # these change or compile the checkout
_TOOL_FOLDERS = ("tools", ".work/tools")
# Tools that a public checkout does not have, and the pipeline's own copies of them.
SPLIT_CHECK = "bw1_split_check.py"
LINT_CHECK = "bw1_lint.py"
MINMAX_CHECK = "bw1_minmax_check.py"  # over the project's own minmax-scan.py, which never fails
BUNDLED = {
    "mac-crosscheck.py": Path(__file__).resolve().with_name("bw1_mac_crosscheck.py"),
    SPLIT_CHECK: Path(__file__).resolve().with_name(SPLIT_CHECK),
    MINMAX_CHECK: Path(__file__).resolve().with_name(MINMAX_CHECK),
    LINT_CHECK: Path(__file__).resolve().with_name(LINT_CHECK),
}
CLANG_FORMAT = "clang-format.exe"
_FORMATTED = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl"})
# What the project's CI formats: only its own tree, and in it not the vendored GameSpy sources.
_OWN_TREE, _VENDORED = "src/", "src/GameSpy/src/GameSpy/"
# Strict reviews exclude verified inherited signatures. The comparison of callees only ever gives review items, on most clean changes.
_MAC_STRICT = ("--strict", "--no-callees")
_TIMEOUT_S = 90.0
_TIMEOUTS_S = {SPLIT_CHECK: _SPLIT_TIMEOUT_S}  # it runs dtk, but only for builds that are split from something else
_SHARED = "build/lib/"
_CI_SPLITS = re.compile(r"^\s*(?:-\s*)?run: python tools/split-gaps\.py (--check .+?)\s*$", re.MULTILINE)
_TAIL = 400


def run_tool(root: Path, name: str, arguments: Sequence[str] = (), label: str = "") -> GateCheck:
    """One of the project's static tools, or the pipeline's copy of it where the checkout has none.
    A tool that is in neither gives no verdict."""
    label = label or name
    if refused := WRITING.intersection(arguments):
        raise ValueError(f"{name} {', '.join(sorted(refused))} would write into the checkout")
    script = next((p for f in _TOOL_FOLDERS if (p := root / f / name).is_file()), BUNDLED.get(name))
    if name == "mac-crosscheck.py" and "--strict" in arguments:
        script = BUNDLED[name]  # the checkout's legacy script cannot distinguish inherited overrides
    if script is None:
        return GateCheck(label, None, "not in this checkout")
    return _checked(root, [sys.executable, "-B", str(script), *arguments], label, _TIMEOUTS_S.get(name, _TIMEOUT_S))


def _checked(root: Path, command: Sequence[str], label: str, limit: float) -> GateCheck:
    """A command that says with 0 or 1 whether the check passed. Any other code is no verdict."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "GIT_OPTIONAL_LOCKS": "0"}
    started = time.perf_counter()
    try:
        done = SandboxExec.run(
            list(command), cwd=root, env=env,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=limit,
        )  # fmt: skip
    except subprocess.TimeoutExpired:
        return GateCheck(label, None, f"no answer after {limit:g} s", limit)
    text = (done.stdout + done.stderr).decode("utf-8", "replace").strip()
    seconds = time.perf_counter() - started
    if done.returncode not in (0, 1) or "Traceback (most recent call last)" in text:
        return GateCheck(label, None, f"exit code {done.returncode}: {text[-_TAIL:]}", seconds)
    return GateCheck(label, done.returncode == 0, text[-_TAIL:], seconds)


def formatted(paths: Sequence[str]) -> tuple[str, ...]:
    """Those of the paths that clang-format can read and that the project's CI gives it."""
    plain = ((path, PurePosixPath(path.replace("\\", "/")).as_posix()) for path in paths)
    return tuple(
        path for path, name in plain
        if PurePosixPath(name).suffix.lower() in _FORMATTED
        and name.startswith(_OWN_TREE) and not name.startswith(_VENDORED)
    )  # fmt: skip


def format_check(root: Path, changed: Sequence[str]) -> GateCheck:
    """clang-format over the changed files that are still there, as a dry run."""
    tool = lint_tool(CLANG_FORMAT, root)
    if tool is None:
        return GateCheck("clang-format", None, f"no {CLANG_FORMAT} in a vetted folder: pip install clang-format")
    return _checked(root, [str(tool), "--dry-run", "--Werror", *changed], "clang-format", _TIMEOUT_S)


def split_checks(root: Path) -> list[tuple[str, ...]]:
    """The arguments of each split-gaps.py line in the project's CI, which names the ranges."""
    workflow = root / ".github/workflows/lint.yml"
    if not workflow.is_file():
        return []
    return [tuple(shlex.split(found)) for found in _CI_SPLITS.findall(read_input(workflow))]


def static_checks(root: Path, changed: Sequence[str] = (), base: str | None = None) -> tuple[GateCheck, ...]:
    """Every tool, side by side, and Mode A's lint. `changed` are the files of the change, which min/max and the format
    are checked in; a file that it deleted is left out."""
    base = BASE if base is None else base
    there = [path for path in changed if (root / path).is_file()]
    calls: list[tuple[str, Sequence[str], str]] = [
        ("review-lint.py", (base, "--fail"), ""),
        ("check_addr_comments.py", (), ""),
        ("check-symbols-order.py", (), ""),
        ("check-tables.py", (), ""),
        ("mac-crosscheck.py", ("--repo", ".", "--base", base, *_MAC_STRICT), ""),
        (SPLIT_CHECK, ("--base", base), "dtk split"),
    ]
    if sources := scanned(there) or ("configure.py" in there and ("configure.py",)):
        calls.append((MINMAX_CHECK, ("--repo", ".", "--base", base, *sources), "minmax-scan"))
    for arguments in split_checks(root):
        label = " ".join(["split-gaps.py", *(word for word in arguments if word != "--check")])
        calls.append(("split-gaps.py", arguments, label))
    with ThreadPoolExecutor(6) as pool:
        own = [pool.submit(lint_check, root, base)]
        if files := formatted(there):
            own.append(pool.submit(format_check, root, files))
        return (*pool.map(lambda call: run_tool(root, *call), calls), *(one.result() for one in own))


def wave_hooks(base: str, paths: Sequence[str]) -> tuple[LinterHook, ...]:
    """The checks that the project asks of every change since the commit `base`, for Mode A. A wave that changes no
    source has no min/max to look for, and one without a file that the project formats has nothing to format."""
    hooks = [
        LinterHook("review-lint", ("tools/review-lint.py", base, *paths, "--fail"), required=True),
        LinterHook("mac-crosscheck", (
            "tools/mac-crosscheck.py", "--repo", ".", "--base", base, *_MAC_STRICT,
        ), required=True, bundled=BUNDLED["mac-crosscheck.py"], bundled_only=True),
        LinterHook("dtk-split", (
            f"tools/{SPLIT_CHECK}", "--repo", ".", "--base", base,
        ), required=True, timeout_s=_SPLIT_TIMEOUT_S, bundled=BUNDLED[SPLIT_CHECK]),
        LinterHook("mode-a-lint", (  # of all that the working tree changes, which may be more than the wave claims
            f"tools/{LINT_CHECK}", "--repo", ".", "--base", base,
        ), required=True, bundled=BUNDLED[LINT_CHECK]),
    ]  # fmt: skip
    if sources := scanned(paths) or ("configure.py" in paths and ("configure.py",)):
        hooks.append(LinterHook("minmax-scan", (
            f"tools/{MINMAX_CHECK}", "--repo", ".", "--base", base, *sources,
        ), required=True, bundled=BUNDLED[MINMAX_CHECK]))  # fmt: skip
    if files := formatted(paths):
        hooks.append(LinterHook("clang-format", (CLANG_FORMAT, "--dry-run", "--Werror", *files), required=True))
    return tuple(hooks)


def header_items(wave: LinkedWave) -> LinkedWave:
    """Limit object comparisons for untouched NonMatching units to consumers of edited headers.

    The link and the per-function comparison still cover every matching unit. In consumers linked
    from the split, rearranged RTTI COMDATs alone do not establish a code regression.
    """
    changed = {path.replace("\\", "/").casefold() for path in wave.files}
    headers = {p for p in changed if PurePosixPath(p).suffix in HEADERS}
    if not headers or not any(wave.items_before.values()):
        return wave
    includes = Includes(wave.root, tuple(wave.files))
    states = {}
    for unit in configured_units(wave.root):
        if unit.is_source:
            states.setdefault(unit.name.casefold(), set()).add(unit.state)
    # A checkout commonly generates edges for only one build, reused for the others.
    forced = {}
    for recipes in Ninja(wave.root, {}).edges.values():
        for key, recipe in recipes.items():
            forced.setdefault(key, set()).update(recipe.forced_includes)
    consumers = {}

    def keep(item):
        label, sep, unit = item.rpartition(" of ")
        if not sep:
            return True
        key = unit.replace("\\", "/").casefold().removeprefix("src/")
        if not key.endswith((".cpp", ".c")):
            key += ".cpp"
        path = "src/" + key
        if path in changed or states.get(key) != {"NonMatching"} or not (wave.root / path).is_file():
            return True
        if path not in consumers:
            consumers[path] = not headers.isdisjoint(includes.below(path, forced.get(key, ())))
        if not consumers[path]:
            return False
        return not re.match(r"^\.(?:r?data)(?:\$\S+)? \?\?_R[0-4]", label)

    before = {version: frozenset(filter(keep, items)) for version, items in wave.items_before.items()}
    return replace(wave, items_before=before)


def expected_hashes(root: Path, build: str) -> dict[str, str]:
    return read_sha1_list(read_input(root / "config" / build / "build.sha1"))


def _same(root: Path, wanted: dict[str, str]) -> dict[str, bool]:
    with ThreadPoolExecutor(8) as pool:
        found = pool.map(lambda name: sha1_of(root / name), wanted)
        return {name: digest == wanted[name] for name, digest in zip(wanted, found)}


def game_binaries(root: Path) -> dict[str, bool]:
    """The original and the built programs of all five Windows builds against build.sha1."""
    wanted: dict[str, str] = {}
    for build in WINDOWS_BUILDS:
        listed = expected_hashes(root, build)
        wanted |= {name: digest for name, digest in listed.items() if not name.startswith(_SHARED)}
    return _same(root, wanted)


def mac_references(root: Path) -> dict[str, bool]:
    """The main program of each Mac build. Its fragments, `file:fragment`, have no file to hash."""
    return _same(root, {f: h for b in MAC_BUILDS for f, h in config_binaries(root, b)[:1]})


def shared_libraries(root: Path) -> dict[str, dict[str, bool]]:
    """{build: {library: same}} for `build/lib`, which all builds share: it can only be right for
    the builds that want the same libraries as the last one built."""
    result = {}
    for build in WINDOWS_BUILDS:
        listed = expected_hashes(root, build)
        result[build] = _same(root, {n: h for n, h in listed.items() if n.startswith(_SHARED)})
    return result


def link_gate(
    root: Path, changed: Sequence[str] = (), relink: Relink | None = None, tools: bool = True, base: str | None = None
) -> LinkGateResult:
    """`relink` links all builds in a folder of its own. If it cannot, the gate does not pass."""
    checks = static_checks(root, changed, base) if tools else ()
    if relink is not None:
        try:
            made = relink(root)
        except AdapterError as error:
            return LinkGateResult("bw1_adapter", {}, checks, False, f"the relink failed: {error}")
        originals = {name: same for name, same in game_binaries(root).items() if name.startswith("orig/")}
        right = f"{sum(originals.values())}/{len(originals)}"
        checks = (*checks, GateCheck("original programs", all(originals.values()), right), *made.checks)
        return LinkGateResult("bw1_adapter", made.sha1, checks, True, made.detail)
    shared = {b: [n for n, same in libs.items() if not same] for b, libs in shared_libraries(root).items()}
    stale = [f"{build} {len(names)}" for build, names in shared.items() if names]
    detail = "hashes of the binaries that stand in build/; nothing was linked for this gate"
    if stale:
        detail += f"; build/lib holds another build's libraries for: {', '.join(stale)}"
    return LinkGateResult("bw1_adapter", game_binaries(root), checks, False, detail)
