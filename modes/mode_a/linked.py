"""Mode A: a wave is finished when every version of the game links from its sources to the very file
that was shipped.

The link is the dear part, so it is done once for a whole wave, and only after the cheap gates: the
clean-room rule, the lint, and every function exact in its object. Then the linked files have to
have the hashes of the project's `build.sha1`, nothing that matched before may be lost, and no unit
of the wave may still come from the split original.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Mapping, Sequence

from core.worker.sandbox_exec import SandboxExec
from core.broker_zword import TOOL_ROOTS, ToolRefusedError, vet_tool
from core.cleanroom import CleanRoomViolation, assert_clean_room_path
from core.run_scope import compiler_timeout
from core.schema import FastVerifyResult
from core.stamp import hash_file
from core.tu.icf_diag import diagnose_icf_link_drift
from core.tu.model import ProvenTu
from formats import load_binary
from formats.archive import archive_members
from formats.base import BinaryImage, FormatError
from modes.mode_a.lint import HEADERS, LintPolicy, LintReport, UnitManifest, lint_change

LINK_TOOLS = frozenset({
    "lld-link.exe", "mwldeppc.exe", "dtk.exe", "dtk-windows-x86_64.exe", "objdiff-cli.exe",
})  # fmt: skip
LINT_TOOLS = frozenset({"clang-format.exe"})
_PYTHON = Path(sys.executable).parent  # of a virtual environment, it is the folder of the scripts itself
LINT_ROOTS = (_PYTHON if _PYTHON.name.lower() == "scripts" else _PYTHON / "Scripts", *TOOL_ROOTS)  # only for LINT_TOOLS
HOOK_FOLDERS = ("tools", ".work/tools")
BUNDLED_FOLDER = Path(__file__).resolve().parents[2] / "projects"  # the pipeline's own copies of hooks
BUNDLED_FOLDERS = (BUNDLED_FOLDER, Path(__file__).resolve().parents[2] / "games")
SPLIT_FOLDER = "obj"  # of `build/<version>`: the objects cut out of the original
_HASH_LINE = re.compile(r"^([0-9a-fA-F]{40})[ \t]+\*?(.+?)[ \t]*$", re.MULTILINE)
_PLACEHOLDER = re.compile(r"\b(?:TODO|FIXME|PLACEHOLDER|NOT_IMPLEMENTED|STUBBED|__opaque|halt_baddata)\b")
_OBJECT = re.compile(r"[^\s\"]+\.(?:o|obj)\b", re.IGNORECASE)
_LIBRARY = re.compile(r"[^\s\"]+\.(?:lib|a)(?![^\s\"])", re.IGNORECASE)

# (exit code, output) of a command in a folder, within a time.
Runner = Callable[[Sequence[str], Path, float], tuple[int, str]]
Matched = Mapping[str, frozenset[str]]  # version -> the functions that match


@dataclass(frozen=True)
class LinkStep:
    """How one version is linked. `hash_list` is its `build.sha1`, and `hash_list_sha256` that
    file's own hash from before the wave: a wave cannot choose what it is compared with."""

    version: str
    commands: tuple[tuple[str, ...], ...]
    hash_list: Path
    hash_list_sha256: str
    timeout_s: float = field(default_factory=lambda: compiler_timeout(600.0))


@dataclass(frozen=True)
class LinterHook:
    """A check of the project's own. `command` starts with a script of its `HOOK_FOLDERS`, or with
    `clang-format.exe`. One that is not `required` may be missing, which the verdict then says.
    `bundled` is the pipeline's own copy of the script, by its whole path below `BUNDLED_FOLDER`. It
    runs in preference to the project's versions if bundled_only, otherwise as a fallback."""

    name: str
    command: tuple[str, ...]
    required: bool = False
    timeout_s: float = 300.0
    bundled: Path | None = None
    bundled_only: bool = False


@dataclass(frozen=True)
class LinkedWave:
    """`files` are the sources and headers that the wave changed, by their path in the project.
    `functions` are what it claims in each version, and `objects` the verdict on each of them.
    `before` are the texts of its files in the commit that it started from, see `lint_change`.
    `items_before` are the `matched_items` of its units before it, data and functions: a linked
    program tells of functions alone, and a variable that broke keeps them all as they were."""

    root: Path
    versions: tuple[str, ...]
    files: Mapping[str, str]
    manifest: UnitManifest
    functions: Matched
    objects: Mapping[tuple[str, str], FastVerifyResult]
    steps: tuple[LinkStep, ...]
    matched_before: Matched
    policy: LintPolicy = LintPolicy()
    hooks: tuple[LinterHook, ...] = ()
    before: Mapping[str, str] = field(default_factory=dict)
    items_before: Matched = field(default_factory=dict)


@dataclass(frozen=True)
class ModeAVerdict:
    """`skipped` are hooks that this machine does not have. `linked` says whether it came to that."""

    accepted: bool
    reasons: tuple[str, ...]
    linked: bool = False
    skipped: tuple[str, ...] = ()
    lint: Mapping[str, LintReport] = field(default_factory=dict)

    @property
    def passed(self) -> bool:
        return self.accepted

    @property
    def failures(self) -> tuple[str, ...]:
        return self.reasons


def run_tool(command: Sequence[str], folder: Path, timeout_s: float) -> tuple[int, str]:
    try:
        done = SandboxExec.run(
            list(command), cwd=folder, capture_output=True, timeout=timeout_s
        )
    except subprocess.TimeoutExpired:
        return -1, f"no result after {timeout_s:g} s"
    return done.returncode, (done.stdout + done.stderr).decode("utf-8", "replace")


def hash_problems(root: Path, step: LinkStep, *, target_image: BinaryImage | None = None,
                  tus: Sequence[ProvenTu] = ()) -> list[str]:
    """Every file below `build` that the list of this version names has to be there and the same."""
    if not step.hash_list.is_file() or hash_file(step.hash_list) != step.hash_list_sha256:
        return [f"{step.version}: its build.sha1 is missing or was changed"]
    wanted = [
        (digest.lower(), name)
        for digest, name in _HASH_LINE.findall(step.hash_list.read_text(encoding="utf-8"))
        if PurePosixPath(name.replace("\\", "/")).parts[0] == "build"
    ]
    if not wanted:
        return [f"{step.version}: its build.sha1 names no built file"]
    found = []
    for digest, name in wanted:
        path = root / name
        if not path.is_file():
            found.append(f"{step.version}: {name} was not built")
        elif hashlib.sha1(path.read_bytes(), usedforsecurity=False).hexdigest() != digest:
            found.append(f"{step.version}: {name} is not the original file")
            if target_image is not None and tus:
                try:
                    drift = diagnose_icf_link_drift(target_image, load_binary(path), tus)
                except (FormatError, OSError, CleanRoomViolation):
                    continue
                if drift.pure_icf_survivor_drift:
                    found.append(f"{step.version}: {name}: consistent with /OPT:ICF qsort survivor "
                                 f"sensitivity ({drift.flipped_buckets} buckets). Mode B: link_order, "
                                 "check missing /OPT:REF-dead COMDATs")
    return found


def _objects_of(step: LinkStep, folder: Path) -> list[str]:
    """What is linked: the objects on the command lines and in their response files, and those in the
    libraries there. A librarian keeps the path that it was given an object by."""
    found, libraries = [], {}
    for command in step.commands:
        for word in command[1:]:
            text = word
            if word.startswith("@") and (folder / word[1:]).is_file():
                text = (folder / word[1:]).read_text(encoding="utf-8", errors="replace")
            found += _OBJECT.findall(text)
            libraries |= dict.fromkeys(_LIBRARY.findall(text))
    for name in libraries:
        if (path := folder / name).is_file():
            try:
                found += [member for member, _ in archive_members(path.read_bytes())]
            except FormatError:
                continue  # none of its objects counts as linked
    return [name.replace("\\", "/").casefold() for name in found]


def placeholder_problems(wave: LinkedWave) -> list[str]:
    """Units of the wave that are linked from the original's own object, or not at all."""
    found = [
        f"{path}: a placeholder, {match[0]}"
        for path, text in wave.files.items()
        if (match := _PLACEHOLDER.search(text))
    ]
    units = [
        PurePosixPath(path.replace("\\", "/").casefold()).with_suffix("").as_posix().removeprefix("src/")
        for path in wave.files
        if PurePosixPath(path).suffix.lower() not in HEADERS
    ]
    for step in wave.steps:
        linked = _objects_of(step, wave.root)
        for unit in units:
            of_unit = [n for n in linked if re.search(rf"(?:^|/){re.escape(unit)}\.(?:o|obj)$", n)]
            if not of_unit:
                found.append(f"{step.version}: {unit} is not linked")
            elif any(SPLIT_FOLDER in name.removesuffix(unit).split("/") for name in of_unit):
                found.append(f"{step.version}: {unit} is linked from the split original")
    return found


def _cheap_problems(wave: LinkedWave) -> tuple[list[str], Mapping[str, LintReport]]:
    """All that can be said before the link."""
    try:
        assert_clean_room_path(wave.root)
        lint = lint_change(wave.files, wave.manifest, wave.policy, wave.before)
    except CleanRoomViolation as error:
        return [f"clean room: {error}"], {}
    found = [f"{path}:{one.line}: {one.rule}: {one.text}" for path, r in lint.items() for one in r.bans]
    if not wave.files:
        found.append("the wave changes no file")
    linked = [step.version for step in wave.steps]
    if not wave.versions or sorted(linked) != sorted(wave.versions):
        found.append(f"not every version is linked: {sorted(set(wave.versions) - set(linked))}")
    for version in wave.versions:
        if not wave.functions.get(version):
            found.append(f"{version}: no function is claimed")
        for name in sorted(wave.functions.get(version, ())):
            verdict = wave.objects.get((version, name))
            if verdict is None or (verdict.build_id, verdict.symbol_id) != (version, name):
                found.append(f"{version}: {name} was not compared")
            elif not (verdict.verified and verdict.exact_bytes and verdict.exact_relocs):
                found.append(f"{version}: {name} is not exact in its object")
    return found + placeholder_problems(wave), lint


def _link(wave: LinkedWave, step: LinkStep, run: Runner, *,
          target_image: BinaryImage | None = None, tus: Sequence[ProvenTu] = ()) -> list[str]:
    """Link one version. The files have to be written by this link, not left from another."""
    roots = (*TOOL_ROOTS, wave.root / "build" / "tools", wave.root / "build" / "compilers")
    text = step.hash_list.read_text(encoding="utf-8") if step.hash_list.is_file() else ""
    outputs = [wave.root / name for _, name in _HASH_LINE.findall(text)]
    before = {path: path.stat().st_mtime_ns for path in outputs if path.is_file()}
    if not step.commands:
        return [f"{step.version}: no link command"]
    for command in step.commands:
        try:
            tool = vet_tool(command[0], LINK_TOOLS, roots)
        except ToolRefusedError as error:
            return [f"{step.version}: {error}"]
        code, output = run([str(tool), *command[1:]], wave.root, step.timeout_s)
        if code:
            return [f"{step.version}: {tool.name} gave code {code}: {output[-300:]}"]
    if not any(path.is_file() and path.stat().st_mtime_ns != before.get(path) for path in outputs):
        return [f"{step.version}: the link wrote none of the files of build.sha1"]
    return hash_problems(wave.root, step, target_image=target_image, tus=tus)


def hook_script(root: Path, hook: LinterHook) -> Path | None:
    """The script that the hook runs: the project's own, else the pipeline's copy, else None."""
    if hook.bundled_only:
        script = hook.bundled.resolve() if hook.bundled else None
        return script if script and any(map(script.is_relative_to, BUNDLED_FOLDERS)) and script.is_file() else None
    folders = [(root / name).resolve() for name in HOOK_FOLDERS]
    scripts = [((root / hook.command[0]).resolve(), folders)]
    if hook.bundled is not None:
        scripts += [((folder / Path(hook.command[0]).name).resolve(), folders) for folder in folders]
        scripts.append((hook.bundled.resolve(), list(BUNDLED_FOLDERS)))
    for script, allowed in scripts:
        if any(map(script.is_relative_to, allowed)) and script.is_file():
            return script
    return None


def lint_tool(name: str, root: Path) -> Path | None:
    """One of `LINT_TOOLS`, by its bare name or its whole path, from the folders that may hold it."""
    roots = (*LINT_ROOTS, root / "build" / "tools")
    for path in [Path(name)] if Path(name).is_absolute() else [folder / name for folder in roots]:
        try:
            return vet_tool(path, LINT_TOOLS, roots)
        except ToolRefusedError:
            continue
    return None


def _hook_command(root: Path, hook: LinterHook) -> list[str] | None:
    """The hook's command, or None where this machine or project does not have it."""
    first = hook.command[0]
    if not first.endswith(".py"):
        tool = lint_tool(first, root)
        return None if tool is None else [str(tool), *hook.command[1:]]
    script = hook_script(root, hook)
    return None if script is None else [sys.executable, "-B", str(script), *hook.command[1:]]


def item_problems(before: Matched, after: Matched | None) -> list[str]:
    """What matched before the wave and does not now, by the section that it stands in."""
    if after is None:
        return ["what matched in the objects before the wave was not compared again"] if any(before.values()) else []
    found = []
    for version, names in before.items():
        lost: dict[str, list[str]] = {}
        for item in sorted(names - after.get(version, frozenset())):
            section, _, name = item.partition(" ")
            lost.setdefault(section, []).append(name)
        for section, gone in lost.items():
            found.append(f"{version}: {len(gone)} in {section} matched before and are broken: {', '.join(gone[:5])}")
    return found


def judge_mode_a(
    wave: LinkedWave, matched_after: Callable[[], Matched], *, run: Runner = run_tool,
    items_after: Callable[[], Matched] | None = None,
    target_image: BinaryImage | None = None, tus: Sequence[ProvenTu] = (),
) -> ModeAVerdict:  # fmt: skip
    """`matched_after` is asked after the link what matches now, as the project's report says, and
    `items_after` what the wave's `items_before` are now. A wave with these needs both."""
    problems, lint = _cheap_problems(wave)
    if problems:
        return ModeAVerdict(False, tuple(problems), lint=lint)
    for step in wave.steps:
        problems += _link(wave, step, run, target_image=target_image, tus=tus)
    after = matched_after()
    for version, names in wave.matched_before.items():
        if lost := sorted(names - after.get(version, frozenset())):
            problems.append(f"{version}: {len(lost)} matched before and are broken: {', '.join(lost[:5])}")
    problems += item_problems(wave.items_before, items_after() if items_after is not None else None)
    for version in wave.versions:
        if missing := sorted(wave.functions[version] - after.get(version, frozenset())):
            problems.append(f"{version}: the report does not count {', '.join(missing[:5])}")
    skipped = []
    for hook in wave.hooks:
        command = _hook_command(wave.root, hook)
        if command is None:
            skipped.append(hook.name)
            if hook.required:
                problems.append(f"{hook.name} is required, and is not here")
            continue
        code, output = run(command, wave.root, hook.timeout_s)
        if code:
            problems.append(f"{hook.name} gave code {code}: {output[-300:]}")
    return ModeAVerdict(not problems, tuple(problems), True, tuple(skipped), lint)
