"""Ground A before the real judges: what matched goes to `judge_mode_a` with a link of all five
builds, and the two units with a blocker go to `judge_mode_b`.

The links go into a temp folder, laid out like the project. The project's own hooks run in the
checkout, and only those of them that write nothing.
"""
from __future__ import annotations

import re
import shutil
import sys
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path

from compilers.registry import is_available
from core.stamp import hash_file
from formats import FormatError, load_object
from modes.mode_a_linked import LinkedWave, LinkStep, Matched, hook_script
from modes.mode_b_object import BlockerProvenance, ModeBVerdict, ObjectPair, judge_mode_b
from projects.base import AdapterError
from projects.bw1.adapter import LHDLL, LHVERSION, Bw1Adapter
from projects.bw1.coff_data import coff_findings
from projects.bw1.compile import RetailBuild
from projects.bw1.data_lint import placed_in_headers
from projects.bw1.mac_source import Source
from projects.bw1.gates import WRITING
from projects.bw1.labels import paired_items, paired_object
from projects.bw1.layout import WINDOWS_BUILDS
from projects.bw1.relink import LINKER, PROGRAM, BuildLink
from projects.wave_judge import (
    Claim,
    WaveOutcome,
    claimed,
    execute,
    judge_in_rounds,
    objects_of,
    same_functions,
    without_bodies,
)
from projects.waves import WaveClaim, commit_of

_SPLIT_ONLY = ("gap_", "pad_")  # what dtk names, and no source can
_SHOWN = 3


@dataclass
class ModeAWave:
    """`compiled(unit, build)` gives the object file that the wave made of a unit."""

    root: Path
    adapter: Bw1Adapter
    links: Mapping[str, BuildLink]
    retail: Mapping[str, RetailBuild]
    folder: Path
    compiled: Callable[[str, str], bytes]

    def __post_init__(self) -> None:
        self.base = commit_of(self.root, "HEAD")
        self.objects: dict[tuple[str, str], Path] = {}
        self.places = {
            build: {n: (s.va, s.size) for n, s in one.symbols.items() if s.is_function and s.size}
            for build, one in self.retail.items()
        }
        self.standing = {b: self._same(b, self.root / "build" / b / "runblack.exe") for b in self.links}
        linker = self.folder / "build/tools" / LINKER.name
        linker.parent.mkdir(parents=True)
        shutil.copyfile(self.root / LINKER, linker)
        self.linker = linker

    def _same(self, build: str, program: Path) -> frozenset[str]:
        return same_functions(self.retail[build].target.image, self.places[build], program)

    def _object(self, build: str, unit: str) -> Path:
        """The wave's object as the project would link it: folded, for a build that needs that."""
        if (build, unit) not in self.objects:
            made = self.folder / "compiled" / build / f"{unit}.o"
            made.parent.mkdir(parents=True, exist_ok=True)
            made.write_bytes(self.compiled(f"{unit}.cpp", build))
            folded = self.folder / "folded" / build / f"{unit}.o"
            folded.parent.mkdir(parents=True, exist_ok=True)
            self.objects[build, unit] = folded if self.links[build].fold(unit, made, folded) else made
        return self.objects[build, unit]

    def _objects(self, build: str, claims: Sequence[Claim]) -> dict[str, Path]:
        units = dict.fromkeys(claim.path.removeprefix("src/").removesuffix(".cpp") for claim in claims)
        return {unit: self._object(build, unit) for unit in units}

    def _items(self, claims: Sequence[Claim], is_after: bool) -> Matched:
        """What of the claims' units is the original's, before the link: in the checkout's objects, or
        in those of the wave. A unit that the checkout has not split or compiled has nothing to lose."""
        found = {}
        for build in WINDOWS_BUILDS:
            folder, items = self.links[build].root / "build" / build, set()
            for unit in self._objects(build, claims):
                splits = [folder / "obj" / f"{unit}.o", *folder.glob(f"*/obj/{unit}.o")]
                split = next((path for path in splits if path.is_file()), None)
                standing = folder / "src" / f"{unit}.o"
                if split is None or not standing.is_file():
                    continue
                made = self.folder / "compiled" / build / f"{unit}.o" if is_after else standing
                target = load_object(split, build)
                items |= {f"{item} of {unit}" for item in paired_items(target, load_object(made, build))}
            found[build] = frozenset(items)
        return found

    def _step(self, build: str, claims: Sequence[Claim]) -> LinkStep:
        listed = self.root / "config" / build / "build.sha1"
        commands = self.links[build].commands(self.folder, self.linker, self._objects(build, claims))
        return LinkStep(build, commands, listed, hash_file(listed))

    def wave(self, claims: Sequence[Claim], texts: Mapping[str, str]) -> LinkedWave:
        """The adapter's own wave, but linked in the temp folder. Before it stood the same files
        without the bodies that it claims."""
        files = {path: texts[path] for path in dict.fromkeys(claim.path for claim in claims)}
        headers = placed_in_headers(self.root)
        for path, text in files.items():
            unit = path.removeprefix("src/").removesuffix(".cpp")
            source = Source(path, text)
            for build in WINDOWS_BUILDS:
                self._object(build, unit)
                compiled = load_object(self.folder / "compiled" / build / f"{unit}.o", build)
                split = self.links[build].root / "build" / build / "obj" / f"{unit}.o"
                target = load_object(split, build) if split.is_file() else None
                if faults := coff_findings(compiled, source, headers, target=target):
                    raise AdapterError(f"{path}: {faults[0].text}")
        steps = tuple(self._step(build, claims) for build in WINDOWS_BUILDS)
        wave = self.adapter.linked_wave(self.root, WaveClaim(
            self.base, files, claimed(claims, WINDOWS_BUILDS), objects_of(claims), steps, self.standing,
            self._items(claims, False),
        ))  # fmt: skip
        before = {
            path: without_bodies(text, [claim.symbol for claim in claims if claim.path == path])
            for path, text in files.items()
        }
        hooks = tuple(hook for hook in wave.hooks if not WRITING.intersection(hook.command))
        root = self.root.resolve()
        for hook in hooks:  # the judge asks for the script in the wave's own folder
            script = hook_script(self.root, hook)
            if script is not None and script.is_relative_to(root):
                copy = self.folder / script.relative_to(root)
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(script, copy)
        return replace(wave, root=self.folder, before=before, hooks=hooks)

    def run(self, command: Sequence[str], folder: Path, timeout_s: float) -> tuple[int, str]:
        """The judge's commands. After a build's last link comes the project's post-link step."""
        if command[0] == sys.executable:  # a hook: the checkout's own script or a bundled one, in the checkout
            script, copies = Path(command[2]).resolve(), self.folder.resolve()
            if script.is_relative_to(copies):
                script = self.root / script.relative_to(copies)
            return execute([*command[:2], str(script), *command[3:]], self.root, timeout_s)
        if Path(command[0]).name != self.linker.name:
            return execute(command, self.root, timeout_s)
        code, text = execute(command, folder, timeout_s)
        out = next(Path(word.removeprefix("/OUT:")) for word in command if word.startswith("/OUT:"))
        if code == 0 and out.name == PROGRAM:
            try:
                self.links[out.parent.name].finish(self.folder)
            except AdapterError as error:
                return 1, str(error)
        return code, text

    def matched_after(self) -> Matched:
        return {b: self._same(b, self.folder / "build" / b / "runblack.exe") for b in self.links}

    def isolate(self, claims: Sequence[Claim]) -> dict[str, str]:
        """The units that do not link to the original program by themselves, in the first build that
        tells. Only what gets through a build is tried in the next."""
        refused: dict[str, str] = {}
        for build in WINDOWS_BUILDS:
            left = [claim for claim in claims if claim.symbol not in refused]
            if left and self._link_problem(build, left, "all") is not None:
                paths = list(dict.fromkeys(claim.path for claim in left))
                with ThreadPoolExecutor(6) as pool:
                    problems = pool.map(
                        lambda path: self._link_problem(build, [c for c in left if c.path == path], Path(path).stem),
                        paths,
                    )  # fmt: skip
                    wrong = {path: f"{build}: {why}" for path, why in zip(paths, problems) if why}
                refused |= {claim.symbol: wrong[claim.path] for claim in left if claim.path in wrong}
        return refused

    def _link_problem(self, build: str, claims: Sequence[Claim], name: str) -> str | None:
        out = self.folder / "single" / build / name
        try:
            verdicts = self.links[build].link(out, self._objects(build, claims))
        except AdapterError as error:
            found = re.search(r"error: ([^\r\n]+)", str(error))
            return f"the unit does not link: {found[1] if found else error}"
        finally:
            shutil.rmtree(out, ignore_errors=True)
        wrong = [Path(name).name for name, same in verdicts.items() if not same]
        return f"with this unit {', '.join(wrong)} is not the original file" if wrong else None

    def judge(self, claims: Sequence[Claim], texts: Mapping[str, str]) -> WaveOutcome:
        return judge_in_rounds(
            claims, texts, lambda left: self.wave(left, texts), self.matched_after, self.run, self.isolate,
            lambda left: self._items(left, True),
        )  # fmt: skip


# --- Mode B ------------------------------------------------------------------------------------


def _split_lines(root: Path, unit: str) -> tuple[str, ...]:
    """Where each build's splits.txt puts the unit's data, as evidence of the order."""
    found = []
    for build in WINDOWS_BUILDS:
        text = (root / "config" / build / "LHLog/splits.txt").read_text(encoding="utf-8")
        block = re.search(rf"^{re.escape(unit)}:\n((?:[ \t]+.*\n?)+)", text, re.MULTILINE)
        rows = re.findall(r"(\.r?data)\s+start:(0x\w+) end:(0x\w+)", block[1]) if block else []
        if rows:
            places = ", ".join(f"{section} at {start}-{end}" for section, start, end in rows)
            found.append(f"splits.txt of {build}: LHVersion.cpp has {places}")
    return tuple(found)


def blockers(root: Path, caps: Mapping[str, tuple[str, str]]) -> dict[str, BlockerProvenance]:
    """What is known to stand in the way of the units that the adapter caps."""
    known = {
        LHDLL: lambda why: BlockerProvenance("compiler_gap", LHDLL, "msvc6.0_rtm_sp3", (why,)),
        LHVERSION: lambda why: BlockerProvenance(
            "link_order", LHVERSION, "the original DLL has the unit's .data and .rdata in another order",
            _split_lines(root, LHVERSION),
        ),
    }  # fmt: skip
    return {unit: known[unit](why) for unit, (_, why) in caps.items()}


def judge_blocked_unit(root: Path, unit: str, provenance: BlockerProvenance) -> ModeBVerdict:
    """All functions of the unit in all builds: the split original against the project's object."""
    expected, pairs = {}, []
    module = "LHLog" if unit == LHVERSION else ""
    path = Path(unit).with_suffix(".o")
    for build in WINDOWS_BUILDS:
        folder = root / "build" / build
        target, compiled = load_object(folder / module / "obj" / path, build), load_object(folder / "src" / path, build)
        compiled = paired_object(target, compiled)
        names = [
            s.name for s in target.symbols
            if s.is_function and s.section_index and not s.name.startswith(_SPLIT_ONLY)
        ]  # fmt: skip
        expected[build] = frozenset(names)
        for name in sorted(expected[build]):
            try:
                pairs.append(ObjectPair(target.slice_symbol(name), compiled.slice_symbol(name)))
            except FormatError:
                continue  # the judge says that it was not compared
    return judge_mode_b(unit, pairs, expected, provenance, is_available)


def mode_b_facts(verdict: ModeBVerdict) -> dict[str, object]:
    exact = sum(report.verified for report in verdict.reports.values())
    blocker = verdict.provenance
    return {
        "accepted": verdict.accepted,
        "exact": f"{exact}/{len(verdict.reports)}",
        "blocker": f"{blocker.kind}: {blocker.reason}" if blocker else "",
        "reasons": len(verdict.reasons),
        "first_reasons": list(verdict.reasons[:_SHOWN]),
    }
