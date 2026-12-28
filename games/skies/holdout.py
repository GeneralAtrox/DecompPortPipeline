"""Proving Ground B: fifty GameCube functions through the same orchestrator, with the real mwcceppc.

Thirty-five are the Dolphin SDK's, out of dolsdk2004's sources, and fifteen are the game's own. All
are held against the retail DOL. The SDK's sources are a later release than the one that the game
was linked with, so some of its functions cannot match, and nobody says beforehand which. They are
drawn by the hash of their names, before anything is compiled. No model is called.
"""
from __future__ import annotations

import csv
import dataclasses
import hashlib
import re
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from compilers.registry import is_available
from core.wave.orch import Orchestrator
from core.wave.orch_types import FunctionTask, Hooks, Prepared
from core.worker.sandbox import CheckResult
from core.stamp import short_temp_dir
from formats import FormatError, load_binary
from matching.dossier import DossierInput, build_dossier, full_listing, golden_neighbors
from matching.fast_verify import VerifyReport, verify_object_against_target
from matching.linked_target import LinkedTarget
from modes.mode_b.object import judge_mode_b
from projects.base import AdapterError, ProvenFunction, ProvingWaveResult
from projects.dtk.layout import best_names, functions_of
from projects.dtk.tools import dol_sections
from projects.dtk.adapter import DtkAdapter
from projects.holdout import definition, name_hash, placeholder_names, scripted_turns, stubbed, why
from projects.dtk.mwcc import (
    SDK_COMPILER,
    TYPES_HEADER,
    SourceCompiler,
    headers_stamp,
    sdk_compiler,
    workspace_compiler,
)
from games.skies.relink import DolLink, split_name
from games.skies.disc import disc_program
from games.skies.mwcc import WaveCompiler
from projects.wave_judge import Claim
from projects.worker_adapter import TARGET_LISTING, SandboxedWorker, ScriptedRunner
from symbols.cross_build import align_builds
from symbols.function_facts import function_bounds, gather
from symbols.function_starts import find_starts, fixed_registers, flat_image

SKIES_ROOT = Path("C:/Projects/Phangrade/Integrations/GameCube/SkiesOfArcadia")
SDK_ROOT = Path("C:/Projects/Phangrade/External/dolsdk2004")
CROSS_ISA_MAP = "docs/data/dc_to_gc_function_map.csv"
DREAMCAST_BASE = 0x8C010000
SDK_MODULES = frozenset("ai ar base card db dsp dvd exi gx mtx os pad si vi".split())
SIZES = {"small": (8, 64), "medium": (65, 256), "large": (257, 4000), "hidden": (24, 400)}
STRATA = {
    "game/leaf": 10, "game/msl": 3, "game/handlers": 2,
    "sdk/hidden": 4, "sdk/large": 7, "sdk/medium": 13, "sdk/small": 11,
}  # fmt: skip
_DEFINED = re.compile(r"^[A-Za-z_][\w \t*]*?\b(\w+)\([^;{]*\)\s*\{", re.MULTILINE)


@dataclass(frozen=True)
class Drawn:
    """One function of the wave. `symbol` is its name in the source and in the object."""

    symbol: str
    source: str
    stratum: str
    va: int
    size: int


@dataclass
class Ground:
    """The inputs of the wave, read once."""

    skies: Path
    sdk: Path
    adapter: DtkAdapter = field(default_factory=DtkAdapter)

    def __post_init__(self) -> None:
        self.layout = self.adapter.layout(self.skies)
        self.version = self.layout.versions[0]
        dol = self.version.binaries[0][0]
        self.names = best_names(self.version)
        self.functions = functions_of(self.version)
        self.target = LinkedTarget(load_binary(dol), self.names, dol_sections(dol))
        self.texts: dict[str, bytes] = {}

    def path_of(self, source: str) -> Path:
        return (self.sdk if source.startswith("src/") else self.skies) / source

    def text_of(self, source: str) -> str:
        if source not in self.texts:
            self.texts[source] = self.path_of(source).read_bytes()
        return self.texts[source].decode("utf-8", "surrogateescape")

    def game_functions(self) -> list[Drawn]:
        """The one function that each of the workspace's own units is there for."""
        sizes = {va: size for va, (_, size) in self.functions.items()}
        found = []
        for unit in self.layout.units:
            if not self.path_of(unit.source).is_file():
                continue
            names = [n for n in _DEFINED.findall(self.text_of(unit.source)) if self.names.get(n) in sizes]
            for name in names[:1]:
                va = self.names[name]
                found.append(Drawn(name, unit.source, f"game/{unit.module}", va, sizes[va]))
        return found

    def sdk_functions(self) -> dict[str, tuple[str, int, int]]:
        """{name: (source, address, size)} of the names that stand once in the SDK's sources and
        once in the game."""
        places = Counter(name for name, _ in self.functions.values())
        at = {name: (va, size) for va, (name, size) in self.functions.items() if places[name] == 1}
        sources = defaultdict(set)
        for unit in self.adapter.layout(self.sdk).units:
            if unit.module in SDK_MODULES and (self.sdk / unit.source).is_file():
                for name in _DEFINED.findall(self.text_of(unit.source)):
                    sources[name].add(unit.source)
        return {
            name: (next(iter(found)), *at[name])
            for name, found in sources.items() if len(found) == 1 and name in at
        }  # fmt: skip


def _is_plain(source: str, name: str) -> bool:
    found = definition(source, name)
    return found is not None and not re.search(r"\basm\b", found.span(found.first, found.end_at))


def draw_wave(ground: Ground) -> list[Drawn]:
    taken = [
        one for stratum, wanted in STRATA.items() if stratum.startswith("game/")
        for one in [g for g in ground.game_functions() if g.stratum == stratum][:wanted]
    ]  # fmt: skip
    known, used = ground.sdk_functions(), Counter()
    for stratum, wanted in STRATA.items():
        kind, _, label = stratum.partition("/")
        if kind != "sdk":
            continue
        low, high = SIZES[label]
        for name in sorted(known, key=lambda name: name_hash(f"{stratum} {name}")):
            source, va, size = known[name]
            if wanted == 0:
                break
            if not low <= size <= high or used[source] == 2 or any(name == one.symbol for one in taken):
                continue
            text = ground.text_of(source)
            if _is_plain(text, name) and (label != "hidden" or stubbed(text, name)):
                taken.append(Drawn(name, source, stratum, va, size))
                used[source] += 1
                wanted -= 1
    return taken


# --- the wave ----------------------------------------------------------------------------------


@dataclass
class GroundB:
    """The hooks of the wave, and what they saw."""

    ground: Ground
    drawn: dict[str, Drawn]
    compiler: SourceCompiler
    headers: str
    seconds: Counter = field(default_factory=Counter)
    verify_ms: dict[str, tuple[float, ...]] = field(default_factory=dict)
    relocations: Counter = field(default_factory=Counter)  # kinds in the functions that matched
    details: dict[str, str] = field(default_factory=dict)
    reports: dict[str, VerifyReport] = field(default_factory=dict)  # of the last match

    def source_of(self, name: str) -> str:
        return self.ground.text_of(self.drawn[name].source)

    def prepare(self, task: FunctionTask) -> Prepared:
        one, source = self.drawn[task.fn_id], self.source_of(task.fn_id)
        starter = (stubbed(source, one.symbol) if one.stratum == "sdk/hidden" else None) or source
        image, version = self.ground.target.image, self.ground.version
        listing = full_listing(image.arch, image.read_va(one.va, one.size), one.va)
        others = {d.symbol for d in self.drawn.values() if d.source == one.source} - {one.symbol}
        packet = build_dossier(DossierInput(
            one.symbol, {version.build_id: one.va},
            compiler=SDK_COMPILER if one.stratum.startswith("sdk/") else str(version.compiler),
            disassembly=listing.splitlines(),
            source_file=one.source, style=self.ground.adapter.style_card().splitlines(),
            neighbors=golden_neighbors(starter, one.symbol, others),
        ))  # fmt: skip
        support = {TARGET_LISTING: listing}
        return Prepared(starter, packet.markdown, "", "# the host checks this sandbox\n", support)

    def verify(self, one: Drawn, source: bytes) -> tuple[VerifyReport | None, float, str]:
        made = self.compiler.compile(one.source, source)
        if made.unit is None:
            return None, made.seconds, made.error[-300:]
        try:
            report = verify_object_against_target(
                self.ground.target, made.unit, one.symbol, va=one.va, size=one.size
            )  # fmt: skip
        except FormatError as error:
            return None, made.seconds, str(error)
        if report.verified:
            self.relocations.update(site.kind for site in made.unit.slice_symbol(one.symbol).relocs)
        return report, made.seconds, "" if report.verified else why(report)

    def check(self, task: FunctionTask, source: bytes) -> CheckResult:
        one = self.drawn[task.fn_id]
        report, spent, detail = self.verify(one, source)
        self.details[one.symbol] = detail
        self.seconds[one.symbol] += spent
        if report is None:
            return CheckResult(0.0, detail=detail)
        self.seconds[one.symbol] += report.elapsed_ms / 1000
        self.verify_ms[one.symbol] = self.verify_ms.get(one.symbol, ()) + (report.elapsed_ms,)
        if not report.verified:
            return CheckResult(min(report.match_ratio, 0.9999), detail=detail)
        build = self.ground.version.build_id
        self.reports[one.symbol] = dataclasses.replace(report, build_id=build)
        return CheckResult(1.0, True, True, (build,), ((self._key(one, source), report),))

    def _key(self, one: Drawn, source: bytes) -> str:
        """Everything that the verdict rests on."""
        job = self.compiler.compilers[one.source]
        parts = [job.toolchain.stamp, self.headers, *job.flags, one.symbol, hex(one.va), hex(one.size)]
        digest = hashlib.sha256("\0".join(parts).encode() + b"\0" + source)
        digest.update(self.ground.target.image.read_va(one.va, one.size))
        return digest.hexdigest()

    def made_up(self, name: str) -> list[str]:
        """The names in it that nobody gave, its own too. With any of them it is no Mode A."""
        return placeholder_names(self.source_of(name), name)


def judge_ground_b(wave: GroundB, matched: list[str], workspace: Path) -> dict[str, object]:
    """Every match goes to Mode A's judge but those with made-up names. What it refuses goes to
    Mode B's, with whatever blocker is known. Nothing is counted that neither accepted."""
    held = {name: words for name in matched if (words := wave.made_up(name))}
    claims = [
        Claim(name, one.source, {wave.ground.version.build_id: wave.reports[name]})
        for name in matched if name not in held and (one := wave.drawn[name])
    ]  # fmt: skip
    texts = {wave.drawn[name].source: wave.source_of(name) for name in matched}
    made = {source: wave.compiler.compile(source, wave.ground.texts[source]) for source in texts}
    with short_temp_dir(f"dp-ground-b:{workspace}") as folder:
        link = DolLink(wave.ground, folder, {source: one.unit for source, one in made.items()})
        link.prepare({source: one.data for source, one in made.items()})
        found = link.judge(claims, texts)
        mutant, whole = link.refuses_a_mutant(), link.link_problem(list(link.objects))
    refused = [claim for claim in claims if claim.symbol in found.refused]
    verdicts = {
        # Their sources are of another release. That is no gap of a compiler and no order of a link.
        source: judge_mode_b(source, (), {link.build: frozenset(
            claim.symbol for claim in refused if claim.path == source
        )}, None, is_available)
        for source in dict.fromkeys(claim.path for claim in refused)
    }  # fmt: skip
    return {
        "mode_a": len(found.accepted),
        "mode_a_functions": [claim.symbol for claim in found.accepted],
        "mode_a_linked": bool(found.rounds and found.rounds[-1].accepted and found.rounds[-1].linked),
        "object_exact_only": dict(found.refused),
        "held_back_placeholders": held,
        "mode_b": sum(verdict.accepted for verdict in verdicts.values()),
        "mode_b_refused": {source: verdict.reasons[0] for source, verdict in verdicts.items()},
        "relinked": whole is None,
        "relink_detail": whole or f"the original DOL, with {len(link.objects)} units of the wave in it",
        "relink_units": sorted(map(split_name, link.objects)),
        "mutated_object_refused": mutant.passed,
    }


def _compilers(ground: Ground, drawn: list[Drawn], types: Path) -> SourceCompiler:
    return WaveCompiler({
        one.source: sdk_compiler(ground.sdk, one.source) if one.stratum.startswith("sdk/")
        else workspace_compiler(ground.version, ground.path_of(one.source), types)
        for one in drawn
    })  # fmt: skip


def broken_control(wave: GroundB) -> bool | None:
    """Whether the workspace's own deliberately wrong source is refused. None if it has none."""
    for one in wave.drawn.values():
        path = wave.ground.path_of(one.source)
        broken = path.with_name(f"{path.stem}.broken{path.suffix}")
        if broken.is_file():
            report, _, _ = wave.verify(one, broken.read_bytes())
            return report is not None and not report.verified
    return None


def run_ground_b(workspace: Path, skies: Path = SKIES_ROOT, sdk: Path = SDK_ROOT) -> ProvingWaveResult:
    """`workspace` takes the ledger and one header. The two projects are only read."""
    ground = Ground(skies, sdk)
    drawn = draw_wave(ground)
    workspace.mkdir(parents=True, exist_ok=True)
    types = workspace / "gc_types.h"
    types.write_text(TYPES_HEADER, encoding="ascii")
    folders = {"sdk": sdk / "include", "sdk-src": sdk / "src", "game": ground.layout.header_roots[0]}
    before = headers_stamp(folders)
    wave = GroundB(ground, {one.symbol: one for one in drawn}, _compilers(ground, drawn, types), before)
    hidden = [one.symbol for one in drawn if one.stratum == "sdk/hidden"]
    script = ScriptedRunner({name: scripted_turns(wave.source_of(name), name) for name in hidden})
    hooks = Hooks(wave.prepare, wave.check, worker=SandboxedWorker(script, check=wave.check))
    tasks = [FunctionTask(name, unit=one.source) for name, one in wave.drawn.items()]
    started = time.perf_counter()
    entries = Orchestrator(hooks, workspace).run_wave(tasks).entries
    wall = time.perf_counter() - started
    if headers_stamp(folders) != before:
        raise AdapterError("a header changed while the wave ran, so its verdicts mean nothing")
    functions = tuple(
        ProvenFunction(
            name, one.stratum, entries[name].outcome, entries[name].match_ratio, one.size,
            wave.seconds[name], wave.verify_ms.get(name, ()), entries[name].output_tokens,
            reason=wave.details.get(name, "") or entries[name].reason or "",
        )
        for name, one in wave.drawn.items()
    )  # fmt: skip
    matched = [function.fn_id for function in functions if function.is_match]
    kinds = dict(sorted(wave.relocations.items()))
    return ProvingWaveResult("ground-b", functions, wall, 0, {
        "units": len({one.source for one in drawn}),
        "compiles": wave.compiler.compiles,
        "asked_of_the_worker": sorted({turn.fn_id for turn in script.asked}),
        "by_stratum": {s: f"{sum(f.is_match for f in functions if f.stratum == s)}/{n}" for s, n in STRATA.items()},
        **judge_ground_b(wave, matched, workspace),
        "relocations": kinds,
        "broken_control_refused": broken_control(wave),
        "sha1": ground.adapter.check_sha1(skies),
    })  # fmt: skip


# --- the same game on another processor --------------------------------------------------------


def known_pairs(skies: Path, build: str) -> dict[int, tuple[int, str]]:
    """{Dreamcast address: (GameCube address, confidence)} of an earlier study, for one build."""
    with open(skies / CROSS_ISA_MAP, encoding="utf-8") as handle:
        rows = [row for row in csv.DictReader(handle) if row["gc_build"] == build and row["dc_addr"]]
    return {int(row["dc_addr"], 16): (int(row["gc_addr"], 16), row["confidence"]) for row in rows}


def align_dreamcast(
    dreamcast: Path, skies: Path = SKIES_ROOT, build: str = "gcus",
    read_facts: Callable = gather,
) -> Mapping[str, object]:  # fmt: skip
    """The SH-4 program against the PowerPC one, by nothing but what the code does."""
    started = time.perf_counter()
    dol = DtkAdapter().layout(skies).versions[0].binaries[0][0]
    raw = disc_program(dreamcast) if dreamcast.name.lower() == "track03.bin" else dreamcast.read_bytes()
    left = flat_image(raw, DREAMCAST_BASE, "sh4_le", "dc")
    right = load_binary(dol, "gc")
    facts = [
        read_facts(image, function_bounds(image, find_starts(image)), registers=registers)
        for image, registers in ((left, None), (right, fixed_registers(right)))
    ]
    pairs = align_builds(*facts).pairs
    known = known_pairs(skies, build)
    taken = {gc for gc, _ in known.values()}
    checked = [(a, b) for a, b in pairs.items() if a in known or b in taken]
    right_ones = [a for a, b in checked if known.get(a, (None, ""))[0] == b]
    return {
        "pairs": len(pairs), "checked": len(checked), "correct": len(right_ones),
        "by_confidence": dict(Counter(known[a][1] for a in right_ones)),
        "seconds": round(time.perf_counter() - started, 2),
    }  # fmt: skip
