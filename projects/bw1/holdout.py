"""Proving Ground A: fifty functions of bw1-decomp through the real orchestrator, in five builds.

The functions are drawn by the hash of their names, before anything is compiled. The verdict comes
from the original programs, not from the project's own objects. No model is called: where a worker
is needed, a script gives a wrong turn first and then the project's own source.
"""
from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from core.codec import load_json_file
from core.failure_reason import blocker_of
from core.header_snapshot import assert_intact, discard_snapshot, frozen_state
from core.orch import Orchestrator
from core.orch_types import FunctionTask, Hooks, LedgerEntry, Prepared
from core.sandbox import CheckResult
from core.stamp import short_temp_dir
from formats import FormatError, load_object
from matching.dossier import DossierInput, build_dossier, full_listing, golden_neighbors
from matching.fast_verify import VerifyReport, verify_object_against_target
from matching.starter import pretty_name
from projects.base import ProvenFunction, ProvingWaveResult
from projects.bw1.adapter import LHDLL, LHVERSION, Bw1Adapter, retail_binaries
from projects.bw1.compile import RetailBuild, UnitCompiler, freeze_headers, retail_builds
from projects.bw1.coff_data import coff_findings
from projects.bw1.data_lint import placed_in_headers
from projects.bw1.mac_source import Source
from projects.bw1.gates import Relinked, mac_references
from projects.bw1.judges import ModeAWave, blockers, judge_blocked_unit, mode_b_facts
from projects.bw1.layout import BW1_ROOT, PRIMARY, WINDOWS_BUILDS, is_plain_game_code
from projects.bw1.mac_tree import git
from projects.bw1.qualification import qualification_links
from projects.bw1.relink import relink_with
from projects.dtk_files import configured_units
from projects.holdout import by_hash, definition, name_hash, placeholder_names, scripted_turns, stubbed, why
from projects.wave_judge import Claim, WaveOutcome
from projects.worker_adapter import TARGET_LISTING, SandboxedWorker, ScriptedRunner

WAVE_ID = "ground-a"
SIZES = {"small": (16, 96), "medium": (97, 400), "large": (401, 2000)}
# stratum -> how many; the names say what the draw knows of a function before it is compiled
STRATA = {
    "matching/small": 12, "matching/medium": 12, "matching/large": 6, "matching/free": 4,
    "hidden": 4, "open": 8, "blocker/LHDLL": 2, "blocker/LHVersion": 2,
}  # fmt: skip
EXPECTED = {"matching": "MATCHED_6A", "hidden": "MATCHED_6C", "open": "UNMATCHED", "blocker": "MODE_B_CAPPED"}
_METHOD = re.compile(r"^\?\w+@\w+@@[A-Z]")
_FREE = re.compile(r"^\?\w+@@Y")


@dataclass(frozen=True)
class Drawn:
    """One function of the wave."""

    symbol: str
    unit: str
    stratum: str
    size: int

    @property
    def expected(self) -> str:
        return EXPECTED[self.stratum.partition("/")[0]]


def _source_text(root: Path, unit: str) -> str:
    return (root / "src" / unit).read_bytes().decode("utf-8", "surrogateescape")


def _open_functions(root: Path) -> set[str]:
    """What the project's last report calls unfinished in the primary build."""
    report = load_json_file(root / "build" / PRIMARY / "report.json")
    functions = [f for unit in report["units"] for f in unit.get("functions", ())]
    return {f["name"] for f in functions if f.get("fuzzy_match_percent", 0.0) < 100.0}


@dataclass
class Draw:
    """Takes functions of units, two of a unit in a stratum at most."""

    root: Path
    retail: Mapping[str, RetailBuild]
    taken: dict[str, Drawn] = field(default_factory=dict)
    eligible: dict[str, bool] = field(default_factory=dict)

    def __post_init__(self):
        self.headers = placed_in_headers(self.root)

    def placed(self, unit: str, text: str) -> bool:
        """Known controls must already pass writable-data lint before the draw.

        Use existing objects only. No candidate compile or match score is consulted.
        """
        if unit not in self.eligible:
            source = Source(unit, text)
            path = Path(unit).with_suffix(".o")
            for build in WINDOWS_BUILDS:
                folder = self.root / "build" / build
                made, split = folder / "src" / path, folder / "obj" / path
                if made.is_file() and coff_findings(load_object(made, build), source, self.headers,
                        target=load_object(split, build) if split.is_file() else None):
                    self.eligible[unit] = False
                    break
            else:
                self.eligible[unit] = True
        return self.eligible[unit]

    def functions(self, unit: str) -> list[str]:
        """Those that every build has, by their place in the primary build's own object."""
        path = self.root / "build" / PRIMARY / "obj" / Path(unit).with_suffix(".o")
        if not path.is_file():
            return []
        names = {s.name for s in load_object(path, PRIMARY).symbols if s.is_function and s.section_index}
        tables = [self.retail[build].symbols for build in WINDOWS_BUILDS]
        return by_hash(
            name for name in names
            if (_METHOD.match(name) or _FREE.match(name))
            and all((s := table.get(name)) and s.is_function and s.size for table in tables)
        )  # fmt: skip

    def take(
        self, stratum: str, units: Sequence[str], fits: Callable[[str, int], bool], suits=definition
    ) -> None:
        """`suits` looks at the source, and is asked only of what `fits`. Each stratum goes through
        the units in an order of its own, so that a few units do not fill the wave."""
        wanted = STRATA[stratum]
        for unit in sorted(units, key=lambda name: name_hash(f"{stratum} {name}")):
            if wanted <= 0:
                return
            mine, source = 0, _source_text(self.root, unit)
            for name in self.functions(unit):
                size = self.retail[PRIMARY].symbols[name].size
                if mine == min(2, wanted):
                    break
                if name not in self.taken and fits(name, size) and suits(source, name) is not None:
                    if stratum != "open" and not self.placed(unit, source):
                        break
                    self.taken[name] = Drawn(name, unit, stratum, size)
                    mine += 1
            wanted -= mine

    def take_blockers(self, stratum: str, unit: str, object_path: Path) -> None:
        sizes = {s.name: s.size for s in load_object(object_path).symbols if s.is_function and s.section_index}
        names = [name for name in by_hash(sizes) if name.startswith("?")]
        for name in names[: STRATA[stratum]]:
            self.taken[name] = Drawn(name, unit, stratum, sizes[name])


def draw_wave(root: Path, retail: Mapping[str, RetailBuild]) -> list[Drawn]:
    plain = [u for u in configured_units(root) if is_plain_game_code(u) and (root / "src" / u.name).is_file()]
    matching = [u.name for u in plain if u.state == "Matching"]
    unfinished = [u.name for u in plain if u.state == "NonMatching"]
    draw = Draw(root, retail)
    for name, (low, high) in SIZES.items():
        draw.take(
            f"matching/{name}", matching, lambda n, size: bool(_METHOD.match(n)) and low <= size <= high
        )  # fmt: skip
    draw.take("matching/free", matching, lambda n, size: bool(_FREE.match(n)) and size >= 16)
    draw.take("hidden", matching, lambda n, size: 40 <= size <= 400, stubbed)
    scores = _open_functions(root)
    draw.take("open", unfinished, lambda n, size: n in scores and size <= 2000)
    build = root / "build" / PRIMARY
    draw.take_blockers("blocker/LHDLL", LHDLL, build / "obj" / Path(LHDLL).with_suffix(".o"))
    draw.take_blockers("blocker/LHVersion", LHVERSION, build / "LHLog/obj" / Path(LHVERSION).with_suffix(".o"))
    return list(draw.taken.values())


# --- the wave ----------------------------------------------------------------------------------


@dataclass
class GroundA:
    """The hooks of the wave, and what they saw."""

    root: Path
    adapter: Bw1Adapter
    drawn: dict[str, Drawn]
    retail: Mapping[str, RetailBuild]
    compiler: UnitCompiler
    sources: dict[str, bytes] = field(default_factory=dict)  # as they were when the wave began
    caps: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    replayed: tuple[str, ...] = ()
    seconds: dict[str, float] = field(default_factory=dict)
    verify_ms: dict[str, tuple[float, ...]] = field(default_factory=dict)
    details: dict[str, str] = field(default_factory=dict)  # what kept each from a match, last
    dossier_bytes: list[int] = field(default_factory=list)
    reports: dict[str, dict[str, VerifyReport]] = field(default_factory=dict)  # of the last match

    def tasks(self) -> list[FunctionTask]:
        return [
            FunctionTask(name, unit=one.unit, mode_cap=self.caps.get(one.unit, (None, ""))[0])
            for name, one in self.drawn.items()
        ]

    def source_of(self, name: str) -> str:
        return self.sources[self.drawn[name].unit].decode("utf-8", "surrogateescape")

    def starter(self, name: str) -> str:
        """The project's source. That of a hidden function has no body, and the script has it."""
        source = self.source_of(name)
        stub = stubbed(source, name) if self.drawn[name].stratum == "hidden" else None
        return stub or source

    def baseline(self, name: str) -> bytes:
        """The whole unit before anybody wrote its function. All else in it has to stay."""
        return self.starter(name).encode("utf-8", "surrogateescape")

    def prepare(self, task: FunctionTask) -> Prepared:
        one = self.drawn[task.fn_id]
        if task.is_capped:
            return Prepared("", f"# {task.fn_id}\n", "", "")
        vas = {build: retail.symbols[one.symbol].va for build, retail in self.retail.items()}
        image, starter = self.retail[PRIMARY].target.image, self.starter(task.fn_id)
        listing = full_listing(image.arch, image.read_va(vas[PRIMARY], one.size), vas[PRIMARY])
        others = {pretty_name(n) for n, d in self.drawn.items() if d.unit == one.unit} - {pretty_name(one.symbol)}
        packet = build_dossier(DossierInput(
            pretty_name(one.symbol), vas, compiler="msvc6.5_sp5",
            disassembly=listing.splitlines(),
            source_file=one.unit, style=self.adapter.style_card().splitlines(),
            neighbors=golden_neighbors(starter, pretty_name(one.symbol), others),
        ))  # fmt: skip
        self.dossier_bytes.append(packet.byte_size)
        support = {TARGET_LISTING: listing}
        return Prepared(starter, packet.markdown, "", "# the host checks this sandbox\n", support)

    def check(self, task: FunctionTask, source: bytes) -> CheckResult:
        one, reports, keys = self.drawn[task.fn_id], {}, []
        if task.is_capped:
            return CheckResult(0.0, detail="not compiled: a compiler or link-order gap")
        found = self.compiler.compile(one.unit, source)
        errors = []
        for build, made in found.builds.items():
            va, size = self.retail[build].extent(one.symbol)
            try:
                if made.unit is None:
                    raise FormatError(made.error[-300:])
                report = verify_object_against_target(
                    self.retail[build].target, made.unit, one.symbol, va=va, size=size
                )  # fmt: skip
            except FormatError as error:
                errors.append(f"{build}: {error}")
                continue
            reports[build] = report
            keys.append((self._key(build, one, made.job, source), report))
        times = tuple(report.elapsed_ms for report in reports.values())
        self.verify_ms[task.fn_id] = self.verify_ms.get(task.fn_id, ()) + times
        errors += [f"{b}: {why(r)}" for b, r in reports.items() if not r.verified]
        started = time.perf_counter()
        if not errors:  # exact, so now whether anything else was written
            refused = self.compiler.refusals(one.unit, one.symbol, source, self.baseline(task.fn_id))
            errors = [f"{build}: not accepted: {text}" for build, text in refused.items()]
        spent = found.seconds + sum(times) / 1000 + time.perf_counter() - started
        self.seconds[task.fn_id] = self.seconds.get(task.fn_id, 0.0) + spent
        worst = 0.0 if len(reports) < len(found.builds) else min(r.match_ratio for r in reports.values())
        self.details[task.fn_id] = "; ".join(errors)
        if errors:
            return CheckResult(min(worst, 0.9999), detail="; ".join(errors))
        self.reports[task.fn_id] = reports
        return CheckResult(1.0, True, True, tuple(reports), tuple(keys))

    def _key(self, build: str, one: Drawn, job, source: bytes) -> str:
        """Everything the verdict rests on: the frozen headers and compiler are in the job."""
        va, size = self.retail[build].extent(one.symbol)
        parts = [job.toolchain.stamp, job.header_stamp, *job.flags, one.symbol, hex(va), hex(size)]
        parts += [f"env {name}={value}" for name, value in sorted(job.env.items())]
        parts.append(hashlib.sha256(self.baseline(one.symbol)).hexdigest())
        digest = hashlib.sha256("\0".join(parts).encode() + b"\0" + source)
        digest.update(self.retail[build].target.image.read_va(va, size))
        return digest.hexdigest()

    def script(self) -> ScriptedRunner:
        hidden = [name for name, one in self.drawn.items() if one.stratum == "hidden"]
        return ScriptedRunner({name: scripted_turns(self.source_of(name), name) for name in hidden})


def run_ground_a(workspace: Path, root: Path = BW1_ROOT) -> ProvingWaveResult:
    """`workspace` takes the snapshot and the ledger. The checkout is only read."""
    adapter = Bw1Adapter()
    retail = retail_builds(root, retail_binaries(root))
    drawn = {one.symbol: one for one in draw_wave(root, retail)}
    caps = adapter.preflight_mode_caps(root)
    # LHVersion graduated in #2251. Exercise the real order exception from its
    # last NonMatching configuration without downgrading the live checkout.
    replayed = ()
    if LHVERSION not in caps:
        with short_temp_dir(f"ground-a:preflight:{workspace}") as old:
            text = git(root, "show", "3f141d55c^:configure.py")
            (old / "configure.py").write_text(text, encoding="utf-8")
            previous = adapter.caps_for_config(root, old)
            caps[LHVERSION] = previous[LHVERSION]
            replayed = (LHVERSION,)
    snapshot = freeze_headers(workspace, root, WAVE_ID, {one.unit for one in drawn.values()} - caps.keys())
    try:
        sources = {one.unit: (root / "src" / one.unit).read_bytes() for one in drawn.values()}
        before = frozen_state(snapshot)
        with UnitCompiler(root, snapshot) as compiler:
            ground = GroundA(root, adapter, drawn, retail, compiler, sources, caps, replayed)
            script = ground.script()
            worker = SandboxedWorker(script, check=ground.check)
            started = time.perf_counter()
            report = Orchestrator(Hooks(ground.prepare, ground.check, worker=worker), workspace).run_wave(
                ground.tasks()
            )  # fmt: skip
            wall = time.perf_counter() - started
        assert_intact(snapshot, "after the wave")
        after = frozen_state(snapshot)
        touched = [name for name in before.keys() | after.keys() if before.get(name) != after.get(name)]
    finally:
        discard_snapshot(snapshot)
    judged = judge_ground_a(ground, report.entries, workspace)
    return _result(ground, report.entries, wall, len(touched) + compiler.pch_writes, script, judged)


@dataclass(frozen=True)
class Judged:
    """What the real judges said, after a real link of all builds."""

    mode_a: WaveOutcome
    held: Mapping[str, list[str]]  # function -> its made-up names
    relinked: Relinked
    mode_b: Mapping[str, Mapping[str, object]]
    seconds: float


def judge_ground_a(ground: GroundA, entries: Mapping[str, LedgerEntry], workspace: Path) -> Judged:
    """Every match goes to Mode A's judge but those with made-up names, and each unit with a blocker
    goes to Mode B's. Nothing is counted that they did not accept."""
    started = time.perf_counter()
    matched = [name for name in ground.drawn if entries[name].is_match]
    held = {name: words for name in matched if (words := placeholder_names(ground.source_of(name), name))}
    claims = [
        Claim(name, f"src/{ground.drawn[name].unit}", ground.reports[name]) for name in matched if name not in held
    ]  # fmt: skip
    texts = {claim.path: ground.source_of(claim.symbol) for claim in claims}
    compiled = lambda unit, build: ground.compiler.compile(unit, ground.sources[unit]).builds[build].data  # noqa: E731
    with short_temp_dir(f"dp-ground-a:{workspace}") as folder, ThreadPoolExecutor(1) as pool:
        blocked = pool.submit(lambda: {
            unit: mode_b_facts(judge_blocked_unit(ground.root, unit, why))
            for unit, why in blockers(ground.root, ground.caps).items()
        })  # fmt: skip
        links = qualification_links(ground.root, folder)
        relinked = relink_with(links, folder)
        wave = ModeAWave(ground.root, ground.adapter, links, ground.retail, folder / "w", compiled)
        outcome = wave.judge(claims, texts)
        return Judged(outcome, held, relinked, blocked.result(), time.perf_counter() - started)


def _result(
    ground: GroundA, entries: Mapping[str, LedgerEntry], wall: float, rebuilds: int,
    script: ScriptedRunner, judged: Judged,
) -> ProvingWaveResult:  # fmt: skip
    functions = tuple(
        ProvenFunction(
            name, one.stratum, entries[name].outcome, entries[name].match_ratio, one.size,
            ground.seconds.get(name, 0.0), ground.verify_ms.get(name, ()), entries[name].output_tokens,
            one.expected,
            blocker_of(entries[name].reason) or ground.details.get(name) or entries[name].reason,
        )
        for name, one in ground.drawn.items()
    )  # fmt: skip
    last, sha1 = judged.mode_a.rounds[-1:], judged.relinked.sha1
    hashes, macs = ground.adapter.check_sha1(ground.root), mac_references(ground.root)
    return ProvingWaveResult("ground-a", functions, wall, rebuilds, {
        "builds": len(WINDOWS_BUILDS),
        "preflight_replayed": list(ground.replayed),
        "preflight_live": sorted(ground.caps.keys() - set(ground.replayed)),
        "units": len({one.unit for one in ground.drawn.values()}),
        "compiles": ground.compiler.compiles,
        "asked_of_the_worker": sorted({turn.fn_id for turn in script.asked}),
        "mode_a": len(judged.mode_a.accepted),
        "mode_a_units": len({claim.path for claim in judged.mode_a.accepted}),
        "mode_a_placeholders": {c.path: names for c in judged.mode_a.accepted
                                if (names := placeholder_names(ground.source_of(c.symbol), c.symbol))},
        "mode_a_linked": bool(last and last[0].accepted and last[0].linked),
        "mode_a_hooks_skipped": list(last[0].skipped) if last else [],
        "mode_a_refused": dict(judged.mode_a.refused),
        "held_back_placeholders": dict(judged.held),
        "mode_b": sum(bool(facts["accepted"]) for facts in judged.mode_b.values()),
        "mode_b_judged": dict(judged.mode_b),
        "relinked": True,
        "relink_sha1": f"{sum(sha1.values())}/{len(sha1)}",
        "relink_checks": {check.name: check.passed for check in judged.relinked.checks},
        "relink_detail": judged.relinked.detail,
        "judge_s": round(judged.seconds, 1),
        "dossier_bytes_max": max(ground.dossier_bytes, default=0),
        "sha1": f"{sum(hashes.values())}/{len(hashes)}",
        "mac_sha1": f"{sum(macs.values())}/{len(macs)}",
    })  # fmt: skip
