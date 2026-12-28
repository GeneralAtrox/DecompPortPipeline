"""Phase 3, track 3B: the analysis broker, warm slots, twin classes, starters and dossiers."""
from __future__ import annotations

import base64
import statistics
import threading
import time
from pathlib import Path

import psutil
import pytest

from core.broker import AnalysisBroker
from core.broker_ghidra import GHIDRA_DEFAULT, GhidraError, GhidraSlotPool, SlotTimeoutError
from core.broker_zword import ZWORD_DEFAULT, callees_of, signature_of
from core.ram_brake import RamBrake
from core.schema import RelocSite, SliceRecord
from formats import load_binary, load_object
from matching.broker_plants import fake_factory, run_broker_plants
from matching.dossier import MAX_DOSSIER_BYTES, prepare_function
from matching.starter.starter import codewarrior_parameters, synthesize_starter
from matching.twin_cluster import cluster_twins, write_clusters
from symbols.readers.map import parse_map
from symbols.neutral_names import neutral_name

BW1 = Path(r"D:\bw1-decomp")
EXE = BW1 / "orig/BW1W120/runblack-decrypted.exe"
PEF = BW1 / "orig/BW1M119/Black & White"
BUILDS = {"BW1W100": "msvc6.4", "BW1W120": "msvc6.5", "BW1WCI": "msvc6.5"}
needs_corpus = pytest.mark.skipif(
    not (EXE.is_file() and PEF.is_file() and ZWORD_DEFAULT.is_file()),
    reason="bw1-decomp or Zword is not on this machine",
)


@pytest.mark.plant
def test_broker_plants_all_rejected():
    result = run_broker_plants()
    assert result["planted"] >= 21
    assert result["survived"] == 0, result["gates"]


def test_pool_survives_crashes_and_ram_pressure():
    reading = iter(range(10**9))
    brake = RamBrake(
        85, lambda: 92.0 if next(reading) % 7 < 3 else 60.0,
        first_delay_s=0.0005, max_delay_s=0.002,
    )  # fmt: skip
    pool = GhidraSlotPool(fake_factory(lambda n: n % 11 == 5, 0.002), 3, ram_brake=brake)
    done, crashed = [], []

    def work(thread: int) -> None:
        for call in range(40):
            try:
                pool.decompile(f"program{(thread + call) % 4}", call, timeout=20)
                done.append(call)
            except GhidraError:
                crashed.append(call)

    threads = [threading.Thread(target=work, args=(n,), daemon=True) for n in range(16)]
    for thread in threads:
        thread.start()
    deadline = time.monotonic() + 60
    for thread in threads:
        thread.join(max(deadline - time.monotonic(), 0))
    assert not any(thread.is_alive() for thread in threads), "deadlock"
    assert len(done) + len(crashed) == 640 and crashed
    assert pool.discards == len(crashed)
    assert pool.active_slots == 0 and pool.slot_leaks == 0 and pool.peak_slots == 3
    assert brake.waits > 0 and brake.timeouts == 0
    print(f"\nstress: {len(done)} ok, {len(crashed)} crashes, {brake.waits} brake waits, "
          f"{pool.starts} starts, peak {pool.peak_slots}, leaks {pool.slot_leaks}")  # fmt: skip
    pool.close()


def test_nested_lease_times_out_and_pressure_evicts_idle_workers():
    used = [10.0]
    brake = RamBrake(85, lambda: used[0], first_delay_s=0.001, timeout_s=1)
    pool = GhidraSlotPool(fake_factory(), 1, ram_brake=brake)
    with pool.acquire_slot("a", 1):
        with pytest.raises(SlotTimeoutError), pool.acquire_slot("a", 0.05):
            pass
    assert pool.is_warm("a") and pool.slot_leaks == 0
    # Idle workers are what holds the memory: closing them brings it down.
    used[0] = 90.0
    evict = pool.evict_idle

    def evict_and_free() -> int:
        closed = evict()
        used[0] = 50.0
        return closed

    pool.evict_idle = evict_and_free
    brake.admit()  # a caller that wants no Ghidra slot still gets the idle worker closed
    assert not pool.is_warm("a") and pool.slot_leaks == 0 and brake.timeouts == 0
    assert "b_1" in pool.decompile("b", 1, timeout=1)


def test_starter_makes_a_member_function_and_reads_reference_types():
    ghidra = "undefined4 __thiscall FUN_00402cf0(int param_1,float *param_2)\n{\n" \
        "  func_0x0076d4c0(*(int *)(param_1 + 0x90),param_2);\n  return 0;\n}"  # fmt: skip
    result = synthesize_starter(
        "?Fire@Abode@@UAE_NPAM@Z", 0x402CF0, ghidra_code=ghidra,
        reference_name=".Fire__5AbodeFP7LHPointPl", ref_build_id="BW1M119",
        symbols={0x76D4C0: "?GetRandom@FragMesh@@QAEHPAM@Z"},
    )  # fmt: skip
    code = result.source_code
    # The file that a worker goes on with holds code only: no alias, no made-up name, no comment.
    assert "bool Abode::Fire(float* point)\n{" in code
    assert "*(int *)((int)this + 0x90)" in code and "FragMesh::GetRandom(" in code
    assert not any(text in code for text in ("self", "param_", "arg1", "//"))
    assert "Parameter types from that symbol: LHPoint*, long*" in result.notes
    assert result.provenance_sources == ("ghidra", "symbols", "reference:BW1M119")


def test_starter_without_pseudocode_lists_the_disassembly():
    result = synthesize_starter("?Go@Abode@@QAEXXZ", 0x1000, disassembly=["00001000  ret"])
    assert result.provenance_sources == ("disassembly",) and "// 00001000  ret" in result.source_code


def test_parsers_of_names_and_pseudocode():
    assert codewarrior_parameters(".SetIdentity__8LHMatrixFv") == ()
    assert codewarrior_parameters(".F__Q23std3FooCFRCQ23std3BarUlPFi_v") == (
        "const std::Bar&", "unsigned long", "void (*)(int)*",
    )  # fmt: skip
    assert codewarrior_parameters("?SetIdentity@LHMatrix@@QAEXXZ") is None
    code = "// note\nvoid sub_10(uint32_t a) {\n    sub_20(a);\n    __opaque(\"x\", memory);\n}"
    assert signature_of(code) == "void sub_10(uint32_t a)"
    assert callees_of(code, signature_of(code)) == ("sub_20",)


def _record(build: str, code: bytes, target: str = "?g@@YAXXZ") -> SliceRecord:
    reloc = RelocSite(1, "IMAGE_REL_I386_REL32", "function", target)
    return SliceRecord(
        build, "f.o", "x86_32", "?f@@YAXXZ", 0, len(code), ".text",
        base64.b64encode(code).decode(), (reloc,),
    )  # fmt: skip


def test_three_twin_classes():
    base = bytes.fromhex("e800000000" "8b4108" "03c2" "c3")  # call; mov eax,[ecx+8]; add; ret
    variant = bytes.fromhex("e800000000" "8b5108" "03d0" "c3")  # another register choice
    patched = bytes.fromhex("e800000000" "8b410c" "03c2" "c3")  # another field
    compilers = {"a": "msvc6.4", "b": "msvc6.5"}
    one = lambda other, **kw: cluster_twins([_record("a", base), other], **kw)[0]  # noqa: E731
    assert one(_record("b", base)).klass == "identical_twin"
    assert one(_record("b", variant), compilers=compilers).klass == "compiler_variant_twin"
    assert one(_record("b", variant)).klass == "patch_delta"  # no evidence of two compilers
    assert one(_record("b", patched), compilers=compilers).klass == "patch_delta"
    assert one(_record("b", base, "?h@@YAXXZ"), compilers=compilers).klass == "patch_delta"
    assert cluster_twins([_record("a", base)]) == []


@needs_corpus
def test_real_twin_clusters(work):
    units = ["Black/Abode.o", "Black/Animal.o", "Black/Alignment.o", "Black/AnimalCow.o"]
    paths = {build: BW1 / "build" / build / "obj" for build in BUILDS}
    units = [u for u in units if all((folder / u).is_file() for folder in paths.values())]
    if not units:
        pytest.skip("bw1-decomp has no built objects")
    records = []
    for unit in units:
        objects = {build: load_object(folder / unit, build) for build, folder in paths.items()}
        names = [
            {s.name for s in o.symbols if s.is_function and s.section_index is not None and s.size}
            for o in objects.values()
        ]
        for name in sorted(set.intersection(*names)):
            records += [obj.slice_symbol(name) for obj in objects.values()]
    clusters = cluster_twins(records, compilers=BUILDS)
    write_clusters(work / "clusters.json", clusters)
    first = (work / "clusters.json").read_bytes()
    write_clusters(work / "clusters.json", reversed(clusters))
    assert (work / "clusters.json").read_bytes() == first
    counts = {k: sum(c.klass == k for c in clusters) for k in
              ("identical_twin", "compiler_variant_twin", "patch_delta")}  # fmt: skip
    print(f"\nreal twins over {units}: {len(clusters)} functions, {counts}")
    assert len(clusters) >= 20 and counts["identical_twin"] >= 1


def _bench_functions(count: int = 12) -> list[tuple[str, int, int, str, int]]:
    """(name, va, size, reference name, reference va) for functions both builds name uniquely."""

    def unique(rows):
        seen: dict[str, list] = {}
        for name, value in rows:
            if key := neutral_name(name):
                seen.setdefault(key, []).append(value)
        return {key: values[0] for key, values in seen.items() if len(values) == 1}

    symbols = parse_map((BW1 / "config/BW1W120/symbols.txt").read_bytes()).symbols
    target = unique(
        (s.name, (s.name, s.va, s.size))
        for s in symbols
        if s.kind == "func" and 0x60 <= s.size <= 0x300 and "{" not in (neutral_name(s.name) or "{")
    )
    reference = unique(
        (s.name, (s.name, s.va)) for s in load_binary(PEF).symbols if s.is_function and s.size
    )
    both = sorted(target.keys() & reference.keys(), key=lambda key: target[key][1])
    picked = both[:: max(len(both) // count, 1)][:count]
    return [(*target[key], *reference[key]) for key in picked]


@needs_corpus
def test_real_benchmark_median_under_two_seconds(work):
    if psutil.virtual_memory().percent >= 83:
        pytest.skip("this host is too near the RAM brake to time anything")
    symbols = {
        s.va: s.name
        for s in parse_map((BW1 / "config/BW1W120/symbols.txt").read_bytes()).symbols
    }
    reference_symbols = {s.va: s.name for s in load_binary(PEF).symbols if s.is_function}
    functions = _bench_functions()
    assert len(functions) >= 10
    image = load_binary(EXE)
    with AnalysisBroker(work / "store") as broker:
        began = time.perf_counter()
        warm = broker.prewarm(EXE)
        broker.zword.ensure_imported(PEF)
        cold_s = time.perf_counter() - began
        assert warm or not GHIDRA_DEFAULT.exists()
        times, sizes, sources, notes = [], [], [], []
        for name, va, size, ref_name, ref_va in functions:
            began = time.perf_counter()
            analysis = broker.analyze_function(
                EXE, va, symbol_name=name, ref_binary=PEF, ref_va=ref_va
            )
            starter, packet = prepare_function(
                analysis, name, build_id="BW1W120", arch=image.arch,
                code=image.read_va(va, size), symbols=symbols, ref_build_id="BW1M119",
                ref_name=ref_name, reference_symbols=reference_symbols,
                facts={"compiler": "msvc6.5"},
            )  # fmt: skip
            times.append(time.perf_counter() - began)
            sizes.append(packet.byte_size)
            sources.append(starter.provenance_sources)
            notes += analysis.notes
            assert packet.byte_size <= MAX_DOSSIER_BYTES
            assert analysis.zword and analysis.reference, analysis.notes
        telemetry = broker.telemetry()
    ordered = sorted(times)
    median, p95 = statistics.median(times), ordered[min(int(len(ordered) * 0.95), len(times) - 1)]
    print(
        f"\nreal: {len(times)} functions, prewarm {cold_s:.1f} s, median {median:.3f} s, "
        f"p95 {p95:.3f} s, dossier bytes median {statistics.median(sizes):.0f} "
        f"max {max(sizes)}, ghidra used {sum('ghidra' in s for s in sources)}, "
        f"notes {notes}, {telemetry}"
    )
    assert median <= 2.0
    assert telemetry.slot_leaks == 0 and telemetry.active_slots == 0
    if warm:
        assert sum("ghidra" in s for s in sources) >= 10
