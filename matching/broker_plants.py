"""Planted faults for the broker, the dossier and the RAM brake; every one must be refused.

Nothing here runs a tool: the stand-in tool files are only names on disk, and every plant must
be stopped before anything would be executed.
"""
from __future__ import annotations

import base64
import contextlib
import io
import itertools
import json
import struct
import threading
import time
from pathlib import Path
from typing import Callable

from core.broker import AnalysisBroker
from core.broker_ghidra import GhidraError, GhidraSlotPool
from core.broker_zword import ZWORD_NAMES, ToolRefusedError, vet_binary, vet_tool
from core.cleanroom import CleanRoomViolation
from core.prepare import run_prepare
from core.ram_brake import RamBrake, RamBrakeTimeoutError
from core.schema import RelocSite, SliceRecord
from core.stamp import short_temp_dir
from core.wave_check import describe
from matching.dossier import MAX_DOSSIER_BYTES, DossierInput, annotate_disassembly, build_dossier
from matching.fast_verify import verify_slice
from matching.linked_target import LinkedTarget
from projects.worker_adapter import clip_detail
from symbols.function_starts import flat_image


class FakeBackend:
    """A warm worker without a JVM. `fails` says which calls of all workers raise."""

    def __init__(
        self,
        key: str,
        calls: itertools.count,
        fails: Callable[[int], bool],
        delay_s: float = 0.0,
    ) -> None:
        self.key, self._calls, self._fails = key, calls, fails
        self.delay_s, self.running = delay_s, False

    def start(self) -> None:
        self.running = True

    def decompile(self, va: int, timeout_s: float) -> str:
        number = next(self._calls)
        time.sleep(self.delay_s)
        if self._fails(number):
            self.running = False
            raise GhidraError(f"planted crash on call {number}")
        return f"void {self.key}_{va:x}(void) {{}}"

    def alive(self) -> bool:
        return self.running

    def close(self) -> None:
        self.running = False


def fake_factory(fails: Callable[[int], bool] = lambda number: False, delay_s: float = 0.0):
    calls = itertools.count()
    return lambda key: FakeBackend(key, calls, fails, delay_s)


def pressure(*readings: float):
    """A RAM sampler that gives each reading once, then repeats the last."""
    values, last = iter(readings), readings[-1]
    return lambda: next(values, last)


def _refused(action: Callable[[], object], error: type[BaseException]) -> bool:
    try:
        action()
    except error:
        return True
    except Exception:  # any other way of failing is not the refusal that was asked for
        return False
    return False


def _plant_oversize() -> list[bool]:
    huge = DossierInput(
        function_name="Abode::Planted" + "X" * 5000,
        vas={"BW1W100": 0x401000, "BW1W120": 0x402000},
        twin_class="patch_delta",
        compiler="msvc6.5",
        mode_cap="mode_b",
        disassembly=[f"{i:08X}  mov eax, [ecx+{i}]" for i in range(4000)],
        starter="int x = 0;  // π\n" * 4000,  # about 60 KB
        reference="r = f();\n" * 4000,
        callers=[f"Caller{i}::Go" for i in range(500)],
        callees=[f"Callee{i}::Go" for i in range(500)],
    )
    text = build_dossier(huge).markdown
    wanted = ("# Abode::Planted", "BW1W100=0x00401000", "BW1W120=0x00402000", "patch_delta",
              "msvc6.5", "mode_b")  # fmt: skip
    capped = len(text.encode("utf-8")) <= MAX_DOSSIER_BYTES
    one_line = "0" * 100_000  # a single enormous line must not break the ceiling either
    single = build_dossier(DossierInput("f", {"a": 1}, starter=one_line))
    return [capped and all(word in text for word in wanted), single.byte_size <= MAX_DOSSIER_BYTES]


def _plant_starved_disassembly() -> list[bool]:
    """2,000 bytes of code beside a long context and a reference that is mostly unmodelled."""
    code = b"\x8b\x41\x24" * 398 + b"\xc7\x44\x24\x10\x00\x00\x80\x3f" * 100  # mov, mov
    code += bytes.fromhex("5f 5e 8be5 5d c20800")
    va = 0x401000
    listing = annotate_disassembly("x86_32", code, va, max_lines=len(code))
    noise = "v1 = f(v2);\n" * 200 + "// 126 unmodelled instructions (mostly floating point) left out"
    packet = build_dossier(DossierInput(
        "Animal::Planted", {"BW1W120": va}, disassembly=listing, starter="x = f(x);\n" * 900,
        reference=noise, types=[f"virtual void Slot{i}();" for i in range(600)],
    ))  # fmt: skip
    shown = packet.markdown.partition("## Disassembly")[2].partition("## Starter")[0]
    reference = packet.markdown.partition("## Reference build")[2].partition("## Context")[0]
    marker = "omitted; full listing in target.asm]"
    return [
        packet.byte_size <= MAX_DOSSIER_BYTES,
        all(line in shown for line in (*listing[:40], *listing[-20:])) and marker in shown,
        len(reference.encode("utf-8")) < 700,
        len(listing) == 503 and "more instructions" not in listing[-1],
    ]


SHIFTED_VA, _BUG_AT = 0x401000, 0x220


def shifted_pair(wrong_callee: bool = False) -> tuple[LinkedTarget, SliceRecord]:
    """A linked function of 600 bytes, and a compiled one that is 2 bytes shorter from +0x40 on.
    Six references follow; the only other difference is a field at +0x220 of the target.
    `wrong_callee` has the third call, at +0x120, go to another function."""
    names = {f"_callee{i}": SHIFTED_VA + 0x300 + 0x10 * i for i in range(7)}
    target, compiled, relocs = bytearray(), bytearray(), []

    def both(code: bytes) -> None:
        target.extend(code)
        compiled.extend(code)

    def fill(end: int) -> None:
        while end - len(target) >= 3:
            both(bytes((0x8B, 0x41, len(target) // 3 % 0x80)))  # mov eax, [ecx + n]
        both(b"\x40" * (end - len(target)))

    fill(0x40)
    target += bytes.fromhex("0510000000")  # add eax, 10h
    compiled += bytes.fromhex("83c010")
    for index in range(6):
        fill(0x80 + 0x50 * index if index < 5 else 0x230)
        if index == 4:
            fill(_BUG_AT - 8)
        relocs.append(RelocSite(len(compiled) + 1, "IMAGE_REL_I386_REL32", "extern", f"_callee{index}"))
        callee = names[f"_callee{6 if wrong_callee and index == 2 else index}"]
        target += b"\xe8" + struct.pack("<i", callee - SHIFTED_VA - len(target) - 5)
        compiled += b"\xe8" + bytes(4)
        if index == 4:
            fill(_BUG_AT)
            target += bytes.fromhex("894124")  # mov [ecx + 24h], eax
            compiled += bytes.fromhex("894128")
    fill(599)
    both(b"\xc3")
    image = flat_image(bytes(target).ljust(0x400, b"\xc3"), SHIFTED_VA, "x86_32", "plant")
    record = SliceRecord(
        "plant", "plant", "x86_32", "_f", 0, len(compiled), ".text",
        base64.b64encode(compiled).decode("ascii"), tuple(relocs),
    )  # fmt: skip
    return LinkedTarget(image, {"_f": SHIFTED_VA, **names}), record


def _plant_shifted_target() -> list[bool]:
    """References read at the wrong places must not show up as differences that are not there."""
    outcomes = []
    for wrong_callee, has_probe in ((False, False), (False, True), (True, True)):
        linked, compiled = shifted_pair(wrong_callee)

        def probe(record: SliceRecord) -> SliceRecord:
            return linked.slice_for(record, size=600)

        report = verify_slice(probe(compiled), compiled, probe=probe if has_probe else None)
        told = clip_detail(describe([(f"B{i}", report, "") for i in range(5)]))
        differing = [line.split()[1] for line in told.splitlines() if line.startswith("!")]
        wanted = ["40", "120", "220"] if wrong_callee else ["40", "220"]
        is_named = "<_callee6>" in told if wrong_callee else "<0x" not in told
        outcomes.append(not report.verified and differing == wanted and is_named)
    return outcomes


def _plant_clean_room(root: Path, broker: AnalysisBroker) -> list[bool]:
    marked, named = root / "marked", root / "melee"
    for folder in (marked, named):
        folder.mkdir()
        (folder / "game.exe").write_bytes(b"MZ" + bytes(62))
    (marked / "CLEANROOM.md").write_text("test truth only", encoding="utf-8")
    good = root / "good.exe"
    good.write_bytes(b"MZ" + bytes(62))
    attempts = [
        lambda: broker.analyze_function(marked / "game.exe", 0x1000),
        lambda: broker.analyze_function(named / "game.exe", 0x1000),
        lambda: broker.analyze_function(good, 0x1000, ref_binary=marked / "game.exe", ref_va=1),
        lambda: broker.prewarm(named / "game.exe"),
    ]
    return [_refused(attempt, CleanRoomViolation) for attempt in attempts]


def _plant_ram_pressure() -> list[bool]:
    brake = RamBrake(85, pressure(92, 90, 85, 40), first_delay_s=0.001, max_delay_s=0.005)
    pool = GhidraSlotPool(fake_factory(), 1, ram_brake=brake)
    resumed = "void k_1(" in pool.decompile("k", 1) and brake.waits == 1
    stuck = GhidraSlotPool(
        fake_factory(), 1,
        ram_brake=RamBrake(85, lambda: 99.0, timeout_s=0.05, first_delay_s=0.01),
    )  # fmt: skip
    held = _refused(lambda: stuck.decompile("k", 1, timeout=0.05), RamBrakeTimeoutError)
    clean = stuck.active_slots == 0 and stuck.slot_leaks == 0 and stuck.starts == 0

    # A waiter under pressure, while the only slot's holder is what will free the memory.
    used = [40.0]
    brake = RamBrake(85, lambda: used[0], first_delay_s=0.001, max_delay_s=0.005, timeout_s=5)
    shared, answers = GhidraSlotPool(fake_factory(), 1, ram_brake=brake), []
    with shared.acquire_slot("k", 5):
        used[0] = 95.0
        waiter = threading.Thread(target=lambda: answers.append(shared.decompile("k", 2)))
        waiter.start()
        waiter.join(0.05)
        paused = waiter.is_alive() and not answers
        used[0] = 40.0
    waiter.join(5)
    return [resumed, held and clean, paused and bool(answers) and shared.slot_leaks == 0]


def _prepared(root: Path, *readings: float) -> tuple[int, str]:
    """The exit code and the message of `prepare` while the host's RAM gives these readings. The
    project's program is not there, so an attempt to read it shows as another exit code."""
    root.mkdir()
    (root / "zword.exe").write_bytes(b"never run")
    build = {
        "id": "V1", "role": "target", "format": "pe_coff", "arch": "x86_32",
        "binaries": [{"name": "game.exe", "path": "absent.exe"}],
    }  # fmt: skip
    (root / "project.json").write_text(json.dumps({
        "schema": "decompile-pipeline-project/1", "name": "made", "adapter": "made",
        "primary_build": "V1", "builds": [build],
    }), encoding="utf-8")  # fmt: skip
    brake = RamBrake(85, pressure(*(readings or (99.0,))), timeout_s=0.02, first_delay_s=0.001, max_delay_s=0.005)

    def broker(store: Path, ghidra: bool) -> AnalysisBroker | None:
        if not readings:
            return None
        return AnalysisBroker(
            store, zword_path=root / "zword.exe", ghidra_path=None, ram_brake=brake, tool_roots=(root,)
        )

    with contextlib.redirect_stderr(io.StringIO()) as shown:
        code = run_prepare(str(root / "project.json"), None, None, True, broker_factory=broker)
    return code, shown.getvalue()


def _plant_early_brake(root: Path) -> list[bool]:
    """A host without room is told so before any program is read."""
    code, text = _prepared(root / "full", 99.0)
    return [code == 4 and "host RAM at 99.0%" in text and "absent.exe" not in text]


def _reads_programs(root: Path, *readings: float) -> bool:
    code, text = _prepared(root, *readings)
    return code == 2 and "absent.exe" in text


def _plant_crashes() -> list[bool]:
    pool = GhidraSlotPool(
        fake_factory(lambda n: n == 0), 1, ram_brake=RamBrake(85, lambda: 10.0)
    )
    crashed = _refused(lambda: pool.decompile("k", 1, timeout=1), GhidraError)
    recovered = "k_2" in pool.decompile("k", 2, timeout=1) and pool.discards == 1

    def explode() -> None:
        with pool.acquire_slot("k", 1):
            raise KeyboardInterrupt  # not even an Exception may keep the slot

    interrupted = _refused_base(explode, KeyboardInterrupt)
    again = "k_3" in pool.decompile("k", 3, timeout=1)
    clean = pool.active_slots == 0 and pool.slot_leaks == 0
    return [crashed and recovered and clean, interrupted and again and clean]


def _refused_base(action: Callable[[], object], error: type[BaseException]) -> bool:
    try:
        action()
    except error:
        return True
    return False


def _plant_tool_paths(root: Path) -> list[bool]:
    tools, outside = root / "tools", root / "game"
    tools.mkdir(exist_ok=True)
    outside.mkdir()
    for path in (tools / "runblack.exe", outside / "zword.exe", outside / "analyzeHeadless.bat"):
        path.write_bytes(b"MZ" + bytes(62))
    (tools / "zword.exe").write_bytes(b"never run")

    def build(**paths) -> AnalysisBroker:
        given = {"zword_path": tools / "zword.exe", "ghidra_path": None, **paths}
        return AnalysisBroker(root / "store", tool_roots=(tools,), **given)

    attempts = [
        lambda: build(zword_path=tools / "runblack.exe"),
        lambda: build(zword_path=outside / "zword.exe"),
        lambda: build(ghidra_path=tools / "runblack.exe"),
        lambda: build(ghidra_path=outside / "analyzeHeadless.bat"),
    ]
    return [_refused(attempt, ToolRefusedError) for attempt in attempts]


def run_broker_controls() -> dict[str, bool]:
    """Sound inputs, each with whether it was accepted: a guard that refuses all would pass."""
    with short_temp_dir("broker-controls") as root:
        program = root / "good.exe"
        program.write_bytes(b"MZ" + bytes(62))
        (root / "zword.exe").write_bytes(b"never run")
        pool = GhidraSlotPool(fake_factory(), 1, ram_brake=RamBrake(85, lambda: 10.0))
        small = build_dossier(DossierInput("Abode::Fire", {"a": 0x401000}, starter="int x;"))
        return {
            "an ordinary program is analysed": vet_binary(program) == program,
            "a vetted tool is accepted": vet_tool(root / "zword.exe", ZWORD_NAMES, (root,)).is_file(),
            "a healthy warm slot answers": "k_1(" in pool.decompile("k", 1, timeout=1),
            "a small dossier is whole": not small.truncated_sections and "int x;" in small.markdown,
            "prepare goes on with room": _reads_programs(root / "room", 40.0),
            "prepare goes on once there is room": _reads_programs(root / "later", 92.0, 90.0, 40.0),
            "prepare without Zword needs no room": _reads_programs(root / "none"),
        }


def run_broker_plants() -> dict:
    """{"gates": [...], "planted", "rejected", "survived", "passed"}."""
    with short_temp_dir("broker-plants") as root:
        tools = root / "tools"
        tools.mkdir()
        (tools / "zword.exe").write_bytes(b"never run")
        broker = AnalysisBroker(
            root / "store", zword_path=tools / "zword.exe", ghidra_path=None,
            tool_roots=(tools,), sampler=lambda: 10.0,
        )  # fmt: skip
        outcomes = {
            "oversized dossier input": _plant_oversize(),
            "disassembly starved by other sections": _plant_starved_disassembly(),
            "shifted code of a linked target": _plant_shifted_target(),
            "clean-room binary path": _plant_clean_room(root, broker),
            "RAM above the 85% brake": _plant_ram_pressure(),
            "RAM above the brake before programs are read": _plant_early_brake(root),
            "crash inside a warm slot": _plant_crashes(),
            "unvetted tool path": _plant_tool_paths(root),
        }
    gates = [
        {"gate": number, "fault": fault, "planted": len(found), "rejected": sum(found)}
        for number, (fault, found) in enumerate(outcomes.items(), 1)
    ]
    planted = sum(gate["planted"] for gate in gates)
    rejected = sum(gate["rejected"] for gate in gates)
    return {
        "gates": gates,
        "planted": planted,
        "rejected": rejected,
        "survived": planted - rejected,
        "passed": planted == rejected,
    }
