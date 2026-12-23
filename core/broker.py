"""One door to the analysis tools: Zword, warm Ghidra slots and the RAM brake.

`analyze_function` gathers what each can say about one function, and about its counterpart in a
reference build, without failing because one of them cannot.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence

from core.broker_ghidra import (
    GHIDRA_DEFAULT,
    GhidraError,
    GhidraSlotPool,
    HeadlessBackend,
    SlotBackend,
    SlotTimeoutError,
    find_headless,
)
from core.broker_zword import (
    TOOL_ROOTS,
    ZWORD_DEFAULT,
    ZwordDecompResult,
    ZwordError,
    ZwordPool,
    vet_binary,
)
from core.config import PipelineConfig, load_config
from core.ram_brake import RamBrake, host_ram_percent
from core.stamp import hash_file
from formats import FormatError
from formats.apple import is_pef

REPO = Path(__file__).resolve().parents[1]
DEFAULT_STORE = REPO / ".work" / "broker"


@dataclass(frozen=True)
class BrokerAnalysis:
    va: int
    symbol_name: str | None
    zword: ZwordDecompResult | None
    ghidra_code: str | None
    reference: ZwordDecompResult | None
    elapsed_ms: float
    timings_ms: dict[str, float] = field(default_factory=dict)
    notes: tuple[str, ...] = ()  # why a source is missing


@dataclass(frozen=True)
class BrokerTelemetry:
    active_slots: int
    peak_slots: int
    ram_brake_waits: int
    slot_leaks: int
    zword_cache_hits: int
    zword_imports: int
    ghidra_starts: int
    ghidra_discards: int


class AnalysisBroker:
    """Ghidra is used when a worker for the program is warm; `prewarm` starts one. Its cold
    start takes seconds, so `analyze_function` never pays it unless told to."""

    def __init__(
        self,
        store_root: str | os.PathLike[str] = DEFAULT_STORE,
        *,
        config: PipelineConfig | None = None,
        zword_path: str | os.PathLike[str] = ZWORD_DEFAULT,
        ghidra_path: str | os.PathLike[str] | None = GHIDRA_DEFAULT,
        ghidra_factory: Callable[[str], SlotBackend] | None = None,
        sampler: Callable[[], float] = host_ram_percent,
        ram_brake: RamBrake | None = None,
        tool_roots: Sequence[Path] = TOOL_ROOTS,
    ) -> None:
        config = config or load_config(REPO / "config.json")
        self.ram_brake = ram_brake or RamBrake(config.ram_brake_pct, sampler)
        self.zword = ZwordPool(
            store_root,
            zword_path,
            workers=config.worker_limits.get("compile", 4),
            ram_brake=self.ram_brake,
            tool_roots=tool_roots,
        )
        self._programs: dict[str, Path] = {}
        self._lock = threading.Lock()
        self.ghidra_note = ""
        headless = None
        if ghidra_factory is None and ghidra_path is not None:
            # A tool that is absent is a fallback; a path that is not the vetted tool is refused.
            if Path(ghidra_path).exists():
                headless = find_headless(ghidra_path, tool_roots)
            else:
                self.ghidra_note = f"ghidra: {ghidra_path} is not installed"
        if ghidra_factory is None and headless is not None:
            ghidra_factory = lambda key: HeadlessBackend(self._programs[key], headless)  # noqa: E731
        elif ghidra_factory is None:
            self.ghidra_note = self.ghidra_note or "ghidra: not configured"
        self.ghidra = None
        if ghidra_factory is not None:
            size = config.worker_limits.get("ghidra", 2)
            self.ghidra = GhidraSlotPool(ghidra_factory, size, ram_brake=self.ram_brake)

    def __enter__(self) -> AnalysisBroker:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def _register(self, binary_path: str | os.PathLike[str]) -> str:
        source = vet_binary(binary_path)
        key = hash_file(source)
        with self._lock:
            self._programs[key] = source
        return key

    def prewarm(self, binary_path: str | os.PathLike[str], *, timeout: float = 300.0) -> bool:
        """Import into Zword and start a Ghidra worker; False when Ghidra cannot serve it."""
        self.zword.ensure_imported(binary_path)
        key = self._register(binary_path)
        if self.ghidra is None or self._pef(key):
            return False
        with self.ghidra.acquire_slot(key, timeout):
            return True

    def _pef(self, key: str) -> bool:
        with open(self._programs[key], "rb") as handle:
            return is_pef(handle.read(12))

    def _ghidra_code(self, key: str, va: int, warm_only: bool, wait_s: float) -> str:
        if self.ghidra is None:
            raise GhidraError(self.ghidra_note)
        if warm_only and not self.ghidra.is_warm(key):
            raise GhidraError("no warm Ghidra worker holds this program")
        return self.ghidra.decompile(key, va, timeout=wait_s)

    def analyze_function(
        self,
        binary_path: str | os.PathLike[str],
        va: int,
        *,
        symbol_name: str | None = None,
        ref_binary: str | os.PathLike[str] | None = None,
        ref_va: int | None = None,
        warm_only: bool = True,
        ghidra_wait_s: float = 5.0,
    ) -> BrokerAnalysis:
        """Zword, Ghidra and reference-build pseudocode for the function at `va`.

        Clean-room and tool refusals are raised. A source that cannot answer is noted instead.
        """
        if (ref_binary is None) != (ref_va is None):
            raise ValueError("give ref_binary and ref_va together")
        start = time.perf_counter()
        timings: dict[str, float] = {}
        notes: list[str] = []
        key = self._register(binary_path)
        if ref_binary is not None:
            vet_binary(ref_binary)

        def gather(label: str, call: Callable[[], object]):
            began = time.perf_counter()
            try:
                return call()
            except (ZwordError, GhidraError, SlotTimeoutError, FormatError) as error:
                notes.append(f"{label}: {error}")
                return None
            finally:
                timings[label] = (time.perf_counter() - began) * 1000

        zword = gather(
            "zword", lambda: self.zword.decompile_function(binary_path, va, digest=key)
        )
        ghidra = gather("ghidra", lambda: self._ghidra_code(key, va, warm_only, ghidra_wait_s))
        reference = None
        if ref_binary is not None:
            reference = gather(
                "reference", lambda: self.zword.decompile_function(ref_binary, ref_va)
            )
        return BrokerAnalysis(
            va=va,
            symbol_name=symbol_name,
            zword=zword,
            ghidra_code=ghidra,
            reference=reference,
            elapsed_ms=(time.perf_counter() - start) * 1000,
            timings_ms=timings,
            notes=tuple(notes),
        )

    def telemetry(self) -> BrokerTelemetry:
        ghidra, meter = self.ghidra, self.zword.meter
        return BrokerTelemetry(
            active_slots=meter.active + (ghidra.active_slots if ghidra else 0),
            peak_slots=max(meter.peak, ghidra.peak_slots if ghidra else 0),
            ram_brake_waits=self.ram_brake.waits,
            slot_leaks=meter.leaks + (ghidra.slot_leaks if ghidra else 0),
            zword_cache_hits=self.zword.cache_hits,
            zword_imports=self.zword.imports,
            ghidra_starts=ghidra.starts if ghidra else 0,
            ghidra_discards=ghidra.discards if ghidra else 0,
        )

    def close(self) -> None:
        if self.ghidra is not None:
            self.ghidra.close()
