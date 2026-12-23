"""Admission control for heavy analysis work: the host RAM brake and slot accounting.

The brake is waited for before a slot is taken, never while one is held, so a waiting caller cannot
block the workers whose exit would free memory. With a slot in hand, a caller only looks once more
whether the RAM is still clear, and gives the slot back if not.
"""
from __future__ import annotations

import threading
import time
from typing import Callable

import psutil

DEFAULT_RAM_BRAKE_PCT = 85.0


class RamBrakeTimeoutError(TimeoutError):
    """The host stayed at or above the RAM limit for the whole wait."""


def host_ram_percent() -> float:
    return psutil.virtual_memory().percent


class RamBrake:
    """Hold back new work while the host's RAM use is at or above `threshold_pct`."""

    def __init__(
        self,
        threshold_pct: float = DEFAULT_RAM_BRAKE_PCT,
        sampler: Callable[[], float] = host_ram_percent,
        *,
        timeout_s: float = 60.0,
        first_delay_s: float = 0.05,
        max_delay_s: float = 1.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not 1 <= threshold_pct <= 100:
            raise ValueError(f"RAM brake threshold must be within 1..100, not {threshold_pct}")
        if timeout_s < 0 or first_delay_s <= 0 or max_delay_s < first_delay_s:
            raise ValueError("RAM brake timeout and delays must be positive and ordered")
        self.threshold_pct, self.timeout_s = float(threshold_pct), timeout_s
        self._sampler, self._clock, self._sleep = sampler, clock, sleep
        self._first_delay, self._max_delay = first_delay_s, max_delay_s
        self._lock = threading.Lock()
        self._reliefs: list[Callable[[], object]] = []
        self.waits = 0  # admissions that had to wait
        self.timeouts = 0
        self.waited_s = 0.0

    def add_relief(self, relief: Callable[[], object]) -> None:
        """Register a way to give back memory held in reserve, such as idle warm workers. Every
        waiting caller runs it, whichever pool the caller belongs to."""
        with self._lock:
            self._reliefs.append(relief)

    def is_clear(self) -> bool:
        """Whether RAM is below the limit now, without waiting."""
        return self._sampler() < self.threshold_pct

    def admit(self, timeout_s: float | None = None) -> float:
        """Return the seconds waited once RAM is below the limit, else RamBrakeTimeoutError."""
        if self._sampler() < self.threshold_pct:
            return 0.0
        limit = self.timeout_s if timeout_s is None else timeout_s
        start, delay = self._clock(), self._first_delay
        with self._lock:
            self.waits += 1
        while True:
            for relief in tuple(self._reliefs):
                relief()
            used = self._sampler()
            waited = self._clock() - start
            if used < self.threshold_pct:
                with self._lock:
                    self.waited_s += waited
                return waited
            if waited >= limit:
                with self._lock:
                    self.timeouts += 1
                    self.waited_s += waited
                raise RamBrakeTimeoutError(
                    f"host RAM at {used:.1f}% stayed at or above {self.threshold_pct:.0f}% "
                    f"for {waited:.1f} s"
                )
            self._sleep(min(delay, max(limit - waited, 0.001)))
            delay = min(delay * 2, self._max_delay)


class SlotMeter:
    """Thread-safe counts of slots taken and given back."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.active = self.peak = self.acquired = self.released = 0

    def take(self) -> None:
        with self._lock:
            self.acquired += 1
            self.active += 1
            self.peak = max(self.peak, self.active)

    def give(self) -> None:
        with self._lock:
            self.released += 1
            self.active -= 1

    @property
    def leaks(self) -> int:
        """Slots taken that are neither active nor given back; anything but 0 is a fault."""
        with self._lock:
            return self.acquired - self.released - self.active
