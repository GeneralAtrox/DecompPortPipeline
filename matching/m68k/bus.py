"""The Mega Drive as its MC68000 sees it: 24 address lines, a ROM that cannot be written, devices whose
answers are scripted, and 64 KiB of work RAM that repeats from 0xE00000 to 0xFFFFFF.

Devices are not modelled. Each word that a run may read has a script: the values of the first reads,
and the one that all later reads give. An address without a script ends the run.
"""
from __future__ import annotations

from typing import Callable, Mapping

RAM_SIZE = 0x10000
RAM_START, MMIO_START, ROM_LIMIT = 0xE00000, 0xA00000, 0x400000
LAST_DEVICE_WORD = RAM_START - 2  # a long there is one transfer, and the first word of work RAM
ADDRESS = 0xFFFFFF
MMIO_READ, MMIO_WRITE = "mmio_rd", "mmio_wr"
# What a device says when nothing was scripted: the Z80's bus is granted, and the VDP is in VBlank
# with an empty FIFO.
STEADY = {0xA11100: 0x0000, 0xC00004: 0x3408}
PRIVILEGE = "exception 8: privilege violation"
Script = tuple[tuple[int, ...], int]  # the first values of a word, and what follows them
Event = tuple[str, tuple[int, ...]]


class Fault(RuntimeError):
    """The run cannot go on. The text is the same for the original and for a candidate."""


class AddressError(Fault):
    """A word or a long at an odd address, for which the MC68000 has an exception."""

    def __init__(self, address: int) -> None:
        super().__init__(f"address error: word/long access at odd address {address & ADDRESS:#08x}")


class MdBus:
    """`read` and `write` are the accesses by size in bytes. Every byte that was written is in `dirty`,
    also when it had that value before. `events` are the transfers with devices, in order; whoever
    watches the run adds its own."""

    def __init__(self, rom: bytes) -> None:
        self.rom = rom
        self.ram = bytearray(RAM_SIZE)
        self.dirty: set[int] = set()
        self.events: list[tuple] = []
        self._scripts: dict[int, tuple[list[int], int]] = {}
        self.read, self.write = self._reads(), self._writes()

    def reset(self, ram: bytes, scripts: Mapping[int, Script] | None = None) -> None:
        self.ram[:] = ram
        self.dirty.clear()
        self.events.clear()
        known = {address: ((), value) for address, value in STEADY.items()} | dict(scripts or {})
        self._scripts = {
            address: (list(reversed(first)), after) for address, (first, after) in known.items()
        }

    def load(self, address: int, data: bytes) -> None:
        """Set work RAM before a run. It does not count as written."""
        at = address & 0xFFFF
        if at + len(data) > RAM_SIZE:
            raise ValueError(f"{address:#x}+{len(data):#x} runs past the end of work RAM")
        self.ram[at : at + len(data)] = data

    def _reads(self) -> dict[int, Callable[[int], int]]:
        ram, rom, end, other = self.ram, self.rom, min(len(self.rom), ROM_LIMIT), self._read_other

        def byte(address: int) -> int:
            address &= ADDRESS
            if address >= RAM_START:
                return ram[address & 0xFFFF]
            return rom[address] if address < end else other(address, 1)

        def word(address: int) -> int:
            address &= ADDRESS
            if address & 1:
                raise AddressError(address)
            if address >= RAM_START:
                address &= 0xFFFF
                return ram[address] << 8 | ram[address + 1]
            return rom[address] << 8 | rom[address + 1] if address + 1 < end else other(address, 2)

        def long(address: int) -> int:
            address &= ADDRESS
            if address & 1:
                raise AddressError(address)
            if address >= RAM_START and address & 0xFFFF != 0xFFFE:
                address &= 0xFFFF
                return int.from_bytes(ram[address : address + 4], "big")
            if address + 3 < end:
                return int.from_bytes(rom[address : address + 4], "big")
            if MMIO_START <= address < LAST_DEVICE_WORD:
                return other(address, 4)
            return word(address) << 16 | word(address + 2)

        return {1: byte, 2: word, 4: long}

    def _writes(self) -> dict[int, Callable[[int, int], None]]:
        ram, dirty, other = self.ram, self.dirty, self._write_other

        def byte(address: int, value: int) -> None:
            address &= ADDRESS
            if address < RAM_START:
                return other(address, 1, value)
            address &= 0xFFFF
            ram[address] = value & 0xFF
            dirty.add(address)

        def word(address: int, value: int) -> None:
            address &= ADDRESS
            if address & 1:
                raise AddressError(address)
            if address < RAM_START:
                return other(address, 2, value)
            address &= 0xFFFF
            ram[address] = value >> 8 & 0xFF
            ram[address + 1] = value & 0xFF
            dirty.update((address, address + 1))

        def long(address: int, value: int) -> None:
            address &= ADDRESS
            if address & 1:
                raise AddressError(address)
            if address < LAST_DEVICE_WORD:
                return other(address, 4, value)
            if address & 0xFFFF == 0xFFFE:  # each word has a place of its own
                word(address, value >> 16)
                return word(address + 2, value)
            address &= 0xFFFF
            ram[address : address + 4] = value.to_bytes(4, "big")
            dirty.update((address, address + 1, address + 2, address + 3))

        return {1: byte, 2: word, 4: long}

    def _scripted(self, address: int) -> int:
        """The next value of the word at an even address."""
        if address not in self._scripts:
            raise Fault(f"read of device address {address:#08x}, which has no script")
        first, after = self._scripts[address]
        return first.pop() if first else after

    def _read_other(self, address: int, size: int) -> int:
        if address < ROM_LIMIT:
            return (1 << 8 * size) - 1  # nothing drives the bus behind the end of the cartridge
        if address < MMIO_START:
            raise Fault(f"access to {address:#08x}, where the console has nothing")
        if size == 4:
            value = self._scripted(address) << 16 | self._scripted(address + 2)
        else:
            value = self._scripted(address & ~1)
            if size == 1:
                value = value & 0xFF if address & 1 else value >> 8
        self.events.append((MMIO_READ, (address, size, value)))
        return value

    def _write_other(self, address: int, size: int, value: int) -> None:
        if address < ROM_LIMIT:
            raise Fault(f"write to read-only ROM at {address:#08x}")
        if address < MMIO_START:
            raise Fault(f"access to {address:#08x}, where the console has nothing")
        self.events.append((MMIO_WRITE, (address, size, value & (1 << 8 * size) - 1)))

    def written(self) -> dict[int, int]:
        """Every written byte by its place in RAM."""
        ram = self.ram
        return {at: ram[at] for at in self.dirty}
