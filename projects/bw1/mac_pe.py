"""Who refers to an address of a Windows binary: its PE32 image read as bytes, never run."""
from __future__ import annotations

import re
import struct
from bisect import bisect_right
from pathlib import Path

EXE = "*-decrypted.exe"  # the encrypted one shows no code
DLLS = {"LHAudio": "lhaudiodllr.dll", "LHDialog": "lhdialoglib.dll", "LHLog": "lhlogr.dll", "LHMultiplayer": "lhmultiplayerr.dll"}
DLL_BASE = 0x10000000  # of all four, so an address does not tell which one is meant
_CODE, _HIGHLOW = 0x20000020, 3
_REL32 = re.compile(rb"[\xe8\xe9]|\x0f[\x80-\x8f]", re.DOTALL)
_DISTANCE = struct.Struct("<i").unpack_from
_NO_DATA = (b".rsrc", b".reloc")


class Image:
    """`calls`: {address: where a call or jump to it is encoded}; `pointers`: {address: where it is stored}."""

    def __init__(self, data: bytes):
        header = struct.unpack_from("<I", data, 0x3C)[0]
        machine, count = struct.unpack_from("<HH", data, header + 4)
        optional = header + 24
        if data[:2] != b"MZ" or data[header:header + 4] != b"PE\0\0" or machine != 0x14C or struct.unpack_from("<H", data, optional)[0] != 0x10B:
            raise ValueError("not a 32-bit x86 PE file")
        self.base = struct.unpack_from("<I", data, optional + 28)[0]
        directories = struct.unpack_from("<I", data, optional + 92)[0]
        self.directory = [struct.unpack_from("<II", data, optional + 96 + 8 * i) for i in range(min(directories, 16))] + [(0, 0)] * 16
        self.sections = []  # (address, bytes, is code, name)
        table = optional + struct.unpack_from("<H", data, header + 20)[0]
        for at in range(table, table + 40 * count, 40):
            name, _, rva, raw_size, raw = struct.unpack_from("<8s4I", data, at)
            flags = struct.unpack_from("<I", data, at + 36)[0]
            if raw_size and raw + raw_size > len(data):  # what is cut off could hold a caller
                raise ValueError("truncated PE section")
            self.sections.append((self.base + rva, data[raw:raw + raw_size], bool(flags & _CODE) or name.startswith(b".text"), name.rstrip(b"\0")))
        self.code = [(start, start + len(text)) for start, text, is_code, _ in self.sections if is_code and text]
        self.exports = self._exports()
        entry = struct.unpack_from("<I", data, optional + 16)[0]
        if entry:
            self.exports.add(self.base + entry)
        self.calls: dict[int, list[int]] = {}
        self.pointers: dict[int, list[int]] = {}
        for start, text, is_code, _ in self.sections:
            if is_code:
                self._scan_calls(start, text)
        if self.directory[5][1]:
            self._scan_relocations()
        else:
            for start, text, is_code, name in self.sections:
                if is_code:
                    self._scan_immediates(start, text)
                elif name not in _NO_DATA:
                    self._scan_words(start, text)

    def in_code(self, address: int) -> bool:
        for start, end in self.code:
            if start <= address < end:
                return True
        return False

    def read(self, address: int, size: int) -> bytes:
        for start, text, _, _ in self.sections:
            if start <= address and address + size <= start + len(text):
                return text[address - start:address - start + size]
        raise ValueError(f"{address:08x} is in no section")

    def _exports(self) -> set[int]:
        rva, size = self.directory[0]
        if not size:
            return set()
        count, _, functions = struct.unpack("<3I", self.read(self.base + rva + 20, 12))
        found = struct.unpack(f"<{count}I", self.read(self.base + functions, 4 * count))
        return {self.base + one for one in found if one and not rva <= one < rva + size}  # else a forwarder's text

    def _scan_calls(self, start: int, text: bytes) -> None:
        low, high = self.code[0][0], max(end for _, end in self.code)
        for m in _REL32.finditer(text, 0, max(0, len(text) - 5)):
            at = m.end()
            target = start + at + 4 + _DISTANCE(text, at)[0]
            if low <= target < high and self.in_code(target):
                jump = len(m[0]) == 2  # a conditional jump: a tail call at most, and no call of its own
                (self.pointers if jump else self.calls).setdefault(target, []).append(start + m.start())

    def _scan_immediates(self, start: int, text: bytes) -> None:
        """Addresses inside instructions, at any alignment, found by their two high bytes."""
        for low, high in self.code:
            for top in range(low >> 24, ((high - 1) >> 24) + 1):
                third = [b for b in range(256) if low >> 16 <= top << 8 | b <= (high - 1) >> 16]
                pattern = b"[" + b"".join(b"\\x%02x" % b for b in third) + b"]" + re.escape(bytes([top]))
                for m in re.finditer(pattern, text, re.DOTALL):
                    at = m.start() - 2
                    if at >= 0 and low <= (value := int.from_bytes(text[at:at + 4], "little")) < high:
                        self.pointers.setdefault(value, []).append(start + at)

    def _scan_words(self, start: int, text: bytes) -> None:
        """Aligned words of a data section: vtables, tables of functions, start-up functions."""
        low, high = min((s for s, _ in self.code), default=0), max((e for _, e in self.code), default=0)
        for i, value in enumerate(memoryview(text[:len(text) & ~3]).cast("I")):
            if low <= value < high and self.in_code(value):
                self.pointers.setdefault(value, []).append(start + 4 * i)

    def _scan_relocations(self) -> None:
        rva, size = self.directory[5]
        table, at = self.read(self.base + rva, size), 0
        while at + 8 <= size:
            page, length = struct.unpack_from("<II", table, at)
            if length < 8:
                return
            for entry in struct.unpack_from(f"<{(length - 8) // 2}H", table, at + 8):
                if entry >> 12 == _HIGHLOW:
                    site = self.base + page + (entry & 0xFFF)
                    self.pointers.setdefault(int.from_bytes(self.read(site, 4), "little"), []).append(site)
            at += length


class Xrefs:
    """What refers to one function. Its own body does not count."""

    def __init__(self, image: Image | None, address: int = 0, functions: list[tuple[int, int]] = ()):
        self.present = image is not None
        index = bisect_right(functions, (address, address + 1)) - 1
        self.ret_stub = bool(image and index >= 0 and functions[index] == (address, address + 1)
                             and image.in_code(address) and image.read(address, 1) == b"\xc3")

        def owner(site: int) -> int | None:
            at = bisect_right(functions, (site, 1 << 32)) - 1
            return functions[at][0] if at >= 0 and site < functions[at][1] else None

        calls = map(owner, image.calls.get(address, ())) if image else ()
        self.rel_callers = tuple(one for one in calls if one != address)  # the functions that call it; None where no symbol tells
        self.abs_refs = tuple(site for site in image.pointers.get(address, ()) if owner(site) != address) if image else ()
        self.is_dll_export = image is not None and address in image.exports
        self.used = bool(self.rel_callers or self.abs_refs)


class WindowsImages:
    """The Windows binaries below `orig` of a checkout, each read when it is first asked for."""

    def __init__(self, *roots: Path):
        self.roots, self.images = roots, {}

    def image(self, version: str, module: str | None) -> Image | None:
        if (version, module) not in self.images:
            self.images[version, module] = self._load(version, module)
        return self.images[version, module]

    def _load(self, version: str, module: str | None) -> Image | None:
        for root in self.roots:
            for file in sorted((root / "orig" / version).glob("*")):
                if file.match(EXE) if module is None else file.name.lower() == DLLS.get(module):
                    try:
                        return Image(file.read_bytes())
                    except (ValueError, struct.error):
                        continue  # no evidence, as if it were absent
        return None
