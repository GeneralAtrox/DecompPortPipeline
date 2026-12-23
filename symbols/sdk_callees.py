"""What the functions that a library function refers to look like in the program.

A copy of a library function that calls something else is not that function, whatever stands
beside it. So where a relocation names a function that the libraries define, the code at the
address that the program has there must be that function's code. Only an inline function may
differ, because the linker keeps one version of those, and that can be the program's own.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from core.schema import RelocSite
from formats.base import BinaryImage
from symbols.sdk_signature import Definition, Library, Signature

_JUMP = b"\xe9"  # an incremental linker puts a table of these between the calls and the functions
Links = tuple[tuple[str, int], ...]  # names, and the addresses the program has for them


def target_of(image: BinaryImage, va: int, site: RelocSite) -> int | None:
    """Where the linked program says the relocation's target is."""
    at = va + site.offset
    order = image.endianness
    if site.kind.endswith(("_DIR32", "_ADDR64", "R_386_32")):
        width = 8 if site.kind.endswith("64") else 4
        return int.from_bytes(image.read_va(at, width), order) - site.addend
    if site.kind.endswith(("I386_REL32", "AMD64_REL32", "R_386_PC32")):
        implied = 4 if site.kind.startswith("IMAGE") else 0  # ELF puts the -4 in the addend
        distance = int.from_bytes(image.read_va(at, 4), order, signed=True)
        return at + distance + implied - site.addend
    if site.kind == "R_PPC_REL24":
        word = int.from_bytes(image.read_va(at & ~3, 4), "big")
        distance = (word & 0x03FFFFFC) - (0x04000000 if word & 0x02000000 else 0)
        return (at & ~3) + distance - site.addend
    return None


@dataclass(frozen=True)
class Callees:
    """The library functions that a place refers to, by what the program has at that address."""

    proven: int  # how many have the library's code
    unsure: Links  # others that the linker may have taken from the program's own files
    wrong: Links


class CalleeCheck:
    def __init__(self, image: BinaryImage, libraries: Iterable[Library]) -> None:
        self._image = image
        self._defined: dict[str, list[Definition]] = {}
        for library in libraries:
            for name, definitions in library.defined.items():
                self._defined.setdefault(name, []).extend(definitions)
        self._known: dict[tuple[int, str, str, str], str] = {}

    def callees(self, va: int, signature: Signature) -> Callees:
        found: dict[str, set[tuple[str, int]]] = {"proven": set(), "unsure": set(), "wrong": set()}
        for site in signature.relocs:
            name = site.target_name
            if site.target_kind in ("absolute", "import") or name not in self._defined:
                continue
            address = target_of(self._image, va, site)
            if address is None:
                continue
            key = address, name, signature.library, signature.unit
            if key not in self._known:
                self._known[key] = self._judge(self._meant(name, signature), address)
            if self._known[key]:
                found[self._known[key]].add((name, address))
        unsure, wrong = tuple(found["unsure"]), tuple(found["wrong"])
        return Callees(len(found["proven"]), unsure, wrong)

    def _meant(self, name: str, user: Signature) -> list[Definition]:
        """The definitions that a linker may choose: the one of the same object file if there is
        one, otherwise any that other files can see."""
        found = self._defined[name]
        own = [d for d in found if (d.library, d.unit) == (user.library, user.unit)]
        return own or [d for d in found if not d.is_static]

    def _judge(self, definitions: list[Definition], address: int) -> str:
        if not definitions:
            return ""  # another file's static function: the name says nothing here
        places = [address]
        jump = self._code(address, 5)
        if self._image.arch.startswith("x86") and jump[:1] == _JUMP:
            distance = int.from_bytes(jump[1:], "little", signed=True)
            places.append(address + 5 + distance)
        if any(d.matches(self._code(at, d.size)) for at in places for d in definitions):
            return "proven"
        return "unsure" if jump and any(d.is_replaceable for d in definitions) else "wrong"

    def _code(self, address: int, size: int) -> bytes:
        for section in self._image.sections:
            if section.executable and section.va <= address < section.va + len(section.data):
                at = address - section.va
                return section.data[at : at + size]
        return b""
