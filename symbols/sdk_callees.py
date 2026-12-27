"""What the functions that a library function refers to look like in the program.

A copy of a library function that calls something else is not that function, whatever stands
beside it. So where a relocation names a function that the libraries define, the code at the
address that the program has there must be that function's code. Only an inline function may
differ, because the linker keeps one version of those, and that can be the program's own.

A function of a few bytes, such as a `ret`, is found everywhere, so finding it proves nothing. One
that only jumps to another function is as good as that one is.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from arch.mips import jump_target
from core.schema import RelocSite
from formats.base import BinaryImage
from symbols.sdk_signature import MIN_FIXED_BYTES, Definition, Library, Signature

_MAX_JUMPS = 4  # library functions that only jump to the next one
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
    if site.kind in ("R_X86_64_PC32", "R_X86_64_PLT32"):
        # ELF code addends have already been normalized to the end of the field.
        distance = int.from_bytes(image.read_va(at, 4), "little", signed=True)
        return (at + 4 + distance - site.addend) & 0xFFFFFFFFFFFFFFFF
    if site.kind == "R_MIPS_26":
        word = int.from_bytes(image.read_va(at, 4), "little")
        if at % 4 or word >> 26 not in (2, 3):
            return None
        return (jump_target(word, at) - site.addend) & 0xFFFFFFFF
    if site.kind in ("R_PPC_REL24", "R_PPC64_REL24"):
        word = int.from_bytes(image.read_va(at & ~3, 4), "big")
        if site.kind == "R_PPC64_REL24" and (at % 4 or word >> 26 != 18 or word & 2):
            return None
        distance = (word & 0x03FFFFFC) - (0x04000000 if word & 0x02000000 else 0)
        return (at & ~3) + distance - site.addend
    return None


@dataclass(frozen=True)
class Callees:
    """The library functions that a place refers to, by what the program has at that address."""

    proven: int  # how many have the library's code, and enough of it to be told from others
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
                self._known[key] = self._judge(name, signature, address)
            if self._known[key]:
                found[self._known[key]].add((name, address))
        unsure, wrong = tuple(found["unsure"]), tuple(found["wrong"])
        return Callees(len(found["proven"]), unsure, wrong)

    def _meant(self, name: str, user: Signature | Definition) -> list[Definition]:
        """The definitions that a linker may choose: the one of the same object file if there is
        one, otherwise any that other files can see."""
        found = self._defined[name]
        own = [d for d in found if (d.library, d.unit) == (user.library, user.unit)]
        return own or [d for d in found if not d.is_static]

    def _judge(
        self, name: str, user: Signature | Definition, address: int, jumps: int = 0
    ) -> str:
        """`proven`, `unsure` or `wrong`; empty if what is there says nothing either way."""
        definitions = self._meant(name, user) if name in self._defined else []
        if not definitions:
            return ""  # another file's static function: the name says nothing here
        places = [address]
        jump = self._code(address, 5)
        if self._image.arch.startswith("x86") and jump[:1] == _JUMP:
            distance = int.from_bytes(jump[1:], "little", signed=True)
            places.append(address + 5 + distance)
        verdicts = {
            self._judge_target(d, at, jumps) if d.jump else self._weigh(d)
            for at in places
            for d in definitions
            if d.matches(self._code(at, d.size))
        }
        for verdict in ("proven", ""):
            if verdict in verdicts:
                return verdict
        return "unsure" if jump and any(d.is_replaceable for d in definitions) else "wrong"

    @staticmethod
    def _weigh(found: Definition) -> str:
        return "proven" if found.fixed >= MIN_FIXED_BYTES else ""

    def _judge_target(self, thunk: Definition, at: int, jumps: int) -> str:
        """The verdict on the function that the program's copy of `thunk` jumps to."""
        target = target_of(self._image, at, thunk.jump)
        if target is None or jumps >= _MAX_JUMPS:
            return ""
        return self._judge(thunk.jump.target_name, thunk, target, jumps + 1)

    def _code(self, address: int, size: int) -> bytes:
        for section in self._image.sections:
            if section.executable and section.va <= address < section.va + len(section.data):
                at = address - section.va
                return section.data[at : at + size]
        return b""
