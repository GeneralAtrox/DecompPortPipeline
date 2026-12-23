"""Decide whether two relocations refer to the same thing.

A reference is accepted only when something proves it: the same real name, the same address, or
the same constant content. A name that a compiler or a splitter made up proves nothing by itself.
Where there is no proof the answer is "unproven", which counts as a difference.
"""
from __future__ import annotations

import itertools
import re
from collections import defaultdict
from typing import Callable, Iterable, Iterator

from arch import ArchAdapter
from core.schema import RelocSite

# Names whose number differs from one compile to the next: MSVC, GCC/Clang, MWCC, section names.
_COMPILER_MADE = re.compile(r"\$|\.|@\d|_\$[ES]\d")
_NAMED_BY_CONTENT = re.compile(r"__real@|__xmm@|\?\?_C@")
_STATES_ADDRESS = re.compile(
    r"(?:0x|(?:lbl|fn|sub|FUN|DAT|jumptable|unk|loc|_\$E|(?:pad|gap)_\d\d)_)"
    r"([0-9A-Fa-f]{8})(?:_\w+)?"
)
_LOCAL_INDEX = re.compile(r"#\d+$")  # added by the loaders to local symbols that share a name

# MSVC refers to a class's vector deleting destructor through a weak external, whose default is the
# scalar one. The linker takes that default wherever no array of the class is deleted, so a linked
# target names the scalar one. The reverse never happens and stays an error.
_VECTOR_DELETE, _SCALAR_DELETE = "??_E", "??_G"

# Kinds that write the same PC-relative field. The loaders give all of them the same addend: the
# distance from the symbol.
_SAME_KIND = {
    kind: normal
    for normal, kinds in {
        "PCREL8": "R_386_PC8 R_X86_64_PC8",
        "PCREL16": "IMAGE_REL_I386_REL16 R_386_PC16 R_X86_64_PC16",
        "PCREL32": "IMAGE_REL_I386_REL32 IMAGE_REL_AMD64_REL32 IMAGE_REL_AMD64_REL32_1 "
        "IMAGE_REL_AMD64_REL32_2 IMAGE_REL_AMD64_REL32_3 IMAGE_REL_AMD64_REL32_4 "
        "IMAGE_REL_AMD64_REL32_5 R_386_PC32 R_386_PLT32 R_X86_64_PC32 R_X86_64_PLT32",
    }.items()
    for kind in kinds.split()
}


def normal_kind(kind: str) -> str:
    return _SAME_KIND.get(kind, kind)


def stated_address(name: str) -> int | None:
    """The address that a splitter's placeholder name gives, such as `lbl_80310B3C`."""
    match = _STATES_ADDRESS.fullmatch(name)
    return int(match[1], 16) if match else None


def is_compiler_made(name: str) -> bool:
    return bool(_COMPILER_MADE.match(name)) and stated_address(name) is None


def is_real_name(name: str) -> bool:
    return not is_compiler_made(name) and stated_address(name) is None


def label(site: RelocSite) -> str:
    return f"{site.target_name}{site.addend:+#x}" if site.addend else site.target_name


class RelocComparer:
    """Compares the relocations of one pair of slices.

    It remembers which made-up names stood for each other, so that a name cannot stand for one
    variable at one place and for another variable at the next.
    """

    def __init__(self, target_adapter: ArchAdapter, compiled_adapter: ArchAdapter) -> None:
        self._target_adapter, self._compiled_adapter = target_adapter, compiled_adapter
        self._seen: set[tuple[str, str]] = set()
        self._target_of: dict[str, str] = {}
        self._compiled_of: dict[str, str] = {}

    def compare(
        self,
        target: Iterable[RelocSite],
        compiled: Iterable[RelocSite],
        target_place: Callable[[int], int] = int,
        compiled_place: Callable[[int], int] = int,
    ) -> Iterator[tuple[RelocSite | None, RelocSite | None, str]]:
        """Each difference as (target site, compiled site, reason).

        Sites belong together when the fields they write start at the same place. The `place`
        functions convert an offset, for code in which some instructions have moved.
        """
        rows: dict[int, tuple[list, list]] = defaultdict(lambda: ([], []))
        for side, sites, adapter, place in (
            (0, target, self._target_adapter, target_place),
            (1, compiled, self._compiled_adapter, compiled_place),
        ):
            for site in sites:
                start = adapter.reloc_field(site.kind, site.offset)[0]
                rows[place(start)][side].append(site)
        for _, (ours, theirs) in sorted(rows.items()):
            for one, other in itertools.zip_longest(ours, theirs):
                if one is None:
                    yield None, other, f"{label(other)} ({other.kind}) is not in the target"
                elif other is None:
                    yield one, None, f"{label(one)} ({one.kind}) is missing"
                elif reason := self.difference(one, other):
                    yield one, other, reason

    def difference(self, target: RelocSite, compiled: RelocSite) -> str | None:
        """Why the two sites differ, or None when they are proven equal."""
        if normal_kind(target.kind) != normal_kind(compiled.kind):
            return f"kind is {compiled.kind}, target has {target.kind}"
        kinds = {target.target_kind, compiled.target_kind}
        wrong = f"refers to {label(compiled)}, target has {label(target)}"
        if "outside" in kinds:
            return f"branch to no known symbol: {wrong}"
        if "self" in kinds:
            same = kinds == {"self"} and target.addend == compiled.addend
            return None if same else wrong

        t_name = _LOCAL_INDEX.sub("", target.target_name)
        c_name = _LOCAL_INDEX.sub("", compiled.target_name)
        if c_name.startswith(_VECTOR_DELETE) and t_name.startswith(_SCALAR_DELETE):
            c_name = _SCALAR_DELETE + c_name.removeprefix(_VECTOR_DELETE)
        t_address, c_address = stated_address(t_name), stated_address(c_name)
        if t_address is not None and c_address is not None:
            distance = t_address + target.addend - c_address - compiled.addend
            if distance & 0xFFFFFFFF:
                return wrong
            same_name = proven = True
        else:
            same_name = t_name == c_name
            proven = same_name and is_real_name(c_name)
            if target.addend != compiled.addend:
                return wrong
        # An empty object says nothing, so it counts as having no content.
        content = target.target_const_bytes or None, compiled.target_const_bytes or None
        both = None not in content
        if not proven:
            if reason := self._unproven(target, compiled, t_name, c_name, both, content):
                return f"{reason}: {wrong}"
        if reason := self._stands_for_another(target, compiled):
            return f"{reason}: {wrong}"
        self._seen.add((target.target_name, compiled.target_name))
        if both:
            if content[0] != content[1]:
                return f"constant differs: {_first_difference(*content)} in {label(compiled)}"
            for one, other, reason in self.compare(target.target_relocs, compiled.target_relocs):
                return f"in {label(compiled)} at +{(one or other).offset:#x}: {reason}"
        return None

    def _unproven(
        self,
        target: RelocSite,
        compiled: RelocSite,
        t_name: str,
        c_name: str,
        both: bool,
        content: tuple[bytes | None, bytes | None],
    ) -> str | None:
        """Names alone did not settle it: why the content does not settle it either."""
        by_content = bool(_NAMED_BY_CONTENT.match(c_name))
        if t_name != c_name and is_real_name(t_name) and is_real_name(c_name):
            if not (by_content and _NAMED_BY_CONTENT.match(t_name) and both):
                return "wrong symbol"
        kinds = {target.target_kind, compiled.target_kind}
        if "unexpanded" in kinds:
            # Its content was compared where the same pair of names came up first. A bare section
            # name does not say which of the section's objects is meant.
            seen = (target.target_name, compiled.target_name) in self._seen
            return None if seen and c_name[0] != "." != t_name[0] else "unproven"
        if both:
            # Two variables may start with equal content, so for writable data that is proof only
            # where the compiler made the object, as it does for literals.
            writable = "data" in kinds and not (by_content or is_compiler_made(c_name))
            return "unproven" if writable else None
        nothing_to_compare = t_name == c_name and content == (None, None) and c_name[0] != "."
        return None if nothing_to_compare else "unproven"

    def _stands_for_another(self, target: RelocSite, compiled: RelocSite) -> str | None:
        t_name, c_name = target.target_name, compiled.target_name
        made_up = not is_real_name(c_name) or "#" in t_name + c_name
        if not made_up or c_name[0] == "." or t_name[0] == ".":
            return None
        if stated_address(t_name) is not None and stated_address(c_name) is not None:
            return None
        forward = self._target_of.setdefault(c_name, t_name)
        back = self._compiled_of.setdefault(t_name, c_name)
        if (forward, back) == (t_name, c_name):
            return None
        return f"{c_name} and {t_name} stand for {forward} and {back} elsewhere"


def _first_difference(target: bytes, compiled: bytes) -> str:
    if len(target) != len(compiled):
        return f"{len(compiled)} bytes, target has {len(target)}"
    at = next(i for i, (one, other) in enumerate(zip(target, compiled)) if one != other) & ~3
    return f"{compiled[at : at + 4].hex()}, target has {target[at : at + 4].hex()} at +{at:#x}"
