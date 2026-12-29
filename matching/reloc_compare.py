"""Decide whether two relocations refer to the same thing.

A reference is accepted only when something proves it: the same real name, the same address, or
the same constant content. A name that a compiler or a splitter made up proves nothing by itself.
Where there is no proof the answer is "unproven", which counts as a difference.
"""
from __future__ import annotations

import dataclasses
import itertools
import re
from collections import defaultdict
from functools import cached_property
from typing import Callable, Iterable, Iterator

from arch import ArchAdapter
from core.schema import RelocSite, SliceRecord
from formats.base import SCALAR_DELETE, VECTOR_DELETE, covered_bytes
from formats.win64_eh import exception_site
from matching.address_proof import PROVEN, STORAGE, KnownSymbols, prove_by_address
from matching.jump_tables import ENTRY, REFERENCES, dispatched_tables, is_code_table

# Names whose number differs from one compile to the next: MSVC, GCC/Clang, MWCC, section names.
_COMPILER_MADE = re.compile(r"\$|\.|@\d|_\$[ES]\d")
_WRITABLE_LITERAL = re.compile(r"\$SG\d")  # MSVC keeps string literals in .data
_NAMED_BY_CONTENT = re.compile(r"__real@|__xmm@|__vmx@|\?\?_C@")
_STATES_ADDRESS = re.compile(
    r"(?:0x|(?:lbl|fn|sub|FUN|DAT|jumptable|unk|loc|_\$[ES]|(?:pad|gap)_\d\d)_)"
    r"([0-9A-Fa-f]{8,16})(?:_\w+)?"
)
# What CodeWarrior calls a jump table, or how the loaders name an object that has no symbol.
_INIT = re.compile(r"(_\$[ES]|\$L)(\d+|_[0-9a-fA-F]{8})")
_UNNAMED = re.compile(r"@\d+|\.\w+\+0x[0-9a-f]+")
_LOCAL_INDEX = re.compile(r"#\d+$")  # added by the loaders to local symbols that share a name

# Kinds that write the same PC-relative field. The loaders give all of them the same addend: the
# distance from the symbol.
_SAME_KIND = {
    kind: normal
    for normal, kinds in {
        "RVA32": "IMAGE_REL_AMD64_ADDR32NB",
        "PCREL8": "R_386_PC8 R_X86_64_PC8",
        "PCREL16": "IMAGE_REL_I386_REL16 R_386_PC16 R_X86_64_PC16",
        "PCREL32": "IMAGE_REL_I386_REL32 IMAGE_REL_AMD64_REL32 IMAGE_REL_AMD64_REL32_1 "
        "IMAGE_REL_AMD64_REL32_2 IMAGE_REL_AMD64_REL32_3 IMAGE_REL_AMD64_REL32_4 "
        "IMAGE_REL_AMD64_REL32_5 R_386_PC32 R_386_PLT32 R_X86_64_PC32 R_X86_64_PLT32",
        "PPC_REL24": "IMAGE_REL_PPC_REL24 R_PPC_REL24",
        "PPC_REL14": "IMAGE_REL_PPC_REL14 R_PPC_REL14",
    }.items()
    for kind in kinds.split()
}


def normal_kind(kind: str) -> str:
    return _SAME_KIND.get(kind, kind)


def stated_address(name: str) -> int | None:
    """The address that a splitter's placeholder name gives, such as `lbl_80310B3C`."""
    match = _STATES_ADDRESS.fullmatch(name)
    return int(match[1], 16) if match else None


def is_named(name: str) -> bool:
    """Whether it is a name at all. Debug information leaves it empty of what it cannot name."""
    return bool(name and name.strip())


def is_compiler_made(name: str) -> bool:
    return bool(_COMPILER_MADE.match(name)) and stated_address(name) is None


def is_writable_literal(name: str) -> bool:
    """A string literal that MSVC put into writable data.

    Its other made-up names there, such as `_$S1`, are variables: equal content is no proof.
    """
    return bool(_WRITABLE_LITERAL.match(name))


def _may_be_literal(name: str) -> bool:
    named = is_writable_literal(name) or _NAMED_BY_CONTENT.match(name)
    return bool(named) or stated_address(name) is not None


def is_real_name(name: str) -> bool:
    return is_named(name) and not is_compiler_made(name) and stated_address(name) is None


def without_local_index(name: str) -> str:
    return _LOCAL_INDEX.sub("", name)


def _is_bare_section(name: str) -> bool:
    """A section's name alone, which does not say which of its objects is meant."""
    return name.startswith(".") and "+" not in name and not name.startswith(".L")


def _is_defaulted_destructor(target: RelocSite, compiled: RelocSite) -> bool:
    """Whether the linker turns the compiled reference into the target's.

    MSVC refers to a class's vector deleting destructor through a weak external, whose default is
    the scalar one. The linker takes that default unless some file defines the vector one.
    """
    name = compiled.target_name
    return (
        name.startswith(VECTOR_DELETE)
        and target.target_name == SCALAR_DELETE + name.removeprefix(VECTOR_DELETE)
        and compiled.weak_default == target.target_name
        and not target.has_vector_twin
    )


def label(site: RelocSite) -> str:
    return f"{site.target_name}{site.addend:+#x}" if site.addend else site.target_name


def _proven_extent(site: RelocSite, adapter: ArchAdapter) -> bool:
    body = site.target_const_bytes
    if not body or not 0 <= site.addend < len(body):
        return False
    if site.target_kind == "code" and adapter.name in ("x86_32", "x86_64"):
        # Older slices can lack the destination of an assembler-resolved branch.
        # Only an internal displacement proves itself from the body alone.
        covered = covered_bytes(adapter, site.target_relocs)
        for field in adapter.pcrel_fields(body, 0, site.target_relocs):
            if not 0 <= field.target < len(body) and not covered.issuperset(field.byte_range):
                return False
    return True


class RelocComparer:
    """Compares the relocations of one pair of slices.

    It remembers which names stood for each other, so that a name cannot stand for one variable at
    one place and for another variable at the next, nor two names for one variable.

    `functions` are the target and the compiled function. Without them no jump table in writable
    data is told from a variable. `known_symbols` say where the names of a target that is an object
    are in the linked file. Without them two different real names are never one place.
    """

    def __init__(
        self,
        target_adapter: ArchAdapter,
        compiled_adapter: ArchAdapter,
        functions: tuple[SliceRecord, SliceRecord] | None = None,
        known_symbols: KnownSymbols | None = None,
    ) -> None:
        self._target_adapter, self._compiled_adapter = target_adapter, compiled_adapter
        self._functions, self._known = functions, known_symbols or {}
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
                # Movement maps instruction starts. Keep the actual PPC byte within that word.
                at = place(start)
                if adapter.name in ("ppc_32_be", "ppc_64_be"):
                    at += site.offset - start
                rows[at][side].append(site)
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
        if (target.kind != compiled.kind and target.kind.startswith("IMAGE_REL_AMD64_REL32")
                and compiled.kind.startswith("IMAGE_REL_AMD64_REL32")):
            return "different AMD64 trailing immediate lengths"
        if normal_kind(target.kind) != normal_kind(compiled.kind):
            return f"kind is {compiled.kind}, target has {target.kind}"
        kinds = {target.target_kind, compiled.target_kind}
        wrong = f"refers to {label(compiled)}, target has {label(target)}"
        if "invalid" in kinds:
            return f"unproven: {wrong}"
        if target.kind == "R_MIPS_GPREL16":
            linked = [record for record in self._functions or () if record.linked]
            if not linked or any(r.gp_base is None or not 0 <= r.gp_base < 1 << 32 for r in linked):
                return "unproven MIPS global pointer"
        if _is_defaulted_destructor(target, compiled):
            if target.target_kind == "self":  # the slot of a vtable that leads to the function
                return None if target.addend == compiled.addend else wrong
            compiled = dataclasses.replace(compiled, target_name=target.target_name)
        if "outside" in kinds:
            return f"branch to no known symbol: {wrong}"
        if "self" in kinds:
            same = kinds == {"self"} and target.addend == compiled.addend
            return None if same else wrong

        wanted, actual = (STORAGE.get(site.target_kind) for site in (target, compiled))
        is_other = bool(wanted and actual and wanted != actual)
        # A linked image may fold equal frames and keep only one of their names.
        # Never let that name stand in for the body or any edge of the frame.
        if self._compiled_adapter.name in ("x86_32", "x86_64") and (exception_site(compiled) or exception_site(target)):
            linked = self._functions and self._functions[0].linked
            if not (target.target_kind == compiled.target_kind and target.addend == compiled.addend
                    and (linked or target.target_section == compiled.target_section)
                    and _proven_extent(target, self._target_adapter)
                    and _proven_extent(compiled, self._compiled_adapter)):
                return f"unproven exception contribution: {wrong}"
            return self._contents(target, compiled)

        if proof := self._by_address(target, compiled):
            # Not noted in `_stands_for_another`: the end of one variable is the start of the next,
            # and both names may come up again for themselves.
            return None if proof == PROVEN else f"{proof}: {wrong}"
        if is_other:
            return f"{actual}, target is in {wanted}: {wrong}"

        t_name = without_local_index(target.target_name)
        c_name = without_local_index(compiled.target_name)
        t_address, c_address = stated_address(t_name), stated_address(c_name)
        left, right = _INIT.fullmatch(t_name), _INIT.fullmatch(c_name)
        linked_address = t_address is not None and c_address is not None and not (left and right)
        # A cycle, depth cutoff or older slice supplies no extent for this addend.
        if (left or right) and not linked_address and "unexpanded" in kinds:
            return "unproven: " + wrong
        numbered_code = "code" in kinds and (left or right)
        linked_target = bool(self._functions and self._functions[0].linked and not self._functions[1].linked)
        if (left or right) and not linked_address and (
            numbered_code or any(n.startswith(("_$S", "_$E")) for n in (t_name, c_name))
        ):
            # Linked images fold `.text$yc`/`.text$yd` local `_$E*` atexit thunks into `.text`
            # under an address-only target name; prove exact masked thunk body & nested relocs.
            if linked_target and left is None and right is not None and right[1] == "_$E":
                if not (
                    t_address is not None and compiled.is_local
                    and target.target_kind == "code" and compiled.target_kind == "code"
                    and target.addend == 0 and compiled.addend == 0
                    and (compiled.target_section or "") in (".text", ".text$yc", ".text$yd")
                    and _proven_extent(target, self._target_adapter)
                    and _proven_extent(compiled, self._compiled_adapter)
                    and bool(target.target_const_bytes) and bool(compiled.target_const_bytes)
                ):
                    return "unproven: " + wrong
                proven = True
            else:
                # The loader expands local bodies and slots. Numbering alone proves
                # nothing, and equal writable variables are not initializer slots.
                if not (left and right and left[1] == right[1] and target.is_local and compiled.is_local
                        and target.target_section == compiled.target_section
                        and target.target_kind == compiled.target_kind and target.addend == compiled.addend
                        and _proven_extent(target, self._target_adapter)
                        and _proven_extent(compiled, self._compiled_adapter)
                        and (t_address is None or c_address is None or t_address == c_address)):
                    return "unproven: " + wrong
                slot = left[1] == "_$S"
                if slot and (target.target_kind not in ("const", "data") or target.target_section != ".CRT$XCU" or not target.target_relocs):
                    return "unproven: " + wrong
                if not slot and (target.target_kind != "code" or not (target.target_section or "").startswith(".text")):
                    return "unproven: " + wrong
                proven = True
        elif t_address is not None and c_address is not None:
            distance = t_address + target.addend - c_address - compiled.addend
            wide = max(t_address, c_address) > 0xFFFFFFFF
            if distance & (0xFFFFFFFFFFFFFFFF if wide else 0xFFFFFFFF):
                return wrong
            proven = True
        else:
            proven = t_name == c_name and is_real_name(c_name)
            if target.addend != compiled.addend:
                return wrong
        # An empty object says nothing, so it counts as having no content.
        content = target.target_const_bytes or None, compiled.target_const_bytes or None
        both = None not in content
        if not proven:
            if reason := self._unproven(target, compiled, t_name, c_name, both):
                return f"{reason}: {wrong}"
        if reason := self._stands_for_another(target, compiled):
            return f"{reason}: {wrong}"
        self._seen.add((target.target_name, compiled.target_name))
        return self._contents(target, compiled) if both else None

    def _contents(self, target: RelocSite, compiled: RelocSite) -> str | None:
        content = target.target_const_bytes, compiled.target_const_bytes
        if content[0] != content[1]:
            return f"constant differs: {_first_difference(*content)} in {label(compiled)}"
        for one, other, reason in self.compare(target.target_relocs, compiled.target_relocs):
            return f"in {label(compiled)} at +{(one or other).offset:#x}: {reason}"
        return None

    def _by_address(self, target: RelocSite, compiled: RelocSite) -> str | None:
        """What the known addresses say of two different real names: see `prove_by_address`."""
        names = [without_local_index(site.target_name) for site in (target, compiled)]
        if not self._known or names[0] == names[1] or not all(map(is_real_name, names)):
            return None
        entries = tuple(self._known.get(name, ()) for name in names)
        mask = 0xFFFFFFFFFFFFFFFF if "_64" in self._target_adapter.name else 0xFFFFFFFF
        found = prove_by_address(target, compiled, entries, mask=mask)
        # An index means that several symbols of the object share the name, whatever the list says.
        is_shared = names != [target.target_name, compiled.target_name]
        return None if found == PROVEN and is_shared else found

    def _unproven(
        self,
        target: RelocSite,
        compiled: RelocSite,
        t_name: str,
        c_name: str,
        both: bool,
    ) -> str | None:
        """Names alone did not settle it: why the content does not settle it either."""
        by_content = bool(_NAMED_BY_CONTENT.match(c_name))
        if t_name != c_name and is_real_name(t_name) and is_real_name(c_name):
            if not (by_content and _NAMED_BY_CONTENT.match(t_name) and both):
                return "wrong symbol"
        kinds = {target.target_kind, compiled.target_kind}
        if "unexpanded" in kinds:
            # Its content was compared where the same pair of names came up first.
            seen = (target.target_name, compiled.target_name) in self._seen
            bare = _is_bare_section(c_name) or _is_bare_section(t_name)
            return None if seen and not bare else "unproven"
        if both and self._is_own_jump_table(target, compiled, t_name, c_name):
            return None  # whether its section is writable makes no difference
        if "unclassified" in kinds:
            return "unproven, as the target's section may be writable or not"
        if both:
            # Two variables may start with equal content, so for writable data that is proof only
            # where both objects are literals. A target known by its address may be one.
            literals = _may_be_literal(t_name) and (by_content or is_writable_literal(c_name))
            writable = "data" in kinds and not literals
            return "unproven" if writable else None
        return "unproven"

    @cached_property
    def _dispatched(self) -> frozenset[str]:
        return dispatched_tables(self._functions[1]) if self._functions else frozenset()

    def _is_own_jump_table(
        self, target: RelocSite, compiled: RelocSite, t_name: str, c_name: str
    ) -> bool:
        """Whether both sites refer to the start of a jump table of the function itself. Its entries
        are for the caller to compare. A target's real name is that of a variable."""
        address = stated_address(t_name)
        if address is None and not _UNNAMED.fullmatch(t_name) or (address or 0) % ENTRY:
            return False
        return (
            bool(_UNNAMED.fullmatch(c_name))
            and target.addend == compiled.addend == 0
            and compiled.kind in REFERENCES
            and compiled.target_name in self._dispatched
            and is_code_table(target, self._functions[0].size)
            and is_code_table(compiled, self._functions[1].size)
        )

    def _stands_for_another(self, target: RelocSite, compiled: RelocSite) -> str | None:
        t_name, c_name = target.target_name, compiled.target_name
        if _is_bare_section(c_name) or _is_bare_section(t_name):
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
