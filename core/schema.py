"""Typed records for project.json and matching state.

`core.codec` does the strict decoding; the records here add the rules of each format.
"""
from __future__ import annotations

import os
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from core.cleanroom import (
    CleanRoomViolation as CleanRoomViolation,
    assert_clean_room_input,
    assert_clean_room_path,
    flag_paths,
    is_remote,
    refuse_forbidden_names,
)
from core.codec import (
    Record,
    SchemaError as SchemaError,
    decode_b64,
    load_json_file,
    require,
)

PROJECT_SCHEMA = "decompile-pipeline-project/1"

Mode = Literal["mode_a", "mode_b", "mode_c"]

_IDENTIFIER = re.compile(r"[a-z0-9_]+")
_SHA1 = re.compile(r"[0-9a-f]{40}")
# Dummy declarations of the tie-break solver begin with it.
PAD_NAME = "_dp_tiebreak_pad_"
_HEX = re.compile(r"0x[0-9A-Fa-f]+")
_FILE_NAME = re.compile(r"[^\\/:]*[^\\/:. ]")  # no folder, drive or stream; not `.` or `..`


# --- project.json -----------------------------------------------------------------------------


@dataclass(frozen=True)
class PchSpec(Record):
    header: str
    pch_name: str

    def __post_init__(self) -> None:
        require(bool(self.header), "pch header is empty")
        require(
            bool(_FILE_NAME.fullmatch(self.pch_name)),
            f"pch_name {self.pch_name!r} must be a plain file name",
        )


@dataclass(frozen=True)
class BinarySpec(Record):
    name: str
    path: str
    sha1: str | None = None
    symbols_path: str | None = None
    splits_path: str | None = None
    pef_member: bool = False  # embedded fragment, identified by its SHA-1
    base_va: int | str | None = None
    gaps: tuple[str, ...] = ()

    @staticmethod
    def _address(value: str) -> int:
        try:
            return int(value, 0)
        except ValueError:
            raise SchemaError(f"invalid base_va: {value!r}") from None

    @classmethod
    def from_json(cls, data, where=None):
        # Record decodes optional unions using their first concrete type.
        if isinstance(data, dict) and isinstance(data.get("base_va"), str):
            data = {**data, "base_va": cls._address(data["base_va"])}
        return super().from_json(data, where)

    def __post_init__(self) -> None:
        if self.base_va is not None:
            base = self._address(self.base_va) if isinstance(self.base_va, str) else self.base_va
            require(type(base) is int and 0 <= base < 2**32 and base % 2 == 0,
                    f"invalid aligned base_va: {self.base_va!r}")
        for gap in self.gaps:
            require(isinstance(gap, str) and re.fullmatch(r"(?:0[xX])?[\da-fA-F]+-(?:0[xX])?[\da-fA-F]+", gap),
                    f"invalid gap: {gap!r}")
        require(bool(self.name and self.path), "binary needs a name and a path")
        require(
            self.sha1 is None or bool(_SHA1.fullmatch(self.sha1)),
            f"sha1 of {self.name} must be 40 lowercase hex digits",
        )


@dataclass(frozen=True)
class BuildSpec(Record):
    id: str
    role: Literal["target", "reference"]
    format: str
    arch: str
    binaries: tuple[BinarySpec, ...]
    default_compiler: str | None = None
    unit_compiler_overrides: dict[str, str] = field(default_factory=dict)
    base_cflags: tuple[str, ...] = ()
    pch: PchSpec | None = None
    symbols_hint: str | None = None
    function_inputs: dict[str, str] | None = None

    def __post_init__(self) -> None:
        require(bool(self.id), "build id is empty")
        require(bool(self.binaries), f"build {self.id} lists no binaries")
        for binary in self.binaries:
            if binary.base_va is not None or binary.gaps:
                require(self.format == "flat" and not binary.pef_member, "memory layout requires a flat binary")
        for name in ("format", "arch"):
            value = getattr(self, name)
            require(bool(_IDENTIFIER.fullmatch(value)), f"build {self.id}: bad {name} {value!r}")


def matching_prefix(prefixes: Iterable[str], *names: str) -> str | None:
    """The one of `prefixes` that one of `names`, a unit's or its library's, begins with. Neither
    case nor the kind of slash counts, and `zlib` itself is in `zlib/`."""
    texts = [name.replace("\\", "/").casefold() for name in names]
    for prefix in prefixes:
        start = prefix.replace("\\", "/").casefold()
        if any(text.startswith(start) or f"{text}/" == start for text in texts):
            return prefix
    return None


@dataclass(frozen=True)
class ProjectConfig(Record):
    schema: str
    name: str
    adapter: str
    primary_build: str
    builds: tuple[BuildSpec, ...]
    default_mode: Mode = "mode_a"
    sdk_libraries: tuple[str, ...] = ()
    symbol_priors: tuple[str, ...] = ()
    header_roots: tuple[str, ...] = ()  # folders of the project's own headers, frozen each wave
    ignored_unit_prefixes: tuple[str, ...] = ()  # units of libraries that nobody has to match
    cleanroom_eval_only: bool = False

    def __post_init__(self) -> None:
        require(self.schema == PROJECT_SCHEMA, f"schema must be {PROJECT_SCHEMA!r}")
        require(bool(self.name), "project name is empty")
        require(bool(_IDENTIFIER.fullmatch(self.adapter)), f"bad adapter {self.adapter!r}")
        roles = {build.id: build.role for build in self.builds}
        require(len(roles) == len(self.builds), "build ids must be unique")
        require(
            roles.get(self.primary_build) == "target",
            f"primary_build {self.primary_build!r} must name a build with role 'target'",
        )
        for prefix in self.ignored_unit_prefixes:  # an empty one would ignore every unit
            require(bool(prefix.strip(" ./\\")), f"ignored_unit_prefixes: bad prefix {prefix!r}")

    def ignored_prefix(self, unit: str) -> str | None:
        return matching_prefix(self.ignored_unit_prefixes, unit)

    def local_inputs(self) -> list[str]:
        """Every local file or folder the project names, including paths inside compiler flags."""
        paths = [*self.sdk_libraries, *self.header_roots]
        paths += [prior for prior in self.symbol_priors if not is_remote(prior)]
        for build in self.builds:
            for binary in build.binaries:
                paths.extend(p for p in (binary.path, binary.symbols_path, binary.splits_path) if p)
            paths.extend((build.function_inputs or {}).values())
            paths += flag_paths(build.base_cflags)
            if build.pch:
                paths += [build.pch.header, build.pch.pch_name]
            if build.symbols_hint:
                paths.append(build.symbols_hint)
        return paths


def project_path(value: str | os.PathLike[str]) -> Path:
    """Resolve a project file or its containing workspace before deriving any input roots."""
    path = assert_clean_room_path(value)
    if path.is_dir():
        path = assert_clean_room_path(path / "project.json")
        require(path.is_file(), f"no project.json in workspace {path.parent}")
    return path


def load_project(project_json: str | os.PathLike[str]) -> ProjectConfig:
    """Read a workspace's project.json, refusing any input that reaches a clean-room repository.

    A remote prior is checked by name only: its host must check for markers when it is read.
    """
    path = project_path(project_json)
    project = ProjectConfig.from_json(load_json_file(path))
    for prior in filter(is_remote, project.symbol_priors):
        refuse_forbidden_names(prior)
    for local_input in dict.fromkeys(project.local_inputs()):
        assert_clean_room_input(path.parent, local_input)
    return project


# --- matching state ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RelocSite(Record):
    """One relocated field. `target_relocs` are those inside the target's constant bytes, such as
    the entries of a jump table, with offsets from the start of those bytes.

    `weak_default` is what the linker takes for an undefined weak external that nothing defines.
    `has_vector_twin` marks a scalar deleting destructor whose own file, or linked image, holds a
    separate vector deleting destructor of the same class.
    `is_local` marks data whose named symbol belongs to its own file, such as a C++ `const` at
    namespace scope: every file that reads it has a copy, at an address of its own.
    """

    offset: int
    kind: str
    target_kind: str
    target_name: str
    addend: int = 0
    target_const_bytes_b64: str | None = None
    target_relocs: tuple[RelocSite, ...] = ()
    weak_default: str | None = None
    has_vector_twin: bool = False
    is_local: bool = False
    target_section: str | None = None
    symbol_va: int | None = None  # linked symbol base for rechecking decoded addresses
    target_thumb: bool | None = None  # STT_FUNC mode at an ARM/Thumb branch destination

    def __post_init__(self) -> None:
        require(self.offset >= 0, "relocation offset is negative")
        content = self.target_const_bytes
        for reloc in self.target_relocs:
            require(
                content is not None and reloc.offset < len(content),
                f"nested relocation at {reloc.offset} is outside the constant bytes",
            )

    @property
    def target_const_bytes(self) -> bytes | None:
        if self.target_const_bytes_b64 is None:
            return None
        return decode_b64(self.target_const_bytes_b64, "target_const_bytes_b64")


@dataclass(frozen=True)
class SliceRecord(Record):
    """One function. `linked` means that `va` is its address in a linked image. `alignment_nops`
    counts the bytes at the end that only align the next section; a COMDAT's slice keeps them."""

    build_id: str
    binary_id: str
    arch: str
    symbol_id: str
    va: int
    size: int
    section: str
    raw_bytes_b64: str
    relocs: tuple[RelocSite, ...] = ()
    frame_bytes: int = 0
    saved_regs: tuple[str, ...] = ()
    compiler_fingerprint: str | None = None
    linked: bool = False
    alignment_nops: int = 0
    executable: bool = True  # older function records have no section flags
    gp_base: int | None = None  # explicit linked MIPS global pointer, absent without proof
    section_alignment: int = 1  # object section placement, not necessarily the function's alignment

    def __post_init__(self) -> None:
        require(bool(_IDENTIFIER.fullmatch(self.arch)), f"bad arch {self.arch!r}")
        require(self.size > 0, "size must be > 0")
        require(self.va >= 0 and self.frame_bytes >= 0, "va and frame_bytes must be >= 0")
        require(0 <= self.alignment_nops < self.size, "alignment_nops must be within the size")
        actual = len(self.raw_bytes)
        require(actual == self.size, f"size is {self.size} but raw_bytes_b64 holds {actual}")
        for reloc in self.relocs:
            require(reloc.offset < self.size, f"relocation at {reloc.offset} is past the end")

    @property
    def raw_bytes(self) -> bytes:
        return decode_b64(self.raw_bytes_b64, "raw_bytes_b64")


@dataclass(frozen=True)
class FastVerifyResult(Record):
    build_id: str
    symbol_id: str
    exact_bytes: bool
    exact_relocs: bool
    verified: bool
    match_ratio: float
    compiled_size: int
    target_size: int
    frame_delta: int = 0
    saved_reg_diff: tuple[str, ...] = ()
    reloc_mismatches: tuple[str, ...] = ()
    diff_shapes: tuple[str, ...] = ()
    elapsed_ms: float = 0.0

    def __post_init__(self) -> None:
        require(0.0 <= self.match_ratio <= 1.0, "match_ratio must be within 0..1")
        require(self.compiled_size >= 0 and self.target_size >= 0, "sizes must be >= 0")
        exact = (
            self.exact_bytes
            and self.exact_relocs
            and self.match_ratio == 1.0
            and self.compiled_size == self.target_size > 0
            and self.frame_delta == 0
            and not self.saved_reg_diff
            and not self.reloc_mismatches
            and not self.diff_shapes
        )
        require(exact or not self.verified, "verified is true but the result is not an exact match")


@dataclass(frozen=True)
class ChangeEvidence(Record):
    build_id: str
    va: str
    insn: str | None = None
    mac_sym: str | None = None

    def __post_init__(self) -> None:
        require(bool(_HEX.fullmatch(self.va)), f"evidence va {self.va!r} is not 0x-hex")


@dataclass(frozen=True)
class HeaderChangeRequest(Record):
    request_id: str
    unit: str
    function: str
    kind: Literal["add_struct_field", "fix_vtable_slot", "decl_count_window"]
    target_type: str
    proposed_c_decl: str
    evidence: tuple[ChangeEvidence, ...]
    byte_offset: str | None = None
    # Dummy declarations that show how many are missing. They are for a person to replace by the
    # real ones, and never for a header.
    synthetic_pad: bool = False

    def __post_init__(self) -> None:
        require(bool(self.evidence), "a header change needs evidence")
        is_padding = PAD_NAME in self.proposed_c_decl
        require(self.synthetic_pad or not is_padding, "dummy padding must say synthetic_pad")
        if self.byte_offset is None:
            require(self.kind == "decl_count_window", f"{self.kind} needs a byte_offset")
        else:
            require(bool(_HEX.fullmatch(self.byte_offset)), "byte_offset is not 0x-hex")


@dataclass(frozen=True)
class ProvenanceRecord(Record):
    """Where a recovered name came from; `stream` follows the five-stream precedence."""

    build_id: str
    symbol_id: str
    name: str
    stream: Literal[
        "debug_info", "embedded_metadata", "sdk_library", "cross_build", "cross_game"
    ]
    source: str
    confidence: float
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        require(bool(self.name and self.source), "provenance needs a name and a source")
        require(0.0 <= self.confidence <= 1.0, "confidence must be within 0..1")
