"""Projects laid out by splat: N64, PlayStation 1, 2 and Portable, Saturn, GBA and DS.

splat's own files say everything: the segments, the names of addresses and the hash of the binary.
The comparison of single functions in such projects is asm-differ's, whose command is made here.
"""
from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path

from core.schema import PROJECT_SCHEMA, BinarySpec, BuildSpec, ProjectConfig
from modes.mode_a_lint import LintPolicy
from projects.base import (
    AdapterError,
    AdapterUnit,
    Folder,
    GateCheck,
    LinkGateResult,
    StyleCard,
    read_hash_lists,
    read_input,
    sha1_of,
    workspace_path,
)
from projects.splat_yaml import Yaml, parse_yaml

# platform -> (format, architecture)
PLATFORMS = {
    "n64": ("z64", "mips_32_be"), "psx": ("psx_exe", "mips_32_le"), "ps2": ("elf", "mips_r5900"),
    "psp": ("elf", "mips_allegrex"), "saturn": ("bin", "sh2"), "gba": ("gba", "arm_v4t"),
    "nds": ("nds", "arm_v5te"),
}  # fmt: skip
_SOURCES = {"c": ".c", "cpp": ".cpp"}
_ASSEMBLY = {"hasm": ".s", "asm": ".s"}
_UNDECOMPILED = re.compile(r"INCLUDE_ASM\s*\(|#pragma\s+GLOBAL_ASM")
_SYMBOL = re.compile(r"^\s*([A-Za-z_.$][\w.$@]*)\s*=\s*(0x[0-9A-Fa-f]+)\s*;[ \t]*(?://[ \t]*(.*))?$", re.MULTILINE)
_ATTRIBUTE = re.compile(r"(\w+):(\S+)")
_COMMON = ("s8/u8, s16/u16, s32/u32, f32/f64 as the project's headers have them.",)
_STYLE = StyleCard((
    *_COMMON,
    "No INCLUDE_ASM or GLOBAL_ASM left in a finished function.",
    "Struct members by name, no casts of addresses to pointers.",
    "Early compilers: declarations at the top of a block, in the order of the stack.",
    "No `// ` comments with addresses in names; symbol_addrs.txt holds the addresses.",
))  # fmt: skip


@dataclass(frozen=True)
class SplatSymbol:
    name: str
    va: int
    attributes: dict[str, str] = field(default_factory=dict)

    @property
    def is_function(self) -> bool:
        return self.attributes.get("type") == "func"


@dataclass(frozen=True)
class Segment:
    """One subsegment, or a segment without any. `name` is a source's path without its ending."""

    parent: str
    start: int
    kind: str
    name: str


@dataclass(frozen=True)
class SplatConfig:
    """One yaml file of the project."""

    path: Path
    root: Path
    platform: str
    options: dict[str, Yaml]
    sha1: str | None
    segments: tuple[Segment, ...]
    unique_id: str = ""

    @property
    def build_id(self) -> str:
        return self.unique_id or re.sub(r"\W+", "_", self.path.stem)

    @property
    def base(self) -> Path:
        """The folder that the paths in the options start from."""
        return (self.path.parent / str(self.options.get("base_path") or ".")).resolve()

    def folder(self, option: str, default: str) -> Path:
        return self.base / str(self.options.get(option) or default)

    @property
    def target(self) -> Path:
        return self.folder("target_path", "")

    def source_of(self, segment: Segment) -> Path | None:
        if ending := _SOURCES.get(segment.kind):
            return self.folder("src_path", "src") / f"{segment.name}{ending}"
        if ending := _ASSEMBLY.get(segment.kind):
            in_source = segment.kind == "hasm" and self.options.get("hasm_in_src_path")
            folder = self.folder("src_path", "src") if in_source else self.folder("asm_path", "asm")
            return folder / f"{segment.name}{ending}"
        return None

    def symbol_files(self) -> list[Path]:
        listed = self.options.get("symbol_addrs_path") or "symbol_addrs.txt"
        names = listed if isinstance(listed, list) else [listed]
        return [path for name in names if (path := self.base / str(name)).is_file()]


def _segments(rows: Yaml) -> Iterator[Segment]:
    """splat's segments. A bare address only ends the one before it."""
    for row in rows if isinstance(rows, list) else []:
        start, kind, name, inner = _fields(row)
        if kind is None:
            continue
        if isinstance(inner, list):
            for part in inner:
                at, what, title, _ = _fields(part)
                if what is not None:
                    yield Segment(name, at, what, title)
        else:
            yield Segment("", start, kind, name)


def _fields(row: Yaml) -> tuple[int, str | None, str, Yaml]:
    if isinstance(row, dict):
        start, kind, name = row.get("start"), row.get("type"), row.get("name")
        inner = row.get("subsegments")
    elif isinstance(row, list):
        start, kind, name = (*row, None, None, None)[:3]
        inner = None
    else:
        raise AdapterError(f"no segment: {row!r}")
    start = start if isinstance(start, int) else 0  # `auto` and the like
    return start, None if kind is None else str(kind), f"{start:X}" if name is None else str(name), inner


def read_config(root: Path, path: Path) -> SplatConfig:
    return _config_as_of(root, path, path.stat().st_mtime_ns)


@lru_cache(maxsize=1024)
def _config_as_of(root: Path, path: Path, _changed_ns: int) -> SplatConfig:
    """A project may have hundreds of these files, and each question to the adapter needs them all."""
    table = parse_yaml(read_input(path))
    options = table.get("options") if isinstance(table, dict) else None
    if not isinstance(options, dict):
        raise AdapterError(f"{path.name} has no options")
    platform = str(options.get("platform"))
    if platform not in PLATFORMS:
        raise AdapterError(f"{path.name}: platform {platform!r} is not one of {', '.join(PLATFORMS)}")
    digest = table.get("sha1")
    return SplatConfig(
        path, root, platform, options, str(digest).lower() if digest else None,
        tuple(_segments(table.get("segments"))),
    )  # fmt: skip


def splat_configs(root: Path) -> list[SplatConfig]:
    """Every splat file at the top of the project or one folder below."""
    found = []
    for path in sorted({*root.glob("*.yaml"), *root.glob("*/*.yaml")}):
        if re.search(r"^segments:", read_input(path), re.MULTILINE):
            found.append(read_config(root, path))
    if not found:
        raise AdapterError(f"no splat file with segments in {root}")
    # Reserve the original stems first, including those that look like a nested path.
    reserved = {c.build_id for c in found}
    used, configs = set(), {}
    for config in sorted(found, key=lambda c: c.path.parent != root):
        name = config.build_id
        if name in used:
            path = config.path.relative_to(root).with_suffix("").as_posix()
            name = stem = re.sub(r"\W+", "_", path)
            suffix = 2
            while name in used or name in reserved:
                name = f"{stem}_{suffix}"
                suffix += 1
        used.add(name)
        configs[config.path] = replace(config, unique_id=name)
    return [configs[c.path] for c in found]


def read_symbol_addrs(text: str) -> list[SplatSymbol]:
    return [
        SplatSymbol(name, int(va, 16), dict(_ATTRIBUTE.findall(notes or "")))
        for name, va, notes in _SYMBOL.findall(text)
    ]


def _below(root: Path, path: Path) -> str:
    """The path from the project's root. One that leads out of it is an error, not a source."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        raise AdapterError(f"{path} is outside the project") from None


class SplatAdapter:
    adapter_id = "generic_splat"

    def discover_project(self, workspace: Folder) -> ProjectConfig:
        root = workspace_path(workspace)
        builds: dict[str, BuildSpec] = {}
        for config in splat_configs(root):
            name = config.build_id
            form, arch = PLATFORMS[config.platform]
            binary = BinarySpec(config.target.name, str(config.target), config.sha1)
            hints = config.symbol_files()
            builds[name] = BuildSpec(
                name, "target", form, arch, (binary,), symbols_hint=str(hints[-1]) if hints else None
            )  # fmt: skip
        return ProjectConfig(PROJECT_SCHEMA, root.name, self.adapter_id, next(iter(builds)), tuple(builds.values()))

    def symbols(self, workspace: Folder) -> dict[str, list[SplatSymbol]]:
        """{yaml file: its named addresses}"""
        root = workspace_path(workspace)
        return {
            config.path.relative_to(root).as_posix(): [
                symbol for path in config.symbol_files() for symbol in read_symbol_addrs(read_input(path))
            ]
            for config in splat_configs(root)
        }

    def list_units(self, workspace: Folder) -> list[AdapterUnit]:
        """`matching` is said of a source that is there and has no assembly pulled into it."""
        root = workspace_path(workspace)
        units: dict[str, AdapterUnit] = {}
        builds: dict[str, list[str]] = {}
        for config in splat_configs(root):
            for segment in config.segments:
                path = config.source_of(segment)
                if path is None or segment.kind not in _SOURCES:
                    continue
                source = _below(root, path)
                builds.setdefault(source, []).append(config.build_id)
                if source not in units:
                    done = path.is_file() and not _UNDECOMPILED.search(read_input(path))
                    units[source] = AdapterUnit(segment.name, source, segment.parent, done)
        return [
            AdapterUnit(u.name, u.source, u.module, u.matching, tuple(dict.fromkeys(builds[source])))
            for source, u in units.items()
        ]

    def authorized_files(self, workspace: Folder) -> set[str]:
        root = workspace_path(workspace)
        paths = (c.source_of(segment) for c in splat_configs(root) for segment in c.segments)
        return {_below(root, path) for path in paths if path is not None}

    def lint_policy(self) -> LintPolicy:
        return LintPolicy()

    def style_card(self) -> str:
        return _STYLE.render()

    def check_sha1(self, workspace: Folder) -> dict[str, bool]:
        """The binaries that the yaml files and the project's hash lists name. A missing one is not
        the right one."""
        root = workspace_path(workspace)
        wanted = {_below(root, c.target): c.sha1 for c in splat_configs(root) if c.sha1}
        wanted |= read_hash_lists(root)
        return {name: sha1_of(root / name) == digest for name, digest in wanted.items()}

    def run_link_gate(
        self, workspace: Folder, *, relink: Callable[[Path], dict[str, bool]] | None = None
    ) -> LinkGateResult:
        root = workspace_path(workspace)
        if relink is not None:
            return LinkGateResult(self.adapter_id, relink(root), relinked=True)
        verdicts = self.check_sha1(root)
        absent = sum(not (root / name).is_file() for name in verdicts)
        check = GateCheck("binaries present", absent == 0, f"{absent} of {len(verdicts)} are not here")
        return LinkGateResult(self.adapter_id, verdicts, (check,), detail="nothing was linked for this gate")

    def preflight_mode_caps(self, workspace: Folder) -> dict[str, tuple[str, str]]:
        """splat's files name no compiler build, so nothing can be said before a fingerprint."""
        workspace_path(workspace)
        return {}

    def asm_differ_command(self, workspace: Folder, symbol: str) -> list[str] | None:
        """How to run the project's own asm-differ on a function, or None if it has none."""
        root = workspace_path(workspace)
        for place in ("diff.py", "tools/asm-differ/diff.py", "tools/diff.py"):
            if (root / place).is_file() and (root / "diff_settings.py").is_file():
                return [sys.executable, "-B", str(root / place), "--format", "plain", "-o", symbol]
        return None
