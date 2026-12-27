"""The `manifest.json` of an SH-2 game's workspace: where its image is, which compiler made it, and
which source file belongs at which addresses. All paths in it start at the manifest's folder."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from compilers.catalogue import CATALOGUE
from compilers.sh2_drivers import FAMILIES, dreamcast_profile, find_compiler, full_flags, staged
from compilers.sh2_matrix import Anchor
from core.cleanroom import assert_clean_room_path
from formats import BinaryImage, FormatError, ObjectUnit, load_flat_image
from formats.flat_image import parse_range
from matching.multi_ver import CompileError, CompilerUnavailable
from matching.sh_standin import StandinError, verify_with_standins
from matching.sh_verify import ShFunction, ShReport, ShTu, verify_sh_tu
from projects.sh2_lint import (
    INTRINSICS_HEADER,
    LintFinding,
    Workspace,
    lint_externals,
    lint_object,
    lint_sources,
    read_folder,
    read_workspace,
)

_SECTIONS = ("rodata", "data", "bss")  # each with `_va`, and `_size` or `_end`
_SECTION_KEYS = {f"{name}_{what}" for name in _SECTIONS for what in ("va", "size", "end")}
_IMAGE_KEYS = {"image", "base_va", "gaps", "segments", "image_sha256", "arch"}
_KEYS = _IMAGE_KEYS | {"schema_version", "compiler", "symbols", "include", "src", "pinned_headers",
                       "units"}  # fmt: skip
_UNIT_KEYS = {"source", "va_start", "va_end", "functions", "places", "fill", "compiled",
              *_SECTION_KEYS}  # fmt: skip
_HEX = re.compile(r"(?:0x)?[0-9A-Fa-f]{1,8}")


class ManifestError(ValueError):
    """The manifest, or a file that it names, cannot be used."""


@dataclass(frozen=True)
class Unit:
    source: str
    tu: ShTu
    compiled: tuple[str, ...]  # the functions that the source has; the others get stand-ins


@dataclass(frozen=True)
class Manifest:
    image: BinaryImage
    compiler_id: str
    flags: tuple[str, ...]
    symbols: Mapping[str, int]
    headers: Mapping[str, bytes]
    sources: Mapping[str, bytes]
    pins: Mapping[str, str]
    units: tuple[Unit, ...]


@dataclass(frozen=True)
class UnitResult:
    source: str
    report: ShReport | None = None
    error: str = ""
    findings: tuple[LintFinding, ...] = field(default=())

    @property
    def status(self) -> str:
        if self.error or self.report is None or not self.report.verified or self.findings:
            return "MISMATCH"
        return "MATCH" if self.report.is_whole_file else "PARTIAL"


def address(value: Any, what: str) -> int:
    """A number, or hexadecimal text as in the lists of functions."""
    if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 1 << 32:
        return value
    if isinstance(value, str) and _HEX.fullmatch(value):
        return int(value, 16)
    raise ManifestError(f"{what} is no address: {value!r}")


def read_document(path: Path) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(found := dict(pairs)) != len(pairs):
            raise ManifestError(f"{path}: a name is given twice")
        return found

    try:
        text = assert_clean_room_path(path).read_text("utf-8-sig")
        return json.loads(text, object_pairs_hook=unique)
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise ManifestError(f"{path}: {error}") from error


def _object(value: Any, keys: set[str] | None, what: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError(f"{what} is no JSON object")
    if keys is not None and (unknown := sorted(set(value) - keys)):
        raise ManifestError(f"{what} has the unknown key {', '.join(unknown)}")
    return value


def _names(value: Any, what: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ManifestError(f"{what} is no list of texts")
    return tuple(value)


def _need(row: Mapping[str, Any], key: str, what: str) -> Any:
    if key not in row:
        raise ManifestError(f"{what} lacks {key!r}")
    return row[key]


def read_symbols(value: Any, root: Path) -> dict[str, int]:
    """Names and their addresses, or the path of a file with them. An entry may be an address or an
    object with one as `va`."""
    return _symbols_and_sizes(value, root)[0]


def _symbols_and_sizes(value: Any, root: Path) -> tuple[dict[str, int], dict[str, int]]:
    """The same, and the `size` of each symbol whose entry has one."""
    if isinstance(value, str):
        value = read_document(root / value)
    if isinstance(value, dict) and isinstance(value.get("symbols"), dict):
        value = value["symbols"]
    if not isinstance(value, dict):
        raise ManifestError("the symbols are no JSON object of names and addresses")
    found, sizes = {}, {}
    for name, entry in value.items():
        if isinstance(entry, dict) and entry.get("size") is not None:
            sizes[name] = address(entry["size"], f"the size of {name}")
        va = _need(entry, "va", f"symbol {name}") if isinstance(entry, dict) else entry
        found[name] = address(va, f"symbol {name}")
    return found, sizes


def load_image(row: Mapping[str, Any], root: Path) -> BinaryImage:
    """`gaps` are the ranges that the image only fills, or `segments` those that it really has."""
    path, base = root / str(_need(row, "image", "the manifest")), address(row.get("base_va"), "base_va")
    gaps = [parse_range(text) for text in _names(row.get("gaps", []), "gaps")]
    if segments := sorted(parse_range(text) for text in _names(row.get("segments", []), "segments")):
        if gaps:
            raise ManifestError("the manifest has gaps and segments; one is enough")
        at, end = base, base + assert_clean_room_path(path).stat().st_size
        for first, stop in [*segments, (end, end)]:
            if not at <= first <= stop <= end:
                raise ManifestError(f"segment {first:#x}-{stop:#x} overlaps or leaves the image")
            gaps += [(at, first)] if first > at else []
            at = stop
    image = load_flat_image(path, base, tuple(gaps), row.get("arch", "sh2_be"))
    if wanted := row.get("image_sha256"):
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != str(wanted).lower():
            raise ManifestError(f"{path.name} has the SHA-256 {actual}, not {wanted}")
    return image


def _sections(row: Mapping[str, Any], source: str) -> tuple[dict[str, int], dict[str, int]]:
    """The address and the size of each section, which must both be given: a section that came out
    too short would pass otherwise, since what it has may be right."""
    places, sizes = {}, {}
    for name in _SECTIONS:
        va, size, end = (row.get(f"{name}_{what}") for what in ("va", "size", "end"))
        if va is None:
            if end is not None or size is not None and name != "bss":
                raise ManifestError(f"{source} has a size for .{name}, but no {name}_va")
            if size is not None:
                sizes[f".{name}"] = address(size, f"{name}_size")
            continue
        places[f".{name}"] = address(va, f"{name}_va")
        if (size is None) == (end is None):
            raise ManifestError(f"{source}: {name}_va needs either {name}_size or {name}_end")
        found = address(size, f"{name}_size") if end is None else address(end, f"{name}_end")
        sizes[f".{name}"] = found - (0 if end is None else places[f".{name}"])
    for name, entry in _object(row.get("places", {}), None, f"`places` of {source}").items():
        entry = _object(entry, {"va", "size"}, f"section {name} of {source}")
        if name in places or name in {f".{known}" for known in _SECTIONS}:
            raise ManifestError(f"{source}: {name} belongs into {name.strip('.')}_va, not into `places`")
        places[name] = address(_need(entry, "va", f"section {name}"), name)
        sizes[name] = address(_need(entry, "size", f"section {name}"), f"the size of {name}")
    if wrong := sorted(name for name, size in sizes.items() if size < 0):
        raise ManifestError(f"{source}: {', '.join(wrong)} ends before it starts")
    return places, sizes


def _unit(row: Any, sources: Mapping[str, bytes], src: str, symbol_sizes: Mapping[str, int]) -> Unit:
    row = _object(row, _UNIT_KEYS, "a unit")
    source = str(_need(row, "source", "a unit"))
    name = source.removeprefix(f"{src}/")
    if name not in sources:
        raise ManifestError(f"{source} is not among the sources in {src}")
    functions = []
    for entry in _need(row, "functions", source):
        entry = _object(entry, {"name", "va", "size"}, f"a function of {source}")
        size = address(entry.get("size", 0), "size")
        name_ = str(_need(entry, "name", source))
        functions.append(ShFunction(name_, address(entry.get("va"), f"va of {name_}"), size))
    places, sizes = _sections(row, source)
    tu = ShTu(
        address(row.get("va_start"), "va_start"), address(row.get("va_end"), "va_end"),
        tuple(functions), places, sizes.pop(".bss", None),
        address(row["fill"], "fill") if "fill" in row else None,
        rodata_size=sizes.pop(".rodata", None), data_size=sizes.pop(".data", None), sizes=sizes,
        symbol_sizes=symbol_sizes,
    )  # fmt: skip
    every = tuple(function.name for function in functions)
    compiled = _names(row.get("compiled", list(every)), "compiled")
    if not compiled or set(compiled) - set(every):
        raise ManifestError(f"{source}: `compiled` must name some of its functions")
    return Unit(name, tu, compiled)


def _compiler_flags(compiler: Mapping[str, Any]) -> tuple[str, ...]:
    """The flags, if the compiler is known, checked as it will be when it runs."""
    flags = _names(compiler.get("flags", []), "the compiler's flags")
    spec = CATALOGUE.get(str(compiler.get("id")))
    if spec and spec.family in FAMILIES:
        try:
            full_flags(spec.family, (), fixed=flags)
        except ValueError as error:
            raise ManifestError(f"the compiler's flags: {error}") from error
    return flags


def load_manifest(path: str | Path) -> Manifest:
    path = Path(path)
    root, row = path.parent, _object(read_document(path), _KEYS, path.name)
    if row.get("schema_version", 1) != 1:
        raise ManifestError(f"schema_version {row['schema_version']} is not supported")
    compiler = _object(_need(row, "compiler", path.name), {"id", "flags"}, "the compiler")
    src = str(row.get("src", "src")).strip("/")
    headers = read_folder(root / row.get("include", "include"), ".h")
    sources = read_folder(root / src, ".c")
    units = _need(row, "units", path.name)
    if not isinstance(units, list) or not units:
        raise ManifestError("the manifest lists no units")
    symbols, sizes = _symbols_and_sizes(row.get("symbols", {}), root)
    try:
        found = tuple(_unit(unit, sources, src, sizes) for unit in units)
    except (TypeError, ValueError) as error:
        raise ManifestError(f"{path.name}: {error}") from error
    pins = _object(row.get("pinned_headers", {}), {INTRINSICS_HEADER}, "pinned_headers")
    flags = _compiler_flags(compiler)
    image = load_image(row, root)
    if (image.arch == "sh4_le") != dreamcast_profile("shc", flags):
        raise ManifestError("the Dreamcast SHC flags and arch sh4_le must be selected together")
    return Manifest(
        image, str(_need(compiler, "id", "the compiler")), flags,
        symbols, headers, sources,
        {name: str(value) for name, value in pins.items()}, found,
    )  # fmt: skip


def read_anchors(path: str | Path) -> tuple[list[Anchor], dict[str, int], dict[str, bytes]]:
    """Known functions for the compiler matrix, the addresses they use, and their headers."""
    path = Path(path)
    root, row = path.parent, _object(read_document(path), {"anchors", "symbols", "include"}, path.name)
    anchors = []
    for entry in _need(row, "anchors", path.name):
        entry = _object(entry, {"name", "va", "category", "source"}, "an anchor")
        source = assert_clean_room_path(root / str(_need(entry, "source", "an anchor")))
        anchors.append(
            Anchor(str(_need(entry, "name", "an anchor")), address(entry.get("va"), "va"),
                   str(_need(entry, "category", "an anchor")), source.read_text("utf-8"))
        )  # fmt: skip
    if not anchors:
        raise ManifestError(f"{path.name} has no anchors")
    headers = read_folder(root / row["include"], ".h") if "include" in row else {}
    return anchors, read_symbols(row.get("symbols", {}), root), headers


def verify_manifest(manifest: Manifest) -> tuple[tuple[LintFinding, ...], list[UnitResult]]:
    """What is wrong in the text of the files, and each unit compiled and compared with the game."""
    findings = lint_sources(manifest.headers, manifest.sources, manifest.pins)
    space = read_workspace(manifest.headers, manifest.sources)
    compiler, reason = find_compiler(manifest.compiler_id)
    if compiler is None:
        raise CompilerUnavailable(reason)
    results = []
    fixed = manifest.flags if dreamcast_profile(compiler.family, manifest.flags) else None
    with staged(compiler) as stage:
        for unit in manifest.units:
            try:
                made = stage.compile(manifest.sources[unit.source], () if fixed else manifest.flags,
                                     manifest.headers, fixed=fixed)
                results.append(_judge(manifest, unit, made.unit(), space))
            except (CompileError, FormatError, StandinError) as error:
                results.append(UnitResult(unit.source, error=str(error)))
    return findings, results


def _judge(manifest: Manifest, unit: Unit, made: ObjectUnit, space: Workspace) -> UnitResult:
    foreign = lint_externals(made, space, unit.source)
    names = {function.name for function in unit.tu.functions}
    if set(unit.compiled) == names:
        report = verify_sh_tu(made, manifest.image, unit.tu, manifest.symbols, flags=manifest.flags)
        return UnitResult(unit.source, report, findings=(*lint_object(made, unit.tu), *foreign))
    report = verify_with_standins(
        made, manifest.image, unit.tu, manifest.symbols, unit.compiled, flags=manifest.flags
    )
    return UnitResult(unit.source, report, findings=foreign)
