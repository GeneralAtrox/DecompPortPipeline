"""Stage 2 of onboarding: the five streams of names, unified in one `SymbolGraph`.

Claims are filed by (binary key, `0x%08X` address). Streams 4 and 5 only pass on names that
streams 1 to 3 gave, so a name never travels on its own echo.
"""
from __future__ import annotations

import dataclasses
from collections import Counter
from pathlib import Path
from typing import Any, Iterable

from arch import ArchError, get_adapter
from core.codec import SchemaError
from core.onboard import Binary, Workspace, open_workspace, placed, write_outputs
from core.onboard_priors import Priors
from core.schema import ProvenanceRecord
from formats.base import BinaryImage, FormatError
from symbols.cross_build import align_builds
from symbols.cross_game import Donor, transplant
from symbols.function_facts import ProgramFacts, function_bounds, gather
from symbols.function_starts import find_starts, fixed_registers
from symbols.graph import STREAMS, SymbolGraph
from symbols.pef_pointers import resolve_pointers
from symbols.rtc_rtti_asserts import extract_metadata
from symbols.sdk_matcher import match_libraries
from symbols.sdk_signature import Library, load_library
from symbols.symbol_library import LibraryNames

SYMBOLS_SCHEMA = "onboard-symbols/1"
_LIBRARY_SUFFIXES = (".lib", ".a", ".obj", ".o")
_FROM_BINARY = 0.95  # exports and symbol tables of the program itself
_FROM_STRINGS, _FROM_RTTI = 0.6, 0.95


def address(va: int) -> str:
    return f"0x{va:08X}"


class _Unifier:
    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace
        self.graph = SymbolGraph()
        self.warnings: dict[str, None] = {}
        self.sizes: dict[str, dict[int, int]] = {}  # functions that debug information bounds
        self.details: dict[str, dict[str, dict]] = {}
        self.types: Counter[str] = Counter()
        self.sdk: dict[str, dict] = {}
        self.library_vas: dict[str, set[int]] = {}
        self.gates: dict[str, list[dict]] = {}
        self._facts: dict[str, ProgramFacts | None] = {}
        self._images: dict[str, tuple[BinaryImage, dict[int, int] | None]] = {}

    def warn(self, message: str) -> None:
        self.warnings.setdefault(message)

    def warn_all(self, messages: Iterable[str], who: str) -> None:
        for message in messages:
            self.warn(f"{who}: {message}")

    def claim(
        self, key: str, va: int, name: str, stream: str, source: str, confidence: float
    ) -> None:
        if name:
            self.graph.add(ProvenanceRecord(key, address(va), name, stream, source, confidence))

    def analysis(self, binary: Binary) -> tuple[BinaryImage, dict[int, int] | None]:
        """The program as its loader leaves it, and the registers that keep one value."""
        if binary.key not in self._images:
            image, registers = binary.image, None
            if image.format_name == "apple_pef":
                image, toc = resolve_pointers(binary.data, image)
                registers = {2: toc} if toc is not None else None
            elif image.arch.startswith("ppc"):
                registers = fixed_registers(image)
            self._images[binary.key] = image, registers
        return self._images[binary.key]

    # --- streams 1 to 3 -------------------------------------------------------------------------

    def debug_info(self, binary: Binary) -> None:
        found = self.workspace.debug_info(binary)
        sizes = self.sizes.setdefault(binary.key, {})
        details = self.details.setdefault(binary.key, {})
        for source, extraction in found:
            for warning in extraction.warnings:
                self.warn(f"{binary.key} {source}: {warning}")
            symbols, note = placed(extraction, binary)
            if note:
                self.warn(note)
            self.types[binary.key] += len(extraction.types)
            for va, symbol in symbols:
                self.claim(binary.key, va, symbol.name, "debug_info", source, 1.0)
                if symbol.kind == "func":
                    sizes[va] = max(sizes.get(va, 0), symbol.size)
                _detail(details, va, symbol)
        if not any(source == binary.spec.name for source, _ in found):
            for symbol in binary.image.symbols:
                if symbol.section_index is not None:
                    source = f"{binary.spec.name} symbol table"
                    self.claim(
                        binary.key, symbol.va, symbol.name, "debug_info", source, _FROM_BINARY
                    )

    def embedded_metadata(self, binary: Binary) -> None:
        image = self.analysis(binary)[0]
        try:
            extraction = extract_metadata(image)
        except (FormatError, ArchError) as error:
            self.warn(f"{binary.key}: no embedded metadata: {error}")
            return
        own = {(s.va, s.name) for s in image.symbols}  # stream 1 has these already
        details = self.details.setdefault(binary.key, {})
        self.types[binary.key] += len(extraction.types)
        for symbol in extraction.symbols:
            _detail(details, symbol.va, symbol)
            if (symbol.va, symbol.name) not in own:
                weight = _FROM_STRINGS if symbol.kind == "func" else _FROM_RTTI
                source = f"{binary.spec.name} {symbol.kind}"
                self.claim(
                    binary.key, symbol.va, symbol.name, "embedded_metadata", source, weight
                )

    def libraries(self) -> list[Library]:
        found = []
        for entry in self.workspace.project.sdk_libraries:
            path = self.workspace.root / entry
            files = sorted(path.rglob("*")) if path.is_dir() else [path]
            for file in files:
                if file.is_file() and file.suffix.lower() in _LIBRARY_SUFFIXES:
                    try:
                        found.append(load_library(file))
                    except (FormatError, ArchError) as error:
                        self.warn(f"{entry}/{file.name}: {error}")
        if self.workspace.project.sdk_libraries and not found:
            self.warn("sdk_libraries holds no library that can be read")
        return found

    def sdk_library(self, binary: Binary, libraries: list[Library]) -> None:
        try:
            report = match_libraries(self.analysis(binary)[0], libraries)
        except (FormatError, ArchError) as error:
            self.warn(f"{binary.key}: no library sweep: {error}")
            return
        for match in report.matches:
            self.graph.add(match.provenance(binary.key))
        self.library_vas[binary.key] = {match.va for match in report.matches}
        self.sdk[binary.key] = {
            "matched": len(report.matches),
            "refused": dict(sorted(report.refused.items())),
            "skipped": report.skipped,
        }

    def own_streams(self) -> None:
        libraries = self.libraries()
        for binary in self.workspace.binaries:
            if binary.image is None:
                self.warn(f"{binary.key}: not a linked program, so only its compiler was read")
                continue
            self.debug_info(binary)
            self.embedded_metadata(binary)
            if libraries:
                self.sdk_library(binary, libraries)

    def names(self, key: str) -> dict[int, str]:
        return {int(c.symbol_id, 16): c.name for c in self.graph.resolved(key)}

    # --- streams 4 and 5 ------------------------------------------------------------------------

    def facts(self, binary: Binary) -> ProgramFacts | None:
        """What each function refers to. Known sizes win over starts that are only guessed."""
        if binary.key not in self._facts:
            try:
                self._facts[binary.key] = self._gather(binary)
            except (FormatError, ArchError) as error:
                self.warn(f"{binary.key}: its functions could not be read: {error}")
                self._facts[binary.key] = None
        return self._facts[binary.key]

    def _gather(self, binary: Binary) -> ProgramFacts:
        image, registers = self.analysis(binary)
        sized = function_ranges(image, self.sizes.get(binary.key, {}))
        return gather(image, sized, registers=registers)

    def cross_build(self) -> None:
        names = {b.key: self.names(b.key) for b in self.workspace.binaries}
        programs = [b for b in self.workspace.binaries if b.image is not None]
        done = set()
        for target in (b for b in programs if b.build.role == "target"):
            others = [b for b in programs if b.build.id != target.build.id]
            for build in dict.fromkeys(b.build.id for b in others):
                rivals = [b for b in others if b.build.id == build]
                same = [b for b in rivals if b.spec.name == target.spec.name]
                for other in same or rivals:
                    pair = frozenset((target.key, other.key))
                    if pair in done or not (names[target.key] or names[other.key]):
                        continue
                    done.add(pair)
                    self._align(target, other, names)

    def _align(self, left: Binary, right: Binary, names: dict[str, dict[int, str]]) -> None:
        ours, theirs = self.facts(left), self.facts(right)
        if ours is None or theirs is None:
            return
        for match in align_builds(ours, theirs).matches.values():
            if name := names[right.key].get(match.right):
                self.graph.add(match.provenance(left.key, name, right.key))
            if name := names[left.key].get(match.left):
                back = dataclasses.replace(match, left=match.right, right=match.left)
                self.graph.add(back.provenance(right.key, name, left.key))

    def cross_game(self) -> list[str]:
        """Returns the priors that could not be used, with the reason."""
        priors = Priors(self.workspace.root, self.workspace.output / "library", self._donor)
        priors.read(self.workspace.project.symbol_priors)
        donors, skipped = priors.donors, priors.skipped
        if not donors:
            return skipped
        for binary in self.workspace.binaries:
            if binary.build.role != "target" or binary.image is None:
                continue
            program = self.facts(binary)
            if program is None:
                continue
            library = frozenset(self.library_vas.get(binary.key, ()))
            report = transplant(program, donors, library)
            self.gates[binary.key] = [dataclasses.asdict(gate) for gate in report.gates]
            for found in report.transplants.values():
                self.graph.add(found.provenance(binary.key))
        return skipped

    def _donor(
        self, project_json: Path, engine: str | None, listed: LibraryNames | None
    ) -> Donor:
        """The primary build of another workspace, with the names its own streams give."""
        workspace = open_workspace(project_json)
        other = _Unifier(workspace)
        primary = workspace.project.primary_build
        binary = next(b for b in workspace.binaries if b.build.id == primary)
        if binary.image is None:
            raise SchemaError(f"{project_json}: the donor's {binary.key} is not a program")
        libraries = other.libraries()
        other.debug_info(binary)
        other.embedded_metadata(binary)
        if libraries:
            other.sdk_library(binary, libraries)
        program = other.facts(binary)
        if program is None:
            raise SchemaError(f"{project_json}: the donor's functions cannot be read")
        names = {va: (name,) for va, name in other.names(binary.key).items()}
        library = frozenset(other.library_vas.get(binary.key, ()))
        name = workspace.project.name
        self.warn_all(other.warnings, f"donor {name}")
        return Donor(f"{name}:{binary.key}", engine or name, program, names, library, listed)


def _detail(details: dict[str, dict], va: int, symbol) -> None:
    found = {}
    if symbol.locals_info:
        found["locals"] = [dataclasses.asdict(local) for local in symbol.locals_info]
    if symbol.source_file:
        found |= {"source_file": symbol.source_file, "line": symbol.line}
    if found:
        entry = details.setdefault(address(va), {})
        for key, value in found.items():
            entry.setdefault(key, value)


def function_ranges(image: BinaryImage, sizes: dict[int, int]) -> list[tuple[int, int]]:
    """(address, size) of each function: those that the program's symbols or `sizes` from debug
    information bound, and those that are only found by the look of the code."""
    known = {s.va: s.size for s in image.symbols if s.is_function and s.section is not None}
    known |= sizes
    guessed = find_starts(image)
    inside = _covered(known, guessed)
    bounds = function_bounds(image, sorted(set(known) | guessed - inside))
    return [(va, _unpadded(image, va, min(size, known.get(va) or size))) for va, size in bounds]


def _unpadded(image: BinaryImage, va: int, size: int) -> int:
    """The size without the alignment bytes behind the function.

    A size from debug information leaves them out and a guessed one takes them in. Both builds
    have to be read the same way, or equal functions get different digests.
    """
    if image.arch.startswith("x86"):
        code = image.read_va(va, size)
        if code[-1:] in (b"\xcc", b"\x90"):
            for insn in reversed(list(get_adapter(image.arch).disasm(code))):
                if insn.offset + insn.size != size or insn.mnemonic not in ("int3", "nop"):
                    break
                size = insn.offset
    elif image.arch.startswith("ppc"):
        code = image.read_va(va, size)
        while size >= 4 and code[size - 4 : size] in (bytes(4), b"\x60\0\0\0"):
            size -= 4
    return max(size, 1)


def _covered(known: dict[int, int], guessed: set[int]) -> set[int]:
    """Guessed starts that lie inside a function whose size is known."""
    inside, end = set(), 0
    for va in sorted(set(known) | guessed):
        if va < end and va not in known:
            inside.add(va)
        end = max(end, va + known.get(va, 0))
    return inside


def unify(workspace: Workspace, ingest_key: str) -> dict[str, Any]:
    """Run the five streams, then write symbols.json and provenance.json."""
    run = _Unifier(workspace)
    run.own_streams()
    run.cross_build()
    skipped = run.cross_game()
    claims = run.graph.to_json()
    builds = {}
    for binary in workspace.binaries:
        builds[binary.key] = {
            "build": binary.build.id,
            "role": binary.build.role,
            "names": [
                {
                    "symbol_id": found.symbol_id,
                    "name": found.name,
                    "stream": found.stream,
                    "source": found.source,
                    "confidence": found.confidence,
                }
                for found in run.graph.resolved(binary.key)
            ],
            "functions": run.details.get(binary.key, {}),
            "types": run.types[binary.key],
        }
    by_stream = Counter(claim["stream"] for claim in claims["claims"])
    content = {
        "schema": SYMBOLS_SCHEMA,
        "ingest_key": ingest_key,
        "project": workspace.project.name,
        "builds": builds,
        "claims_by_stream": {name: by_stream[name] for name in STREAMS},
        "refused_placeholders": run.graph.refused_placeholders,
        "sdk": run.sdk,
        "cross_game": {"gates": run.gates, "skipped_priors": skipped},
        "warnings": [*run.warnings, *skipped],
    }
    write_outputs(workspace.output, {"provenance.json": claims, "symbols.json": content})
    return content
