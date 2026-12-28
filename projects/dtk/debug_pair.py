"""Two builds of the Dolphin SDK by the real mwcceppc and mwldeppc, unoptimised with debug information
and optimised as it was shipped, and the pipeline's own aligner between them.

The optimised program is given to the aligner without any of its names. They are only what its
answers are held against. Nothing that is built here is ever started.
"""
from __future__ import annotations

import re
import struct
import subprocess
import time
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path

from core.worker.sandbox_exec import SandboxExec
from core.broker import AnalysisBroker
from core.cleanroom import assert_clean_room_path
from core.headers.compile import HeaderCompiler
from core.run_scope import compiler_timeout
from core.stamp import short_temp_dir
from formats import ObjectUnit, load_binary
from formats.base import BinaryImage
from matching.dossier import prepare_function
from matching.multi_ver import CompileError, run_compiler
from matching.starter.starter import StarterResult
from projects.base import AdapterError
from projects.dtk.tools import toolchain
from projects.dtk.adapter import DtkAdapter
from projects.dtk.mwcc import SDK_COMPILER, sdk_compiler
from games.skies.mwcc import mwcc_object, mwcc_view
from symbols.cross_build import BuildAlignment, align_builds
from symbols.function_facts import ProgramFacts, function_bounds, gather
from symbols.function_starts import find_starts, fixed_registers

DEBUG, OPTIMISED = ("-O0", "-g"), ("-O4,p",)
MODULES = frozenset("ai ar base card db dsp dvd exi gx mtx os pad si vi".split())
_LEVELS = re.compile(r"-O\d(?:,[ps])?|-g")
_LINK = ("-nodefaults", "-fp", "hard", "-proc", "gekko", "-w", "off")
_ENTRY = "__start"
# As the SDK's own entry does it. It keeps every function, for the linker drops what nothing names.
_START = f"""extern unsigned char _SDA_BASE_[], _SDA2_BASE_[];
asm void {_ENTRY}(void)
{{
    nofralloc
    lis r2, _SDA2_BASE_@h
    ori r2, r2, _SDA2_BASE_@l
    lis r13, _SDA_BASE_@h
    ori r13, r13, _SDA_BASE_@l
    lis r3, roots@h
    ori r3, r3, roots@l
    blr
}}"""
_WORKERS = 8
_TIMEOUT_S = 60.0


def at_level(compiler: HeaderCompiler, level: Sequence[str]) -> HeaderCompiler:
    """The same compile at another level of optimisation. `-g` takes the place of `-sym`."""
    flags = list(compiler.flags)
    if "-g" in level and "-sym" in flags:
        at = flags.index("-sym")
        del flags[at : at + 2]
    kept = [flag for flag in flags if not _LEVELS.fullmatch(flag)]
    return replace(compiler, flags=(*level, *kept))


@dataclass(frozen=True)
class LinkedBuild:
    """`names` are the functions of the sources by address. The stubs of the link are not in it."""

    image: BinaryImage
    path: Path
    names: Mapping[int, str]
    sizes: Mapping[int, int]

    @property
    def nameless(self) -> BinaryImage:
        return replace(self.image, symbols=())


def _objects(sdk: Path, sources: Iterable[str], level: Sequence[str], folder: Path) -> dict[str, Path]:
    """{source: object}. A source that does not compile at this level is left out."""
    folder.mkdir(parents=True)

    def one(numbered: tuple[int, str]) -> tuple[str, Path | None]:
        number, source = numbered
        text = assert_clean_room_path(sdk / source).read_bytes()
        kept = folder / f"u{number}.o"
        with short_temp_dir(f"pair {' '.join(level)} {source}") as home:
            try:
                made = run_compiler(at_level(sdk_compiler(sdk, source), level), text, home)
            except CompileError:
                return source, None
            kept.write_bytes(made.read_bytes())
        return source, kept

    with ThreadPoolExecutor(_WORKERS) as pool:
        return {source: path for source, path in pool.map(one, enumerate(sources)) if path}


def _roots(objects: Iterable[ObjectUnit]) -> str:
    """C for what the objects refer to and none of them defines, and an entry that refers to all of
    their functions: the linker drops what nothing refers to."""
    defined, functions, called, used = set(), set(), set(), set()
    for unit in objects:
        known = [s for s in unit.symbols if s.section_index is not None]
        defined |= {s.name for s in known}
        functions |= {s.name for s in known if s.is_function and s.storage_class == "external"}
        for relocs in unit.relocs_by_section.values():
            for reloc in relocs:
                (called if reloc.kind == "R_PPC_REL24" else used).add(reloc.target_name)
    missing = {name for name in called | used if re.fullmatch(r"[A-Za-z_]\w*", name)} - defined - {_ENTRY}
    rows = [f"void {n}(void) {{}}" if n in called else f"char {n}[64];" for n in sorted(missing)]
    rows += [f"extern void {name}(void);" for name in sorted(functions)]
    rows.append(f"void (*roots[])(void) = {{ {', '.join(sorted(functions))} }};")
    return "\n".join([*rows, _START]) + "\n"


def _link(sdk: Path, sources: Sequence[str], level: Sequence[str], folder: Path) -> LinkedBuild:
    objects = _objects(sdk, sources, level, folder)
    units = [mwcc_object(path.read_bytes()) for path in objects.values()]
    own = {s.name for unit in units for s in unit.symbols
           if s.is_function and s.section_index is not None}  # fmt: skip
    compiler = sdk_compiler(sdk, "src/os/OS.c")
    flags = tuple(flag for flag in compiler.flags if flag != "-requireprotos")
    with short_temp_dir(f"pair stubs {folder}") as home:
        stubs = run_compiler(replace(compiler, flags=flags), _roots(units).encode(), home)
        (folder / "stubs.o").write_bytes(stubs.read_bytes())
    linker = Path(toolchain(SDK_COMPILER).command[0]).with_name("mwldeppc.exe")
    names = [path.name for path in sorted(objects.values())]
    done = SandboxExec.run(
        [str(linker), *_LINK, "-m", _ENTRY, *names, "stubs.o", "-o", "pair.elf"], cwd=folder,
        stdin=subprocess.DEVNULL, capture_output=True, timeout=compiler_timeout(_TIMEOUT_S),
    )  # fmt: skip
    if done.returncode:
        raise AdapterError(f"mwldeppc: {(done.stdout + done.stderr).decode('utf-8', 'replace')[-400:]}")
    path = folder / "analysis.elf"
    path.write_bytes(mwcc_view((folder / "pair.elf").read_bytes()))
    image = load_binary(path)
    functions = {s.va: s for s in image.symbols if s.is_function and s.size and s.name in own}
    return LinkedBuild(
        image, path, {va: s.name for va, s in functions.items()}, {va: s.size for va, s in functions.items()}
    )  # fmt: skip


@dataclass(frozen=True)
class BuildPair:
    """`sources` were all read from the SDK, and none of its folders is a clean-room one."""

    debug: LinkedBuild
    optimised: LinkedBuild
    sources: tuple[str, ...]


def build_pair(folder: Path, sdk: Path) -> BuildPair:
    units = DtkAdapter().layout(assert_clean_room_path(sdk)).units
    sources = tuple(u.source for u in units if u.module in MODULES and (sdk / u.source).is_file())
    debug, optimised = (
        _link(sdk, sources, level, folder / name)
        for name, level in (("debug", DEBUG), ("optimised", OPTIMISED))
    )
    return BuildPair(debug, optimised, sources)


# --- the aligner ---------------------------------------------------------------------------------


@dataclass(frozen=True)
class PairAlignment:
    """`rewritten` are the pairs whose code differs: what `-O4,p` made something else of."""

    alignment: BuildAlignment
    correct: frozenset[int]
    rewritten: frozenset[int]
    seconds: float

    @property
    def pairs(self) -> dict[int, int]:
        return self.alignment.pairs


def facts_of(image: BinaryImage, bounds: Sequence[tuple[int, int]]) -> ProgramFacts:
    if image.symbols:
        raise ValueError("the aligner must not see a name")
    return gather(image, bounds, registers=fixed_registers(image))


def align_pair(pair: BuildPair) -> PairAlignment:
    """The optimised program against the debug one. Where its functions start is found from its
    code alone, as in a game that has no symbols."""
    started = time.perf_counter()
    debug, optimised = pair.debug, pair.optimised
    shipped = optimised.nameless
    left = facts_of(shipped, function_bounds(shipped, find_starts(shipped)))
    found = align_builds(left, facts_of(debug.nameless, sorted(debug.sizes.items())))
    seconds = time.perf_counter() - started
    return PairAlignment(
        found, right_pairs(found.pairs, optimised.names, debug.names),
        frozenset(
            a for a, b in found.pairs.items()
            if shipped.read_va(a, left.functions[a].size) != debug.image.read_va(b, debug.sizes[b])
        ), seconds,
    )  # fmt: skip


def right_pairs(
    pairs: Mapping[int, int], optimised: Mapping[int, str], debug: Mapping[int, str]
) -> frozenset[int]:
    """The pairs whose two functions have the same name in the sources."""
    return frozenset(a for a, b in pairs.items() if a in optimised and optimised[a] == debug.get(b))


# --- starters from the names that were carried over -----------------------------------------------


def without_names(build: LinkedBuild) -> Path:
    """A copy of the program with no section table, and so with no symbols."""
    data = bytearray(build.path.read_bytes())
    struct.pack_into(">I", data, 0x20, 0)  # e_shoff
    struct.pack_into(">HHH", data, 0x2E, 0, 0, 0)  # e_shentsize, e_shnum, e_shstrndx
    path = build.path.with_name("nameless.elf")
    path.write_bytes(data)
    if load_binary(path).symbols:
        raise AdapterError(f"{path} still has names")
    return path


def draft_starters(
    pair: BuildPair, found: PairAlignment, places: Iterable[int], store: Path
) -> dict[int, StarterResult]:
    """Starters of optimised functions, whose names, and those of what they call, all come from the
    debug build by way of the alignment."""
    carried = {a: pair.debug.names[b] for a, b in found.pairs.items()}
    shipped, result = without_names(pair.optimised), {}
    with AnalysisBroker(store, ghidra_path=None) as broker:
        for va in places:
            there = found.pairs[va]
            analysis = broker.analyze_function(
                shipped, va, symbol_name=carried[va], ref_binary=pair.debug.path, ref_va=there
            )
            result[va], _ = prepare_function(
                analysis, carried[va], build_id="optimised", arch=pair.optimised.image.arch,
                code=pair.optimised.image.read_va(va, pair.optimised.sizes[va]), symbols=carried,
                ref_build_id="debug", ref_name=pair.debug.names[there], reference_symbols=pair.debug.names,
            )  # fmt: skip
    return result
