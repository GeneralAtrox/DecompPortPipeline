"""Tie-breaks that MSVC 6 and 7 decide by the numbers of symbols, solved for all builds at once.

`c2.dll` orders some registers and stores by the number that the front end gave a symbol, modulo 64.
Every declaration before that symbol moves it by one, so a function matches while the number of
declarations is within certain windows, which repeat every 64. The headers of each build of a game
hold another number of declarations, and one change of a shared header moves all of them alike:

    k is a solution  <=>  (base_offset[b] + k) % 64 is in valid_residues[b], for every build b

A solution is a prediction. `solve_builds` compiles it alone in every build before it is reported,
because some of the compiler's tie-breaks do not repeat after 64 (bw1-decomp has examples).

Padding stands in for declarations that the original headers had and these lack. Where it is known
which ones they are, add those instead.
"""
from __future__ import annotations

import hashlib
import itertools
import re
import struct
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from arch import get_adapter
from core.headers.parse import declarator_names, without_comments
from core.ram_brake import RamBrake
from core.schema import PAD_NAME, ChangeEvidence, HeaderChangeRequest
from matching.cxx_source import SourceError
from matching.doctor.permuter_batch import symbol_of
from matching.multi_ver import CompileError
from matching.symbol_names import find_function
from matching.variant_compile import Backend, CompilerBackend, MatchGoal, judge_alone

CYCLE = 64
_PROBES_PER_RUN = 32
_UNIT_IN_ID = 120  # characters


def is_mod64_tie_compiler(compiler: str, *, ltcg: bool = False) -> bool:
    return (not ltcg and compiler.startswith(("msvc6", "msvc7.0", "msvc7.1"))
            and not re.search(r"[-/]GL\+?(?:\s|$)", compiler))


def eligible_backend(backend: Backend) -> bool:
    """A generic Backend has no compiler id. For cl.exe inspect its fixed version resource."""
    if getattr(backend, "ltcg", False):
        return False
    flags = getattr(backend, "flags", ())
    if any(flag in ("/GL", "-GL", "/GL+", "-GL+") for flag in flags):
        return False
    if not isinstance(backend, CompilerBackend):
        compiler = getattr(backend, "compiler", None)
        return compiler is None or is_mod64_tie_compiler(compiler)
    path = Path(backend.toolchain.command[-1])
    if path.name.lower() != "cl.exe":
        return False
    data = path.read_bytes()
    at = data.find(b"\xbd\x04\xef\xfe\x00\x00\x01\x00")
    if at < 0 or at + 12 > len(data):
        return False
    minor, major = struct.unpack_from("<HH", data, at + 8)
    return major == 12 or major == 13 and minor in (0, 10)


_INCLUDE = re.compile(r'(?m)^[ \t]*#[ \t]*include[ \t]*[<"]([^">\n]+)[>"][^\n]*')
_GUARD = re.compile(r"\s*#\s*ifndef\s+(\w+)\s*#\s*define\s+\1\b[^\n]*\n(.*)^\s*#\s*endif\s*", re.M | re.S)


def inline_sealed(source: str, backend: Backend) -> str:
    """Open sealed headers at the include site. Keep external headers for the compiler."""
    headers = {h.name: h for h in getattr(backend, "sealed_files", ())}
    seen = set()

    def expand(match):
        name = match[1]
        if name not in headers:
            return match[0]
        if name in seen:
            return ""
        seen.add(name)
        text = without_comments(headers[name].data.decode("utf-8", "surrogateescape"))
        text = re.sub(r"(?m)^[ \t]*#[ \t]*pragma[ \t]+once\b[^\n]*", "", text)
        guard = _GUARD.fullmatch(text)
        return _INCLUDE.sub(expand, guard[2] if guard else text)

    return _INCLUDE.sub(expand, source) if headers else source


def _c_names(fn):
    """File-scope declarators, excluding parameter lists, external type uses and initializers."""
    names, start, at = {fn.name}, 0, 0
    while at < len(fn.toks):
        word = fn.word(at)
        if word in ("struct", "union", "enum"):
            tag = at + 1
            body = tag + (fn.toks[tag].kind == "name")
            if fn.word(body) in ("{", ";"):
                if body != tag:
                    names.add(fn.word(tag))
                if fn.word(body) == "{":
                    if word == "enum":
                        names.update(fn.word(lo) for lo, hi in fn.split(body + 1, fn.close[body], ",") if lo < hi)
                    start = at = fn.step(body)
                    continue
        if word == "=":
            while fn.word(at) not in ("", ",", ";"):
                at = fn.step(at)
            continue
        if word == "(" and at > start and fn.toks[at - 1].kind == "name" and fn.word(at + 1) != "*":
            if fn.word(fn.step(at)) in (";", "{", ","):
                names.add(fn.word(at - 1))
        if word == ";":
            names.update(declarator_names(fn.span(start, at)))
            start = at + 1
        if word == "{" and fn.word(at - 1) == ")":
            start = fn.step(at)
        at = fn.step(at)
    return names


def _copies(source: str, symbol: str, gap: int, cpp: bool = False) -> tuple[str, list[str]]:
    """Clone the declarations too. Sharing globals would freeze their symbol numbers."""
    includes = [m[0] for m in _INCLUDE.finditer(source)]
    source = _INCLUDE.sub("", source)
    fn = find_function(source, symbol)
    # C linkage crosses namespaces. Unwrap linkage blocks, including __cplusplus guards in C.
    edits = []
    for i, token in enumerate(fn.toks):
        if token.text == "extern" and fn.word(i + 1) == '"C"':
            if fn.word(i + 2) == "{":
                edits += [fn.edit(i, i + 3, ""), fn.edit(fn.close[i + 2], fn.step(i + 2), "")]
            else:
                edits.append(fn.edit(i, i + 2, "extern"))
    if edits:
        source = fn.with_edits(edits) or source
        fn = find_function(source, symbol)
    names = set() if cpp else _c_names(fn)
    pieces, start = [], 0
    for token in fn.toks:
        if token.kind == "name" and token.text in names:
            pieces.append(source[start:token.start])
            start = token.start
    pieces.append(source[start:])
    copies, symbols = includes, []
    for i in range(CYCLE):
        prefix = f"_dp_copy{i}_"
        if i and gap:
            copies.append(f"struct _dp_gap{i};")
        if cpp:
            copies.append(f"namespace _dp_copy{i} {{\n{source}\n}}")
            symbols.append(rf"{re.escape(fn.name)}@(?:[^@]+@)*_dp_copy{i}")
        else:
            copies.append(prefix.join(pieces))
            symbols.append(prefix + fn.name)
    return "\n".join(copies), symbols


def is_mod64_sensitive(source: str, backend: Backend, symbol: str) -> bool:
    """If the first stride misses residues, the next is odd and visits all 64."""
    if not eligible_backend(backend):
        return False
    batch = backend
    if isinstance(backend, CompilerBackend):
        if "/Gy" not in backend.flags or "/Gy-" in backend.flags:
            batch = replace(backend, flags=(*backend.flags, "/Gy"), invocations=0)
        source = inline_sealed(source, backend)
    cpp = isinstance(backend, CompilerBackend) and Path(backend.source_name).suffix.lower() != ".c"
    for flag in getattr(backend, "flags", ()):
        if flag in ("/TC", "-TC", "/TP", "-TP"):
            cpp = flag.endswith("P")
    try:
        for gap in (0, 1):
            text, names = _copies(source, symbol, gap, cpp)
            RamBrake().admit()
            unit = batch.compile_one(text)
            codes = set()
            for name in names:
                record = unit.slice_symbol(symbol_of(unit, name))
                codes.add(get_adapter(record.arch).mask_relocs(record.raw_bytes, record.relocs))
                if len(codes) > 1:
                    return True
        return False
    finally:
        if batch is not backend:
            backend.invocations += batch.invocations


@dataclass(frozen=True)
class PaddingSite:
    """Where a request for padding goes: before the class `target_type`, which must come before the
    symbol whose number matters. Padding after that symbol changes nothing."""

    unit: str
    function: str
    target_type: str
    evidence: tuple[ChangeEvidence, ...]


@dataclass(frozen=True)
class WindowSolution:
    """`padding` is the smallest solution and `window` holds all of them below 64. Without one,
    `conflicts` names a smallest set of builds that rule each other out."""

    solvable: bool
    padding: int | None
    window: tuple[int, ...]
    declarations: tuple[str, ...] = ()
    request: HeaderChangeRequest | None = None
    conflicts: tuple[str, ...] = ()
    reason: str = ""
    confirmed: bool = False


def padding_declarations(count: int, known_text: str = "") -> tuple[str, ...]:
    """`count` forward declarations of new names. One that is known already would count nothing."""
    taken = {int(number) for number in re.findall(rf"\b{PAD_NAME}(\d+)\b", known_text)}
    numbers = itertools.islice((n for n in itertools.count() if n not in taken), count)
    return tuple(f"struct {PAD_NAME}{number};" for number in numbers)


def _check(base_offset: Mapping[str, int], valid: Mapping[str, Collection[int]]) -> None:
    if not base_offset or set(base_offset) != set(valid):
        raise ValueError("every build needs a base offset and its valid residues")
    for build, base in base_offset.items():
        if type(base) is not int or base < 0:
            raise ValueError(f"{build}: the base offset must be a number of declarations")
        if any(type(r) is not int or not 0 <= r < CYCLE for r in valid[build]):
            raise ValueError(f"{build}: a residue is a whole number from 0 to {CYCLE - 1}")


def solve_decl_window(
    base_offset: Mapping[str, int], valid_residues: Mapping[str, Collection[int]], *,
    site: PaddingSite | None = None, known_text: str = "", refuted: Collection[int] = (),
) -> WindowSolution:  # fmt: skip
    """The least number of declarations that is right for every build, or the proof that none is.

    With a `site` the solution comes with a `HeaderChangeRequest` ready for the queue. `refuted`
    are numbers that a compile has shown to be wrong.
    """
    _check(base_offset, valid_residues)
    paddings = {
        build: frozenset((residue - base) % CYCLE for residue in valid_residues[build])
        for build, base in base_offset.items()
    }
    window = tuple(sorted(frozenset.intersection(*paddings.values()) - set(refuted)))
    if not window:
        return _infeasible(paddings, refuted)
    padding = window[0]
    lines = padding_declarations(padding, known_text)
    request = _request(site, padding, lines) if site and padding else None
    return WindowSolution(True, padding, window, lines, request)


def _infeasible(paddings: Mapping[str, frozenset[int]], refuted: Collection[int]) -> WindowSolution:
    for size in range(1, len(paddings) + 1):
        for builds in itertools.combinations(paddings, size):
            if not frozenset.intersection(*(paddings[build] for build in builds)):
                shown = "; ".join(f"{b} needs {_ranges(paddings[b])}" for b in builds)
                text = f"no number of declarations suits {' and '.join(builds)}: {shown}"
                return WindowSolution(False, None, (), conflicts=builds, reason=text)
    text = f"compiling refuted every number that the windows allow: {_ranges(refuted)}"
    return WindowSolution(False, None, (), conflicts=tuple(paddings), reason=text)


def _ranges(numbers: Collection[int]) -> str:
    """`3-17, 60` for the numbers 3 to 17 and 60."""
    parts = []
    for _, group in itertools.groupby(enumerate(sorted(numbers)), lambda item: item[1] - item[0]):
        run = [number for _, number in group]
        parts.append(str(run[0]) if len(run) == 1 else f"{run[0]}-{run[-1]}")
    return ", ".join(parts) or "nothing"


def _request(site: PaddingSite, padding: int, lines: Sequence[str]) -> HeaderChangeRequest:
    """What tells the user how many declarations are missing, with dummies in their place."""
    content = f"{site.function} {site.target_type} {site.evidence} {lines}"
    unit = re.sub(r"[^A-Za-z0-9]+", "_", site.unit)[-_UNIT_IN_ID:]  # the ledger's reason holds the ID
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()[:8]
    return HeaderChangeRequest(
        request_id=f"hcr_window_{unit}_{padding}_{digest}",
        unit=site.unit, function=site.function, kind="decl_count_window",
        target_type=site.target_type, proposed_c_decl=" ".join(lines), evidence=site.evidence,
        synthetic_pad=True,
    )  # fmt: skip


@dataclass(frozen=True)
class BuildProbe:
    """One build: its compiler, its target, its own source text with its headers in it, and how
    many declarations those have before the sensitive symbol more than some common start."""

    build_id: str
    base_offset: int
    backend: Backend
    goal: MatchGoal
    source: str


def with_padding(source: str, count: int, symbol: str, target_type: str | None = None) -> str:
    """The source with `count` more declarations: before the class `target_type`, or at the top."""
    text = " ".join(padding_declarations(count, source))
    if target_type is None:
        return f"{text}\n{source}" if text else source
    fn = find_function(source, symbol)
    place = fn.class_body(target_type)
    if place is None:
        raise SourceError(f"the source does not define {target_type}")
    at = place[0] - 1
    while at and fn.word(at - 1) not in (";", "}", "{"):
        at -= 1
    start = fn.toks[at].start
    return f"{source[:start]}{text}\n{source[start:]}" if text else source


def probe_residues(probe: BuildProbe, target_type: str | None = None) -> frozenset[int]:
    """Which residues match, found by compiling with 0 to 63 more declarations. Each is a file of
    its own, because functions in one file would move each other's numbers."""
    sources = [
        with_padding(probe.source, count, probe.goal.symbol, target_type) for count in range(CYCLE)
    ]
    found = set()
    for start in range(0, CYCLE, _PROBES_PER_RUN):
        RamBrake().admit()
        units = probe.backend.compile_each(sources[start : start + _PROBES_PER_RUN])
        for count, unit in enumerate(units, start):
            if isinstance(unit, CompileError):
                raise CompileError(f"{probe.build_id} with {count} declarations: {unit}")
            if probe.goal.verify(unit).verified:
                found.add((probe.base_offset + count) % CYCLE)
    return frozenset(found)


SiblingGoal = tuple[str, MatchGoal] | BuildProbe


@dataclass(frozen=True)
class SiblingGuard:
    """Pairs share the candidate TU. Single-function waves supply the sibling's own probe."""

    goals: Sequence[SiblingGoal]

    def accepts(self, probe: BuildProbe, count: int, target_type: str | None) -> bool:
        for sibling in self.goals:
            if isinstance(sibling, BuildProbe):
                owner, build, goal = sibling, sibling.build_id, sibling.goal
            else:
                owner, (build, goal) = probe, sibling
            if build != probe.build_id:
                continue
            text = with_padding(owner.source, count, owner.goal.symbol, target_type)
            if not judge_alone(owner.backend, goal, text).verified:
                return False
        return True


def solve_builds(
    probes: Sequence[BuildProbe], site: PaddingSite | None = None, target_type: str | None = None,
    sibling_goals: Sequence[SiblingGoal] = (),
) -> WindowSolution:
    """Probe every build, solve, and compile the solution alone in each build. What a compile
    refutes is struck out, so nothing is returned as solvable that was not seen to match."""
    if len({probe.build_id for probe in probes}) != len(probes):
        raise ValueError("two probes have the same build id")
    offsets = {probe.build_id: probe.base_offset for probe in probes}
    if any((g.build_id if isinstance(g, BuildProbe) else g[0]) not in offsets for g in sibling_goals):
        raise ValueError("unknown sibling build")
    valid = {probe.build_id: probe_residues(probe, target_type) for probe in probes}
    if sibling_goals:
        guard = SiblingGuard(sibling_goals)
        candidates = solve_decl_window(offsets, valid).window
        for k in candidates:
            for probe in probes:
                RamBrake().admit()
                if not guard.accepts(probe, k, target_type):
                    valid[probe.build_id] -= {(probe.base_offset + k) % CYCLE}
                    break
    known, refuted = "\n".join(probe.source for probe in probes), set()
    while True:
        found = solve_decl_window(offsets, valid, site=site, known_text=known, refuted=refuted)
        if not found.solvable:
            return found
        RamBrake().admit()
        results = [
            judge_alone(
                probe.backend, probe.goal,
                with_padding(probe.source, found.padding, probe.goal.symbol, target_type),
            )
            for probe in probes
        ]  # fmt: skip
        if all(result.verified for result in results):
            return replace(found, confirmed=True)
        refuted.add(found.padding)
