"""Judge one source file as that of an original Xbox 360 function: how it is written, what else it
defines, and the code that the period compiler makes of it."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Collection, Mapping, Sequence

from compilers.x360_drivers import Stage, unit_name
from formats.coff_debug import function_files
from formats.object_unit import ObjectUnit
from formats.xenon_pe import SymbolOverlay, XenonImage
from matching.x360_binding import KnownNames, Problem
from matching.x360_identity import places_of
from matching.x360_kit import preprocessed
from matching.x360_pauses import pause_problems
from matching.x360_remade import Remade
from matching.x360_siblings import COMPILER_MADE, Place, Siblings, check_unit, with_places, words_of
from matching.x360_unit import LinkedCode, ObjectCode
from matching.x360_verify import MISMATCH, REFUSED, Verdict, verify_function
from projects.x360_expanded import expanded_findings
from projects.x360_lint import FORCED, lint_preprocessed, lint_x360
from projects.x360_preprocessed import Preprocessed
from projects.x360_text import unread_headers

EXTRA_FUNCTION = "unexpected_tu_function"
_SOURCE_NAMES = tuple(f"{unit_name(at)}.{end}" for at in range(100) for end in ("c", "cpp"))
# An `lvx128` and a `vaddfp128`: what an original with every kind of vector code has.
_ALL_VECTORS = (0x100000C3, 0x14000010)


@dataclass(frozen=True)
class SourceUnit:
    path: str
    text: str

    @property
    def is_c(self) -> bool:
        return self.path.casefold().endswith(".c")


@dataclass(frozen=True)
class SourceRequest:
    """`headers` are by the name in `#include`. `name` is the decorated name of the function; it
    may be left out if the project's names or the source leave no doubt. `others` are the units
    that the linker has beside this one for /GL, and `places` says where functions of the source are
    that the project has no name for."""

    image: XenonImage
    va: int
    size: int
    source: str
    flags: Sequence[str] = ()
    headers: Mapping[str, str] = field(default_factory=dict)
    known: SymbolOverlay = field(default_factory=SymbolOverlay)
    name: str = ""
    path: str = "unit.cpp"
    ltcg: bool = False
    others: tuple[SourceUnit, ...] = ()
    places: Mapping[str, Place] = field(default_factory=dict)

    @property
    def units(self) -> tuple[SourceUnit, ...]:
        return SourceUnit(self.path, self.source), *self.others


def extra_functions(
    unit: ObjectUnit, name: str, known: KnownNames, path: str = "unit.cpp", judged: Collection[str] = ()
) -> list[Problem]:
    """Functions that the source adds to the program without the program having them.

    What a header defines is the header's, and what the compiler makes by itself is nobody's.
    `judged` are those that were found in the program, or in functions of it.
    """
    sections = {section.index: section for section in unit.sections}
    files, source = function_files(unit), "\\" + path.casefold().rsplit("/", 1)[-1]
    found = []
    for own, symbol in ObjectCode(unit).functions.items():
        file = files.get(own)
        is_from_header = file is not None and not file.endswith(source)
        is_made = own.startswith(COMPILER_MADE) or file is None and sections[symbol.section_index].is_replaceable
        is_known = own == name or own in judged or known.address(own) is not None
        if not is_known and not is_made and not is_from_header:
            found.append(Problem(EXTRA_FUNCTION, 0, f"nothing in the program is known as {own}"))
    return found


def target_name(unit: ObjectUnit, request: SourceRequest, known: KnownNames) -> str:
    """The function of the source that is meant. Raises ValueError where that is not clear."""
    own = ObjectCode(unit).functions
    if request.name:
        if request.name not in own:
            raise ValueError(f"the source has no {request.name}; it has {', '.join(own) or 'none'}")
        return request.name
    here = [name for name in own if known.address(name) == request.va]
    here = here or [name for name in own if request.va in places_of(known, name)]
    files = function_files(unit)
    free = [n for n in own if not places_of(known, n) and files.get(n, "").endswith(("\\unit.cpp", "\\unit.c"))]
    candidates = here or free
    if len(candidates) != 1:
        raise ValueError(f"say which function is meant: {', '.join(candidates or own) or 'there is none'}")
    return candidates[0]


def _bans(unit: SourceUnit, request: SourceRequest, words: Sequence[int], name: str) -> tuple[Problem, ...]:
    bans = lint_x360(unit.text, unit.path, request.headers, words, name, request.flags, may_pause=True).bans
    return tuple(Problem(ban.rule, ban.line, ban.text) for ban in bans)


def _pasted(text: Preprocessed, words: Sequence[int], name: str) -> tuple[Problem, ...]:
    """What only shows once the compiler has replaced the macros."""
    found = lint_preprocessed(text, words, name)
    return tuple(Problem(ban.rule, ban.line, ban.text) for ban in found)


def _refused(request: SourceRequest, problems: Sequence[Problem]) -> Verdict:
    return Verdict(REFUSED, request.name, request.va, request.size, tuple(problems))


def _beside(
    units: Sequence[ObjectUnit], texts: Sequence[Preprocessed], request: SourceRequest, known: KnownNames, siblings: Siblings
) -> list[Problem]:
    """What the lint says of each unit once it is known which functions of the original its own are."""
    found = []
    for unit, text, made in zip(request.units, texts, units):
        files = function_files(made)
        ours = tuple("\\" + own.replace("/", "\\").casefold() for own in (*_SOURCE_NAMES, *request.headers))
        for name in sorted(ObjectCode(made).functions.keys() & siblings.verified.keys()):
            # Of a function in a header of the kit there is nothing to read.
            if files.get(name, "").endswith(ours) and not name.startswith(COMPILER_MADE):
                words = words_of(known, siblings.verified[name])
                found += (*_bans(unit, request, words, name), *_pasted(text, words, name))
    return list(dict.fromkeys(found))


def check_source(stage: Stage, request: SourceRequest) -> Verdict:
    """Raises CompileError with the compiler's messages, ValueError for a request that makes no
    sense, and CompilerUnavailable."""
    image, va, size = request.image, request.va, request.size
    if size <= 0 or size % 4 or va % 4 or not image.is_executable(va):
        raise ValueError(f"{va:#x}+{size:#x} is not a function of the program")
    if request.others and not request.ltcg:
        raise ValueError("other units only count where the linker generates the code, as with /GL")
    known = KnownNames(image, with_places(image, request.known, request.places))
    words = words_of(known, (va, size))
    # Which functions of the original a unit has is only known once it is compiled, as is which one is
    # meant if nobody says it. Until then it may have any vector code, and nothing else that the lint bans.
    if bans := _bans(request.units[0], request, words if request.name else _ALL_VECTORS, request.name):
        return _refused(request, bans)
    if bans := [ban for unit in request.others for ban in _bans(unit, request, _ALL_VECTORS, "")]:
        return _refused(request, bans)
    is_c = request.units[0].is_c
    if request.ltcg:
        others = [(unit.text, unit.is_c) for unit in request.others]
        linked = stage.compile_ltcg_harness(request.source, request.flags, request.headers, is_c=is_c, others=others)
        code, compiled = LinkedCode(linked.dll, linked.map_text, linked.unit()), [linked.plain, *linked.others]
    else:
        compiled = [stage.compile(request.source, request.flags, request.headers, is_c=is_c)]
        code = ObjectCode(compiled[0].unit())
    for unit, own in zip(request.units, compiled):
        if unread := unread_headers(unit.text, unit.path, request.headers, own.headers):
            why = f"the compiler has read {', '.join(unread)}, which was not judged"
            return _refused(request, [Problem(FORCED, 0, why)])
    read = [
        preprocessed(stage, unit.text, request.flags, request.headers, unit.is_c, at)
        for at, unit in enumerate(request.units)
    ]
    texts = [text for text, _ in read]
    if bans := [
        Problem(ban.rule, ban.line, ban.text)
        for unit, (text, kit) in zip(request.units, read)
        for ban in expanded_findings(text, unit.path, unit.text, request.headers, kit.lines, request.flags)
    ]:
        return _refused(request, bans)
    made = [own.unit() for own in compiled]
    name = target_name(made[0], request, known)
    if not request.name and (bans := _bans(request.units[0], request, words, name)):
        return _refused(replace(request, name=name), bans)
    if bans := _pasted(texts[0], words, name):
        return _refused(replace(request, name=name), bans)
    verdict = verify_function(code, name, image, va, size, known)
    remade = Remade(stage, [(unit.text, unit.is_c) for unit in request.units], request.flags, request.headers, read)
    siblings = check_unit(code, made, verdict, known, verify_function, remade)
    sources = [(text.path, unit.text) for text, unit in zip(texts, request.units)]
    originals = {own: words_of(known, place) for own, place in siblings.verified.items()} | {name: words}
    if bans := pause_problems(sources, request.headers, [own.headers for own in compiled], originals, remade, code):
        return _refused(replace(request, name=name), bans)
    found = [*siblings.problems, *_beside(made, texts, request, known, siblings)]
    for own, text in zip(made, texts):
        found += extra_functions(own, name, known, text.path, {*siblings.verified, *siblings.expanded})
    evidence = dict(verdict.evidence)
    if siblings.verified:
        evidence["siblings"] = {own: f"{place:#x}" for own, (place, _) in sorted(siblings.verified.items())}
    if siblings.expanded:
        evidence["expanded"] = siblings.expanded
    if found:
        return replace(verdict, verdict=MISMATCH, problems=(*verdict.problems, *found), evidence=evidence)
    return replace(verdict, evidence=evidence)
