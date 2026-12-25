"""Judge one source file as that of an original Xbox 360 function: how it is written, what else it
defines, and the code that the period compiler makes of it."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace
from typing import Mapping, Sequence

from compilers.x360_drivers import Stage
from formats.coff_debug import function_files
from formats.object_unit import ObjectUnit
from formats.xenon_pe import SymbolOverlay, XenonImage
from matching.x360_binding import KnownNames, Problem
from matching.x360_unit import LinkedCode, ObjectCode
from matching.x360_verify import MISMATCH, REFUSED, Verdict, verify_function
from projects.x360_lint import FORCED, lint_x360
from projects.x360_text import unread_headers

EXTRA_FUNCTION = "unexpected_tu_function"
_COMPILER_MADE = ("??__E", "??__F", "??_G", "??_E", "$")


@dataclass(frozen=True)
class SourceRequest:
    """`headers` are by the name in `#include`. `name` is the decorated name of the function; it
    may be left out if the project's names or the source leave no doubt."""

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


def extra_functions(unit: ObjectUnit, name: str, known: KnownNames, path: str = "unit.cpp") -> list[Problem]:
    """Functions that the source adds to the program without the program having them.

    What a header defines is the header's, and what the compiler makes by itself is nobody's.
    """
    sections = {section.index: section for section in unit.sections}
    files, source = function_files(unit), "\\" + path.casefold().rsplit("/", 1)[-1]
    found = []
    for own, symbol in ObjectCode(unit).functions.items():
        file = files.get(own)
        is_from_header = file is not None and not file.endswith(source)
        is_made = own.startswith(_COMPILER_MADE) or file is None and sections[symbol.section_index].is_replaceable
        if own != name and not is_made and not is_from_header and known.address(own) is None:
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
    files = function_files(unit)
    free = [n for n in own if known.address(n) is None and files.get(n, "").endswith(("\\unit.cpp", "\\unit.c"))]
    candidates = here or free
    if len(candidates) != 1:
        raise ValueError(f"say which function is meant: {', '.join(candidates or own) or 'there is none'}")
    return candidates[0]


def check_source(stage: Stage, request: SourceRequest) -> Verdict:
    """Raises CompileError with the compiler's messages, ValueError for a request that makes no
    sense, and CompilerUnavailable."""
    image, va, size = request.image, request.va, request.size
    if size <= 0 or size % 4 or va % 4 or not image.is_executable(va):
        raise ValueError(f"{va:#x}+{size:#x} is not a function of the program")
    known = KnownNames(image, request.known)
    words = struct.unpack(f">{size // 4}I", image.read_va(va, size))
    bans = lint_x360(request.source, request.path, request.headers, words, request.name, request.flags).bans
    if bans:
        problems = tuple(Problem(ban.rule, ban.line, ban.text) for ban in bans)
        return Verdict(REFUSED, request.name, va, size, problems)
    is_c = request.path.casefold().endswith(".c")
    if request.ltcg:
        linked = stage.compile_ltcg_harness(request.source, request.flags, request.headers, is_c=is_c)
        unit = linked.plain.unit()
        code, compiled = LinkedCode(linked.dll, linked.map_text, unit), linked.plain
    else:
        compiled = stage.compile(request.source, request.flags, request.headers, is_c=is_c)
        unit = compiled.unit()
        code = ObjectCode(unit)
    if unread := unread_headers(request.source, request.path, request.headers, compiled.headers):
        why = f"the compiler has read {', '.join(unread)}, which was not judged"
        return Verdict(REFUSED, request.name, va, size, (Problem(FORCED, 0, why),))
    name = target_name(unit, request, known)
    verdict = verify_function(code, name, image, va, size, known)
    extra = extra_functions(unit, name, known, "unit.c" if is_c else "unit.cpp")
    if extra:
        return replace(verdict, verdict=MISMATCH, problems=(*verdict.problems, *extra))
    return verdict
