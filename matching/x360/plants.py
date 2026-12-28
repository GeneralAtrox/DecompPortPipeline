"""Faults that the Xbox 360 verifier has to refuse, each for the right reason, and correct sources
that it has to accept.

A fault is a small change to what the compiler wrote, to what the linker wrote, or to the source.
"""
from __future__ import annotations

import dataclasses
import struct
from collections.abc import Callable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from compilers.x360.drivers import staged
from formats.base import FormatError
from formats.coff_object import parse_coff_object
from formats.coff_ppc import ADDR32, REFHI, REFLO_DS, REL24, LtcgObjectError
from formats.xenon_pdata import encode_info
from formats.xenon_pe import parse_xenon_pe
from matching.x360.binding import (
    ADDRESS, BRANCH, CALLEE, CASE, CONTENT, DS_FORM, INSTRUCTION, UNWIND, WORD, KnownNames,
)  # fmt: skip
from matching.x360.confirm_plants import (
    CONFIRM_COMPILED, CONFIRM_CONTROLS, CONFIRM_FAULTS, CONFIRM_GROUPS, confirm_controls,
)  # fmt: skip
from matching.x360.eighth_plants import EIGHTH_COMPILED, EIGHTH_CONTROLS, EIGHTH_FAULTS
from matching.x360.fifth_plants import FIFTH_CONTROLS, FIFTH_FAULTS, FIFTH_GROUPS, fifth_controls
from matching.x360.forged import body_faults
from matching.x360.gate_plants import GATE_COMPILED, GATE_CONTROLS, GATE_FAULTS, GATE_GROUPS, gate_controls
from matching.x360.header_plants import HEADER_COMPILED, HEADER_CONTROLS, HEADER_FAULTS
from matching.x360.kit_plants import KIT_COMPILED, KIT_CONTROLS, KIT_FAULTS
from matching.x360.pause_plants import PAUSE_COMPILED, PAUSE_CONTROLS, PAUSE_FAULTS
from matching.x360.programs import CONTROLS as PROGRAMS, OLD, Program, build_programs
from matching.x360.review_plants import REVIEW_CONTROLS, REVIEW_FAULTS, REVIEW_GROUPS, forged_controls
from matching.x360.seventh_plants import SEVENTH_COMPILED, SEVENTH_CONTROLS, SEVENTH_FAULTS
from matching.x360.sixth_plants import SIXTH_COMPILED, SIXTH_CONTROLS, SIXTH_FAULTS
from matching.x360.source import EXTRA_FUNCTION, check_source
from matching.x360.code import CompiledFunction
from matching.x360.unit import ObjectCode
from matching.x360.switch_plants import switch_plants
from matching.x360.unit_plants import UNIT_COMPILED, UNIT_CONTROLS, UNIT_FAULTS
from matching.x360.verify import Verdict, verify_function
from projects.x360.lint import DUPLICATE_TYPE, FORCED
from symbols.plant_report import PlantReport, judge_plants

FAULTS = {
    "F01": "high bit of a VMX128 register",
    "F02": "scalar opcode, record bit, branch hint, compare form",
    "F03": "one bit of a float or vector constant",
    "F04": "branch distance without the place of the branch",
    "F05": "neighbouring register save routine",
    "F06": "address off by a carry or by some bytes",
    "F07": "lwa in place of ld",
    "F08": "two cases of a switch exchanged",
    "F09": "unwind record",
    "F10": "address or offset in the wrong byte order",
    "F11": "out-of-date image base",
    "F12": "object of /GL given as ordinary code",
    "F13": "extra function, or a type that a header already has",
    "F14": "emitted opcodes, assembler, vector intrinsics on scalar code",
    **REVIEW_FAULTS,
    **GATE_FAULTS,
    **CONFIRM_FAULTS,
    **FIFTH_FAULTS,
    **SIXTH_FAULTS,
    **UNIT_FAULTS,
    **SEVENTH_FAULTS,
    **PAUSE_FAULTS,
    **KIT_FAULTS,
    **HEADER_FAULTS,
    **EIGHTH_FAULTS,
    "F68": "unbounded or invalid Xenon switch table",
    "F69": "missing, zero or partial final word of a declared body",
}
CONTROLS = {
    **PROGRAMS, **REVIEW_CONTROLS, **GATE_CONTROLS, **CONFIRM_CONTROLS, **FIFTH_CONTROLS, **SIXTH_CONTROLS,
    **UNIT_CONTROLS, **SEVENTH_CONTROLS, **PAUSE_CONTROLS, **KIT_CONTROLS, **HEADER_CONTROLS,
    **EIGHTH_CONTROLS,
    "C41": "bounded byte, halfword and word tables on both branch edges",
}  # fmt: skip


@dataclass(frozen=True)
class Outcome:
    """`wanted` is any of the reasons that are right; `found` is what the verifier gave."""

    variant: str
    wanted: frozenset[str]
    found: frozenset[str]

    @property
    def refused(self) -> bool:
        return bool(self.wanted & self.found)


@dataclass(frozen=True)
class X360PlantResult:
    report: PlantReport
    faults: Mapping[str, tuple[Outcome, ...]]
    controls: Mapping[str, str]  # {name: verdict, with the reasons where it is a refusal}

    @property
    def passed(self) -> bool:
        return self.report.passed

    def as_json(self) -> dict:
        return {
            "passed": self.passed,
            "faults": {
                name: {
                    "what": FAULTS[name],
                    "rejected": name not in self.report.survived,
                    "variants": {o.variant: sorted(o.found) for o in outcomes},
                }
                for name, outcomes in self.faults.items()
            },
            "controls": {n: {"what": CONTROLS[n], "verdict": v} for n, v in self.controls.items()},
        }


class _Object:
    """An object file whose bytes can be changed at places that its own tables give."""

    def __init__(self, program: Program) -> None:
        self.program, self.data = program, bytearray(program.candidate)
        self.unit = parse_coff_object(program.candidate, "", "")
        self.function: CompiledFunction = ObjectCode(self.unit).function(program.request.name)
        self._sections = {section.index: section for section in self.unit.sections}

    def place(self, offset: int) -> int:
        """Where an offset of the function is in the file."""
        return self._sections[self.function.section].file_offset + self.function.start + offset

    def field(self, kind: str, name: str = "") -> int:
        """The offset of the first field of a kind, and maybe with a target."""
        return next(f.offset for f in self.function.fields if f.kind == kind and name in f.target.name)

    def word(self, at: int) -> int:
        return struct.unpack_from(">I", self.data, at)[0]

    def flip(self, at: int, bits: int) -> bytes:
        self.data[at : at + 4] = struct.pack(">I", self.word(at) ^ bits)
        return bytes(self.data)

    def symbol(self, name: str) -> int:
        """Where the contents of a variable are in the file."""
        found = next(s for s in self.unit.symbols if s.name.startswith(name) and s.section_index)
        return self._sections[found.section_index].file_offset + found.offset

    def relocation(self, section: int, offset: int) -> int:
        """Where the record of a relocation is in the file."""
        header = struct.unpack_from("<8s6I2HI", self.data, 20 + 40 * (section - 1))
        start, count = header[5], header[7]
        rows = (start + 10 * index for index in range(count))
        return next(at for at in rows if struct.unpack_from("<I", self.data, at)[0] == offset)


def _kinds(program: Program, data: bytes, image=None) -> frozenset[str]:
    """What the verifier says of a changed object, or of the right one against a changed image."""
    request = program.request
    image = image or request.image
    known = KnownNames(image, request.known)
    try:
        code = ObjectCode(parse_coff_object(data, "", ""))
        return verify_function(code, request.name, image, request.va, request.size, known).kinds
    except LtcgObjectError:
        return frozenset({"LtcgObjectError"})


def _find(words: tuple[int, ...], accept: Callable[[int], bool]) -> int:
    return 4 * next(index for index, word in enumerate(words) if accept(word))


def _words(made: _Object) -> tuple[int, ...]:
    code = made.function.code
    return struct.unpack(f">{len(code) // 4}I", code)


def _instructions(programs: Mapping[str, Program]) -> Iterator[tuple[str, str, frozenset, frozenset]]:
    vector, scalar, switch = programs["C02"], programs["C01"], programs["C03"]
    is_binary = lambda word: word >> 26 == 5 and word & 0x210  # noqa: E731
    for variant, bit in (("target +64", 8), ("target +32", 4), ("source B +32", 1), ("source A +64", 0x400)):
        made = _Object(vector)
        data = made.flip(made.place(_find(_words(made), is_binary)), bit)
        yield "F01", variant, {INSTRUCTION}, _kinds(vector, data)
    changes = (
        (scalar, "fmadds to fmadd", lambda w: w >> 26 == 59 and w & 0x3E == 0x3A, 4 << 26),
        (scalar, "record bit", lambda w: w >> 26 == 31 and not w & 1, 1),
        (scalar, "branch hint", lambda w: w >> 26 == 16, 1 << 21),
        (switch, "cmplwi to cmpwi", lambda w: w >> 26 == 10, 1 << 26),
    )
    for program, variant, accept, bits in changes:
        made = _Object(program)
        data = made.flip(made.place(_find(_words(made), accept)), bits)
        yield "F02", variant, {INSTRUCTION}, _kinds(program, data)
    made = _Object(scalar)
    data = made.flip(made.place(made.field(REFLO_DS)), 2)
    yield "F07", "ld to lwa", {DS_FORM}, _kinds(scalar, data)


def _addresses(programs: Mapping[str, Program]) -> Iterator[tuple[str, str, frozenset, frozenset]]:
    scalar, vector, switch = programs["C01"], programs["C02"], programs["C03"]
    for program, name, at in ((scalar, "__real@3f800000", 0), (vector, "__vmx@", 8)):
        made = _Object(program)
        yield "F03", name, {CONTENT}, _kinds(program, made.flip(made.symbol(name) + at, 1))

    made = _Object(scalar)
    offset = made.field(REL24, "measure")
    word = made.word(made.place(offset))
    biased = word & ~0x03FFFFFC | word - offset & 0x03FFFFFC
    yield "F04", "call", {BRANCH}, _kinds(scalar, made.flip(made.place(offset), word ^ biased))

    for prefix in (b"__savegprlr_", b"__restgprlr_"):
        made = _Object(scalar)
        at = made.data.index(prefix) + len(prefix)
        made.data[at : at + 2] = b"%d" % (int(made.data[at : at + 2]) + 1)
        yield "F05", prefix.decode(), {CALLEE}, _kinds(scalar, bytes(made.data))

    # g_state + 0x8000 has another upper half than g_state + 0x7FFC.
    made = _Object(scalar)
    at = made.place(made.field(REFHI, "g_state"))
    yield "F06", "carry left out", {ADDRESS}, _kinds(scalar, made.flip(at, 1))
    made = _Object(scalar)
    offset = made.field(REFHI, "g_state")
    row = made.relocation(made.function.section, made.function.start + offset) + 10
    (half,) = struct.unpack_from("<I", made.data, row + 4)
    struct.pack_into("<I", made.data, row + 4, half ^ 0x8000)
    yield "F06", "PAIR", {ADDRESS}, _kinds(scalar, bytes(made.data))
    other = dataclasses.replace(scalar.request, source=scalar.request.source.replace("0x7FFC", "0x8000"))
    with staged(scalar.compiler) as stage:
        yield "F06", "0x8000 for 0x7FFC", {ADDRESS, INSTRUCTION}, check_source(stage, other).kinds

    made = _Object(switch)
    cases = [f.offset for f in made.function.fields if f.kind == ADDR32]
    rows = [made.relocation(made.function.section, made.function.start + cases[i]) for i in (3, 4)]
    symbols = [made.data[row + 4 : row + 8] for row in rows]
    words = [made.word(made.place(cases[i])) for i in (3, 4)]
    for row, symbol in zip(rows, reversed(symbols)):
        made.data[row + 4 : row + 8] = symbol
    for i, word in zip((3, 4), reversed(words)):
        struct.pack_into(">I", made.data, made.place(cases[i]), word)
    yield "F08", "cases 3 and 4", {CASE}, _kinds(switch, bytes(made.data))

    made = _Object(scalar)
    at = made.symbol("?g_picks@@") + 4
    made.data[at : at + 4] = made.data[at : at + 4][::-1]
    yield "F10", "offset of an address", {WORD}, _kinds(scalar, bytes(made.data))
    made = _Object(scalar)
    at = made.symbol("__real@3f800000")
    made.data[at : at + 4] = made.data[at : at + 4][::-1]
    yield "F10", "constant", {CONTENT}, _kinds(scalar, bytes(made.data))


def _records(programs: Mapping[str, Program]) -> Iterator[tuple[str, str, frozenset, frozenset]]:
    scalar = programs["C01"]
    request, image = scalar.request, scalar.request.image
    entry = image.pdata.at(request.va)
    index = image.pdata.begins.index(request.va)
    changes = {
        "exception flag": {"exception_flag": True},
        "prolog bytes": {"prolog_bytes": entry.prolog_bytes + 4},
        "function bytes": {"function_bytes": entry.function_bytes - 4},
    }
    begins, infos = tuple(image.pdata.begins), tuple(image.pdata.infos)
    for variant, change in changes.items():
        info = encode_info(dataclasses.replace(entry, **change))
        table = dataclasses.replace(image.pdata, infos=(*infos[:index], info, *infos[index + 1 :]))
        yield "F09", variant, {UNWIND}, _kinds(scalar, scalar.candidate, dataclasses.replace(image, pdata=table))
    without = dataclasses.replace(
        image.pdata, begins=begins[:index] + begins[index + 1 :], infos=infos[:index] + infos[index + 1 :]
    )
    yield "F09", "no record", {UNWIND}, _kinds(scalar, scalar.candidate, dataclasses.replace(image, pdata=without))

    stale = stale_base(scalar.linked.dll)
    found = set()
    if parse_xenon_pe(stale).effective_image_base == image.effective_image_base:
        found.add("rebased")
    try:
        parse_xenon_pe(stale, image_base=0x00400000)
    except FormatError:
        found.add("FormatError")
    # Both have to hold: the right base is found, and the header's own is refused.
    yield "F11", "header says 0x00400000", {"both"}, {"both"} if len(found) == 2 else found
    with staged(scalar.compiler) as stage:
        made = stage.compile(request.source, [*request.flags, "/GL"], request.headers)
    yield "F12", "/GL object", {"LtcgObjectError"}, _kinds(scalar, made.data)
    for name, data in {
        "short header": made.data[:31], "no payload": made.data[:32],
        "zero SizeOfData": made.data[:28] + bytes(4) + made.data[32:],
        "oversized SizeOfData": made.data[:28] + struct.pack("<I", 0xffffffff) + made.data[32:],
    }.items():
        malformed = dataclasses.replace(made, data=data)
        refused = set()
        try:
            malformed.unit()
        except LtcgObjectError:
            pass
        except FormatError:
            if not malformed.is_ltcg:
                refused.add("invalid header")
        yield "F12", name, {"invalid header"}, refused


def stale_base(dll: bytes) -> bytes:
    """The program as it lies in memory, with the image base that its header had before the program
    was moved: the state in which Kameo and Full Auto are."""
    pe = struct.unpack_from("<I", dll, 0x3C)[0]
    count, optional = struct.unpack_from("<H", dll, pe + 6)[0], struct.unpack_from("<H", dll, pe + 20)[0]
    headers = [pe + 24 + optional + 40 * index for index in range(count)]
    rows = [struct.unpack_from("<4I", dll, at + 8) for at in headers]  # size, rva, raw size, raw
    memory = bytearray(max(rva + max(size, raw) for size, rva, raw, _ in rows))
    first = min(raw for _, _, size, raw in rows if size)
    memory[:first] = dll[:first]
    for size, rva, raw_size, raw in rows:
        used = min(size, raw_size) or raw_size
        memory[rva : rva + used] = dll[raw : raw + used]
    struct.pack_into("<I", memory, pe + 24 + 28, 0x00400000)
    return bytes(memory)


_VECTOR_BODY = "    XMVECTOR forced = __vmsum4fp(__lvx(shapes, 0), __lvx(shapes, 0));\n    __stvx(forced, this, 0);\n"


def _sources(programs: Mapping[str, Program]) -> Iterator[tuple[str, str, frozenset, frozenset]]:
    request = programs["C01"].request
    opening = "    int found = 0;\n"
    helper = "int helper_hack(int value) { return value * 3; }\n"
    changes = (
        ("F13", "global helper", {EXTRA_FUNCTION}, request.source + helper),
        ("F13", "static helper", {EXTRA_FUNCTION}, request.source.replace(
            "extern int g_total;", "extern int g_total;\n__declspec(noinline) static " + helper
        ).replace("found & 1", "helper_hack(found) & 1")),
        ("F13", "type of a header", {DUPLICATE_TYPE}, request.source.replace(
            '#include "crowd.h"\n', '#include "crowd.h"\nnamespace own { struct Shape { int kind; float weight; }; }\n')),
        ("F14", "__emit", {"raw-bytes"}, request.source.replace(opening, opening + "    __emit(0x4e800020);\n")),
        ("F14", "__asm", {"assembler"}, request.source.replace(opening, opening + "    __asm { nop }\n")),
        ("F14", "code in an array", {"raw-bytes"}, request.source + (
            "static const unsigned long blob[4] = { 0x7d8802a6, 0x38600000, 0x60000000, 0x4e800020 };\n")),
        ("F14", "vector intrinsic", {FORCED}, "#include <xtl.h>\n" + request.source.replace(opening, opening + _VECTOR_BODY)),
    )  # fmt: skip
    with staged(programs["C01"].compiler) as stage:
        for name, variant, wanted, source in changes:
            assert source != request.source
            yield name, variant, wanted, check_source(stage, dataclasses.replace(request, source=source)).kinds


def run_x360_plants(programs: Mapping[str, Program] | None = None) -> X360PlantResult:
    """Compiles with 14.00.2110 and 16.00.11886, two runs at a time. Raises CompilerUnavailable where
    one of them is not installed: a gate that cannot run has not passed."""
    programs = programs or build_programs()
    own_groups = (_instructions, _addresses, _records, _sources)
    groups = (*own_groups, *REVIEW_GROUPS, *GATE_GROUPS, *CONFIRM_GROUPS, *FIFTH_GROUPS)

    def told(verdict: Verdict) -> str:
        reasons = "; ".join(f"{p.kind} at {p.offset:#x}: {p.message}" for p in verdict.problems)
        return f"{verdict.verdict}: {reasons}" if reasons else verdict.verdict

    def controls_of(is_old: bool) -> dict[str, str]:
        found = {}
        for name, program in programs.items():
            if (program.compiler.compiler_id == OLD) != is_old:
                continue
            with staged(program.compiler) as stage:
                found[name] = told(check_source(stage, program.request))
        return found

    with ThreadPoolExecutor(max_workers=4) as pool:
        apart = (
            *GATE_COMPILED.values(), *CONFIRM_COMPILED, *SIXTH_COMPILED, *UNIT_COMPILED, *SEVENTH_COMPILED, *PAUSE_COMPILED,
            *KIT_COMPILED, *HEADER_COMPILED, *EIGHTH_COMPILED,
        )  # fmt: skip
        compiled = [pool.submit(own) for own in apart]
        others = [pool.submit(own, programs) for own in (gate_controls, confirm_controls, fifth_controls)]
        parts = [pool.submit(lambda group=group: list(group(programs))) for group in groups]
        judged = [pool.submit(controls_of, is_old) for is_old in (True, False)]
        rows = [row for part in parts for row in part.result()]
        controls = dict(sorted(item for part in judged for item in part.result().items()))
        verdicts_of: dict[str, list[Verdict]] = {n: list(v) for n, v in forged_controls().items()}
        for part in compiled:
            more, own = part.result()
            rows += more
            for name, verdicts in own.items():
                verdicts_of.setdefault(name, []).extend(verdicts)
        for other in others:
            verdicts_of |= other.result()
    for name, verdicts in sorted(verdicts_of.items()):
        controls[name] = next((told(v) for v in verdicts if not v.accepted), told(verdicts[0]))
    switches, errors = switch_plants()
    rows.extend(switches)
    rows.extend(body_faults())
    controls["C41"] = ", ".join(errors) if errors else "MATCH_EXACT"
    faults: dict[str, list[Outcome]] = {name: [] for name in FAULTS}
    for name, variant, wanted, found in rows:
        faults[name].append(Outcome(variant, frozenset(wanted), frozenset(found)))
    report = judge_plants(
        {name: not all(o.refused for o in outcomes) or not outcomes for name, outcomes in faults.items()},
        {name: verdict in ("MATCH_EXACT", "MATCH_LTCG_HARNESS") for name, verdict in controls.items()},
    )
    return X360PlantResult(report, {n: tuple(o) for n, o in faults.items()}, controls)
