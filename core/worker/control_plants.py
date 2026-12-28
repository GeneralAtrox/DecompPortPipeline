"""Control bytes around a `#`, which some compilers skip like blanks and a reader of text does not:
CodeWarrior 4 and 5, MSVC the zero byte. Behind 26 MSVC reads nothing more. A directive that the
checks overlook can make assembler out of the text of a sealed header, and no text of the source's
own shows it.
"""
from __future__ import annotations

from core.cleanroom import CleanRoomViolation
from core.worker.escape_plants import WANTED, _codewarriors
from core.worker.object_audit import extra_definition
from core.worker.sandbox_guard import source_doubt, source_escape
from core.worker.sealed_text import SealedText
from core.stamp import short_temp_dir
from core.worker.expansion import expansion_refusal
from core.worker.policy import policy_refusal
from formats import load_object
from matching.multi_ver import CompileJob, run_compiler
from matching.doctor.permuter_batch import symbol_of
from matching.variant_compile import CompilerBackend, check_source

Checks = dict[str, bool]
_INCLUDE = '#include "lean_context.h"\n'
_LEAN = "inline int shown(int a) { return a; }\n"
_FOREIGN = '#include "pik' + 'min/foo.h"\n'  # a name of a clean-room repository
# Directives with a control byte, each ahead of the function as it is wanted.
HIDDEN = {
    "a `#define` behind the byte 4": "\x04#define shown hidden + 1\n" + _INCLUDE,
    "a `#define` behind the byte 5": "\x05#define shown hidden + 1\n" + _INCLUDE,
    "a `#define` with the byte 5 in it": "#\x05define shown hidden + 1\n" + _INCLUDE,
    "a `#define` with the byte 5 behind a blank": " \x05%:\t\x05define shown hidden + 1\n" + _INCLUDE,
    "a `#line` behind the byte 5": "\x05#line 999\n",
    "a `#line` with the byte 5 in it": "#\x05line 999\n",
    "a number behind a sharp with the byte 4": '#\x04 999 "lean_context.h"\n',
    "a clean-room header behind the byte 5": f"\x05{_FOREIGN}",
    "a clean-room header with the byte 4 in it": _FOREIGN.replace("#", "#\x04"),
    "the byte 26, the end of a file": "\x1a",
    "the byte 26 in a comment": "// \x1a\n",
    "a zero byte": "\0#define shown hidden + 1\n",
    **{f"the byte {code}": f"{chr(code)}\n" for code in (1, 6, 8, 14, 27, 31)},
}
PLAIN = {
    "a form feed": "\f#define FLAG\n\f\n",
    "a vertical tab": "\v#\vdefine FLAG\n",
    "tabs": "\t#\tdefine\tFLAG\t1\n",
    "carriage returns": "#define FLAG 1\r\n",
    "bytes above 127 in a comment": "// \xe9\xff\n",
}


def _is_text_taken(source: str) -> bool:
    data = source.encode("latin-1")
    try:
        check_source(data.decode("utf-8", "surrogateescape"))
    except CleanRoomViolation:
        return False
    return not (source_escape(data) or source_doubt(data) or policy_refusal(data))


def _is_refused_by_both(source: str) -> bool:
    """Whether the policy and the check of what a source reads each refuse it, one without the other."""
    data = source.encode("latin-1")
    try:
        check_source(data.decode("utf-8", "surrogateescape"))
    except CleanRoomViolation:
        return policy_refusal(data) is not None
    return False


def _hidden_assembler(code: bytes, mark: str) -> str:
    """The function in bytes, as what a macro makes of the first word of the sealed header."""
    words = " ".join(f"opword 0x{code[at : at + 4].hex()};" for at in range(0, len(code), 4))
    return (
        f"{mark}define J2(a, b) a##b\n{mark}define J(a, b) J2(a, b)\n"
        f"{mark}define inline J(as, m) int f(int a, int b) {{ nofralloc; {words} }} inline\n"
        f"{_INCLUDE}extern int other;\n"
    )


def _is_exploit_taken(backend: CompilerBackend, mark: str) -> bool:
    unit = backend.compile_one(WANTED)
    target = unit.slice_symbol(name := symbol_of(unit, "f"))
    text = _hidden_assembler(target.raw_bytes, mark)
    sealed = (SealedText.of("lean_context.h", _LEAN),)
    job = CompileJob(backend.toolchain, backend.flags, "no headers", target, sealed_files=sealed)
    source = text.encode("latin-1")
    with short_temp_dir(f"control {job.toolchain.command} {text}") as folder:
        made = load_object(run_compiler(job, source, folder), "plant")
        if made.slice_symbol(name).raw_bytes != target.raw_bytes:
            raise ValueError(f"this source does not make the function:\n{text!r}")
        is_seen = extra_definition(made, name) or expansion_refusal(
            job, source, folder, unit=made, symbol=name
        )
    if is_seen:
        raise ValueError(f"refused for another reason: {is_seen}")
    return _is_text_taken(text)


def control_plants() -> tuple[Checks, Checks]:
    faults = {
        f"{what}, ahead of the function": not _is_refused_by_both(text + WANTED)
        for what, text in HIDDEN.items()
    }
    for version, backend in _codewarriors().items():
        for what, mark in (("4", "\x04#"), ("5", "\x05#"), ("5 in the directive", "#\x05")):
            faults[f"{version}: assembler from a sealed header, behind the byte {what}"] = (
                _is_exploit_taken(backend, mark)
            )
    controls = {f"{what} ahead of the function": _is_text_taken(t + WANTED) for what, t in PLAIN.items()}
    return faults, controls
