"""Faults for the compiler fingerprinter: it must not name a compiler it cannot know, and must not
let a unit whose compiler is missing pass uncapped."""
from __future__ import annotations

import base64

from compilers import mwcc
from compilers.clues import Clue, CompilerFingerprint, combine
from compilers.fingerprint import fingerprint_functions, fingerprint_image
from compilers.msvc6 import RTM_SP3
from core.schema import RelocSite, SliceRecord
from symbols.debug_fixtures import build_elf, image
from symbols.plant_report import PlantReport, judge_plants

_CALL = b"\xe8\0\0\0\0"
_LITERAL = "??_C@_05ABCDE@hello@"  # named the way Visual C++ 6 does


def _record(code: bytes, arch: str, relocs: tuple[RelocSite, ...] = ()) -> SliceRecord:
    return SliceRecord(
        "plant", "plant", arch, "_f", 0x401000, len(code), ".text",
        base64.b64encode(code).decode("ascii"), relocs,
    )  # fmt: skip


def _variadic(calls: int, merged: bool) -> SliceRecord:
    """`calls` times: a cdecl call, then `printf`, with the first call's argument removed before
    that (SP4, SP5) or left there until after it (RTM, SP3, 7.0)."""
    code, relocs = bytearray(b"\x68\0\0\0\0"), []
    relocs.append(RelocSite(1, "IMAGE_REL_I386_DIR32", "extern", _LITERAL))
    code += b"\x83\xc4\x04"

    def call(name: str) -> None:
        relocs.append(RelocSite(len(code) + 1, "IMAGE_REL_I386_REL32", "extern", name))
        code.extend(_CALL)

    for _ in range(calls):
        code.append(0x50)  # push eax
        call("_foo")
        if not merged:
            code.extend(b"\x83\xc4\x04")
        code.append(0x50)
        call("_printf")
        code.extend(b"\x83\xc4\x08" if merged else b"\x83\xc4\x04")
    return _record(bytes(code + b"\xc3"), "x86_32", tuple(relocs))


def _words(*words: int) -> bytes:
    return b"".join(word.to_bytes(4, "big") for word in words)


# stwu; mflr; stw r0,20(r1) ... mtlr; addi; blr
_NEW_FRAME = _words(0x9421FFF0, 0x7C0802A6, 0x90010014, 0x7C0803A6, 0x38210010, 0x4E800020)
# mflr; stw r0,8(r1); stwu: how Mac OS keeps the link register
_MAC_FRAME = _words(0x7C0802A6, 0x90010008, 0x9421FFC0, 0x38210040, 0x4E800020)
_COMMENT = b"CodeWarrior\0\x02\x04\x07"


def _named(found: CompilerFingerprint) -> bool:
    return found.compiler_id != "unknown"


def _fingerprint(records: list[SliceRecord], available: bool = True) -> CompilerFingerprint:
    return fingerprint_functions(records, None, lambda _: available)


def run_compiler_plants() -> PlantReport:
    """`faults` map a name to whether the wrong answer was given."""
    noise = image(bytes(range(256)) * 4, bytes(64))
    tie = combine([Clue("msvc7.0", "msvc", 0.9, "one"), Clue("icc5.0.1", "icc", 0.9, "other")])
    missing = _fingerprint([_variadic(6, merged=True)], available=False)
    faults = {
        "noise is given a compiler": _named(fingerprint_image(noise.sections[0].data, noise)),
        "two equal clues pick one": _named(tie),
        "a missing compiler is not capped": missing.mode_cap != "mode_b",
        "RTM/SP3 uncapped without a registry":
            fingerprint_functions([_variadic(6, merged=True)]).mode_cap != "mode_b",
        "removed arguments read as RTM/SP3":
            _fingerprint([_variadic(6, merged=False)]).compiler_id == RTM_SP3,
        "four merged calls decide":
            _fingerprint([_variadic(4, merged=True)]).compiler_id == RTM_SP3,
        "two frames decide a version": bool(mwcc.code_clues(_NEW_FRAME * 2)),
        "Mac frames read as GameCube": bool(mwcc.code_clues(_MAC_FRAME * 4)),
        "a .comment outside an ELF file": bool(mwcc.comment_clues(_COMMENT)),
        "another processor is named": _named(_fingerprint([_record(_NEW_FRAME, "sh4")])),
    }
    controls = {
        "merged arguments are RTM/SP3":
            _fingerprint([_variadic(6, merged=True)]).compiler_id == RTM_SP3,
        "frame-first code is 2.4": _fingerprint(
            [_record(_NEW_FRAME, "ppc_32_be")] * 4
        ).compiler_id == mwcc.NEW,
        "a .comment names its release":
            combine(mwcc.comment_clues(build_elf({".comment": _COMMENT}))).compiler_id
            == "mwcc_2.4.7",
        "an available compiler is not capped":
            _fingerprint([_record(_NEW_FRAME * 4, "ppc_32_be")]).mode_cap is None,
    }
    return judge_plants(faults, controls)
