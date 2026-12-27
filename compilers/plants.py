"""Faults for the compiler fingerprinter: it must not name a compiler it cannot know, and must not
let a unit whose compiler is missing pass uncapped."""
from __future__ import annotations

import base64

from compilers import mwcc
from compilers.clues import Clue, CompilerFingerprint, combine
from compilers.fingerprint import fingerprint_functions, fingerprint_image
from compilers.msvc6 import RTM_SP3
from compilers.sh2_drivers import FIXED_FLAGS, Sh2Compiler, check_flags
from core.schema import RelocSite, SliceRecord
from symbols.debug_fixtures import build_elf, image
from symbols.plant_report import PlantReport, judge_plants

_CALL = b"\xe8\0\0\0\0"
_LITERAL = "??_C@_05ABCDE@hello@"  # named the way Visual C++ 6 does
_SLOT = 0x8A935C


def _record(code: bytes, arch: str, relocs: tuple[RelocSite, ...] = ()) -> SliceRecord:
    return SliceRecord(
        "plant", "plant", arch, "_f", 0x401000, len(code), ".text",
        base64.b64encode(code).decode("ascii"), relocs,
    )  # fmt: skip


def _variadic(calls: int, merged: bool, literal: bool = True) -> SliceRecord:
    """`calls` times: a cdecl call, then `printf`, with the first call's argument removed before
    that (SP4, SP5) or left there until after it (RTM, SP3, 7.0)."""
    code, relocs = bytearray(b"\x68\0\0\0\0"), []
    text = _LITERAL if literal else "_some_data"
    relocs.append(RelocSite(1, "IMAGE_REL_I386_DIR32", "extern", text))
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


def _linked(calls: int, merged: bool) -> SliceRecord:
    """The same code cut from a linked program: no names, and `printf` is an import whose address
    stays in `ebp`."""
    code = bytearray(b"\x8b\x2d" + _SLOT.to_bytes(4, "little"))  # mov ebp, [slot]
    for _ in range(calls):
        code += b"\x50\xff\xd5" + (b"" if merged else b"\x83\xc4\x04")  # push eax; call ebp
        code += b"\x50\xff\xd5" + (b"\x83\xc4\x08" if merged else b"\x83\xc4\x04")
    return _record(bytes(code + b"\xc3"), "x86_32")


def _in_program(record: SliceRecord, *linked: str) -> str:
    """The verdict on a unit of a program that is mostly SP5, and linked from these compilers."""
    program = CompilerFingerprint(
        "msvc6.5_sp5", "msvc", 0.9, ("planted",), linked=linked, variadic_imports=(_SLOT,)
    )
    return fingerprint_functions([record], program, lambda _: True).compiler_id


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
    shc = Sh2Compiler("probe", "shc", ())
    dreamcast = shc.dreamcast_flags()
    check_flags(dreamcast)
    try:
        Sh2Compiler("probe", "gnu_sh", ()).dreamcast_flags()
    except ValueError:
        accepted_gnu = False
    else:
        accepted_gnu = True
    faults = {
        "Dreamcast SHC flags for GNU C": accepted_gnu,
        "SH-2 target in Dreamcast flags": bool(set(dreamcast) & {"-cpu=sh2", "-endian=big"}),
        "noise is given a compiler": _named(fingerprint_image(noise.sections[0].data, noise)),
        "two equal clues pick one": _named(tie),
        "a missing compiler is not capped": missing.mode_cap != "mode_b",
        "RTM/SP3 uncapped without a registry":
            fingerprint_functions([_variadic(6, merged=True)]).mode_cap != "mode_b",
        "removed arguments read as RTM/SP3":
            _fingerprint([_variadic(6, merged=False)]).compiler_id == RTM_SP3,
        "four merged calls decide":
            _fingerprint([_variadic(4, merged=True)]).compiler_id == RTM_SP3,
        "a program made by SP5 proves 6.0 for a unit without literals":
            _in_program(_variadic(6, merged=True, literal=False), "msvc6.5_sp5") == RTM_SP3,
        "7.0 beside RTM/SP3 is not told apart":
            _in_program(_linked(6, merged=True), RTM_SP3, "msvc7.0") == RTM_SP3,
        "a linked unit that removes its arguments":
            _in_program(_linked(6, merged=False), RTM_SP3) == RTM_SP3,
        "two frames decide a version": bool(mwcc.code_clues(_NEW_FRAME * 2)),
        "Mac frames read as GameCube": bool(mwcc.code_clues(_MAC_FRAME * 4)),
        "a .comment outside an ELF file": bool(mwcc.comment_clues(_COMMENT)),
        "another processor is named": _named(_fingerprint([_record(_NEW_FRAME, "sh4")])),
    }
    controls = {
        "default SHC target": FIXED_FLAGS["shc"] == ("-cpu=sh2", "-endian=big"),
        "Dreamcast SHC target and optional alignment": dreamcast[:2] == ("-cpu=sh4", "-endian=little")
        and shc.dreamcast_flags(align16=True) == (*dreamcast, "-align16"),
        "merged arguments are RTM/SP3":
            _fingerprint([_variadic(6, merged=True)]).compiler_id == RTM_SP3,
        "a linked unit without names is RTM/SP3":
            _in_program(_linked(6, merged=True), "msvc6.5_sp5", RTM_SP3) == RTM_SP3,
        "of these compilers only 7.0 was linked":
            _in_program(_linked(6, merged=True), "msvc6.5_sp5", "msvc7.0") == "msvc7.0",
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
