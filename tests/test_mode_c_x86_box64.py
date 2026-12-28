"""Tests and fault plants for the MIT box64-backed Mode C x86-32 interpreter (dp-x86-interp)."""
from __future__ import annotations

import math
import struct

import pytest

from core.broker_zword import ZWORD_DEFAULT
from modes.mode_c.cli import Backend32, Decoder
from modes.mode_c.mutants import Mutant
from modes.mode_c.oracle import OracleError, judge_mode_c
from modes.mode_c.vectors import Parameter, Vector
from modes.mode_c.x86 import BUFFER, Contract, Frame, Stub
from modes.mode_c.x86_box64 import INTERP_DEFAULT, X86Box64

VA, HELPER = 0x401000, 0x402000
requires_box64 = pytest.mark.skipif(
    not (ZWORD_DEFAULT.is_file() and INTERP_DEFAULT.is_file()),
    reason="needs Zword and dp-x86-interp binaries",
)


@pytest.fixture
def decoder(work):
    if not (ZWORD_DEFAULT.is_file() and INTERP_DEFAULT.is_file()):
        pytest.skip("needs Zword and dp-x86-interp binaries")
    return Decoder(work, x86_native=True)


def single(x: float) -> int:
    return int.from_bytes(struct.pack("<f", x), "little")


def run(decoder, code: bytes, spec: Contract, args=(), results=(), fill="junk"):
    model = decoder.model("x86_32", VA, code)
    assert isinstance(model, X86Box64)
    return model.run(Frame(Vector("dev", 0, args, results), fill, spec))


@requires_box64
@pytest.mark.parametrize("code, args, expected", [
    # fld dword [esp+4]; fsin; ret
    ("d9 44 24 04 d9 fe c3", (single(1.0),), single(math.sin(1.0))),
    # fld dword [esp+4]; fcos; ret
    ("d9 44 24 04 d9 ff c3", (single(1.0),), single(math.cos(1.0))),
    # fld dword [esp+4]; fsincos; faddp st(1); ret  (sin(x) + cos(x))
    ("d9 44 24 04 d9 fb de c1 c3", (single(0.5),), single(math.sin(0.5) + math.cos(0.5))),
    # fld dword [esp+4]; fld dword [esp+8]; fpatan; ret  (atan2(y, x))
    ("d9 44 24 04 d9 44 24 08 d9 f3 c3", (single(1.0), single(1.0)), single(math.atan2(1.0, 1.0))),
    # fld dword [esp+8]; fld dword [esp+4]; fscale; fstp st(1); ret  (x * 2^trunc(n))
    ("d9 44 24 08 d9 44 24 04 d9 fd dd d9 c3", (single(1.5), single(3.0)), single(12.0)),
    # fld dword [esp+8]; fld dword [esp+4]; fprem; fstp st(1); ret  (7.5 rem 2.0 = 1.5)
    ("d9 44 24 08 d9 44 24 04 d9 f8 dd d9 c3", (single(7.5), single(2.0)), single(1.5)),
    # fld dword [esp+4]; frndint; ret  (round 2.5 to even = 2.0)
    ("d9 44 24 04 d9 fc c3", (single(2.5),), single(2.0)),
])
def test_x87_transcendentals_and_scale(decoder, code, args, expected):
    spec = Contract("cdecl", "float", tuple(range(len(args))))
    assert run(decoder, bytes.fromhex(code), spec, args).returned == expected


@requires_box64
def test_x87_fcmov_uses_cpu_flags(decoder):
    # cmp dword [esp+4], 0; fld dword [esp+12]; fld dword [esp+8]; fcmove st(0), st(1); fstp st(1); ret
    # If arg0 == 0 -> ZF=1 -> returns arg2 (20.0f), else returns arg1 (10.0f).
    code = bytes.fromhex("83 7c 24 04 00 d9 44 24 0c d9 44 24 08 da c9 dd d9 c3")
    spec = Contract("cdecl", "float", (1, 2))
    assert run(decoder, code, spec, (0, single(10.0), single(20.0))).returned == single(20.0)
    assert run(decoder, code, spec, (1, single(10.0), single(20.0))).returned == single(10.0)


@requires_box64
def test_x87_fldcw_truncation_sequence(decoder):
    # Classic MSVC float->int truncation via fnstcw / or ah, 0x0c / fldcw / fistp / fldcw:
    # sub esp, 8; fnstcw [esp]; movzx eax, word [esp]; or ah, 0x0c; mov [esp+4], ax;
    # fldcw [esp+4]; fld dword [esp+12]; fistp dword [esp+4]; fldcw [esp]; mov eax, [esp+4]; add esp, 8; ret
    code = bytes.fromhex(
        "83 ec 08 9b d9 3c 24 0f b7 04 24 80 cc 0c 66 89 44 24 04 "
        "d9 6c 24 04 d9 44 24 0c db 5c 24 04 d9 2c 24 8b 44 24 04 83 c4 08 c3"
    )
    spec = Contract("cdecl", 32, (0,))
    assert run(decoder, code, spec, (single(3.9),)).returned == 3
    assert run(decoder, code, spec, (single(-3.9),)).returned == (-3) & 0xFFFFFFFF


@requires_box64
def test_x87_80bit_roundtrip(decoder):
    # fld tbyte [ecx]; fstp tbyte [ecx+16]; ret
    code = bytes.fromhex("db 29 db 79 10 c3")
    raw80 = bytes.fromhex("01 23 45 67 89 ab cd ef ff 3f")
    buf = raw80 + bytes(6) + bytes(16)
    trace = run(decoder, code, Contract("thiscall", 0), (buf,))
    assert bytes(trace.writes["arg0", 16 + i] for i in range(10)) == raw80


@requires_box64
def test_packed_sse_and_integer_string_ops(decoder):
    # movups xmm0, [ecx]; movups xmm1, [edx]; addps xmm0, xmm1; mulps xmm0, xmm1; movups [ecx], xmm0; ret
    code = bytes.fromhex("0f 10 01 0f 10 0a 0f 58 c1 0f 59 c1 0f 11 01 c3")
    a = struct.pack("<4f", 1.0, 2.0, 3.0, 4.0)
    b = struct.pack("<4f", 2.0, 3.0, 4.0, 5.0)
    trace = run(decoder, code, Contract("fastcall", 0), (a, b))
    out = bytes(trace.writes["arg0", i] for i in range(16))
    assert struct.unpack("<4f", out) == (6.0, 15.0, 28.0, 45.0)

    # imul / cdq / idiv / sar / cmovl:
    # mov eax, [esp+4]; imul eax, [esp+8]; cdq; idiv dword [esp+12]; sar eax, 1; ret
    int_code = bytes.fromhex("8b 44 24 04 0f af 44 24 08 99 f7 7c 24 0c d1 f8 c3")
    assert run(decoder, int_code, Contract("cdecl"), (7, 6, 3)).returned == 7

    # rep movsd (dst=ecx, src=edx, count=4 dwords):
    # push esi; push edi; mov edi, ecx; mov esi, edx; mov ecx, 4; rep movsd; pop edi; pop esi; ret
    copy_code = bytes.fromhex("56 57 89 cf 89 d6 b9 04 00 00 00 f3 a5 5f 5e c3")
    src = bytes(range(1, 17))
    trace = run(decoder, copy_code, Contract("fastcall", 0), (bytes(16), src))
    assert bytes(trace.writes["arg0", i] for i in range(16)) == src
    assert not any(home == "arg1" for home, _ in trace.writes)


@pytest.mark.plant
@requires_box64
def test_subpage_bounds_and_fail_closed_traps(decoder):
    # 1. Sub-page 4-byte read straddling end of 8-byte buffer (arg0+6..arg0+9) must fail closed.
    with pytest.raises(OracleError, match="unmapped"):
        run(decoder, bytes.fromhex("8b 41 06 c3"), Contract("thiscall"), (bytes(8),))
    # 2. Sub-page 4-byte write of ZERO straddling end of 8-byte buffer must fail closed.
    with pytest.raises(OracleError, match="unmapped"):
        run(decoder, bytes.fromhex("c7 41 06 00 00 00 00 c3"), Contract("thiscall", 0), (bytes(8),))
    # 3. Store beyond incoming stack arguments (0 args -> stack_end = SP+4; [esp+4] is out of bounds).
    with pytest.raises(OracleError, match="stack"):
        run(decoder, bytes.fromhex("c7 44 24 04 00 00 00 00 c3"), Contract("cdecl", 0), ())
    # 4. Traps: segment override fs:[0], ud2, cpuid, rdtsc, int3, divide by zero.
    for trap_hex in ("64 a1 00 00 00 00 c3", "0f 0b c3", "0f a2 c3", "0f 31 c3", "cc c3"):
        with pytest.raises(OracleError):
            run(decoder, bytes.fromhex(trap_hex), Contract("cdecl"), ())
    # idiv by 0: xor ecx, ecx; mov eax, 1; cdq; idiv ecx; ret
    with pytest.raises(OracleError, match="divide"):
        run(decoder, bytes.fromhex("31 c9 b8 01 00 00 00 99 f7 f9 c3"), Contract("cdecl"), ())


@requires_box64
def test_zero_over_zero_stack_local_matches_across_fills(decoder):
    # sub esp, 4; mov dword [esp], 0; push esp; call HELPER; add esp, 8; xor eax, eax; ret
    code = bytearray(bytes.fromhex("83 ec 04 c7 04 24 00 00 00 00 54"))
    code += b"\xe8" + struct.pack("<i", HELPER - (VA + len(code) + 5))
    code += bytes.fromhex("83 c4 08 31 c0 c3")
    spec = Contract("cdecl", stubs={HELPER: Stub("sink", 1, returns=0)})
    t_zero = run(decoder, bytes(code), spec, fill="zero")
    t_junk = run(decoder, bytes(code), spec, fill="junk")
    assert t_zero == t_junk
    assert t_zero.calls[0].arguments == ("local0",)
    assert bytes(t_zero.calls[0].memory["local0", i] for i in range(4)) == bytes(4)


@requires_box64
def test_cross_check_box64_matches_python_scalar(work):
    dec_nat = Decoder(work, x86_native=True)
    dec_py = Decoder(work, x86_native=False)
    code = bytearray(bytes.fromhex("89 11 52 51"))
    code += b"\xe8" + struct.pack("<i", HELPER - (VA + len(code) + 5))
    code += bytes.fromhex("83 c4 08 c3")
    spec = Contract("fastcall", stubs={HELPER: Stub("h", 2)})
    for fill in ("zero", "junk"):
        vec = Vector("dev", 0, (bytes(8), 0x12345678), (("h", 0x99),))
        t_nat = dec_nat.model("x86_32", VA, bytes(code)).run(Frame(vec, fill, spec))
        t_py = dec_py.model("x86_32", VA, bytes(code)).run(Frame(vec, fill, spec))
        assert t_nat == t_py


@pytest.mark.plant
@requires_box64
def test_plant_transcendental_behavioral_verdict(decoder):
    def emit(kind: str) -> bytes:
        # float f(float x): return sin(x) * 2.0f  (uses fsin + fld1 + fadd + fmulp)
        op = "d9 ff" if kind == "cos" else "d9 fe"  # fcos vs fsin
        scale = "d9 e8 d9 e8 de c1" if kind != "scale" else "d9 e8 d9 e8 d9 e8 de c1 de c1"
        return bytes.fromhex("d9 44 24 04 " + op + " " + scale + " de c9 c3")

    class TrigBackend(Backend32):
        def mutants(self, source):
            return [Mutant("arith", i, ("good", m), m) for i, m in enumerate(("cos", "scale"))]

    spec = Contract("cdecl", "float", (0,))
    backend = TrigBackend(decoder, "x86_32", VA, emit("good"), spec, [Parameter("int")], "trig", emit)
    ok = judge_mode_c(backend, "good")
    assert ok.accepted and [v for _, v in ok.mutants] == ["killed", "killed"]
    for bad in ("cos", "scale"):
        rep = judge_mode_c(backend, bad)
        assert not rep.accepted and any("returned" in f.text for f in rep.failures)
