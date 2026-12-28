"""Actual Zword decode pages, Win32 and MIPS calling conventions and behavioral proof gates."""
from __future__ import annotations

import argparse
import json
import struct

import pytest

from core.broker_zword import ZWORD_DEFAULT
from core.schema import RelocSite
from modes.mode_c.cli import Backend32, Decoder, add_mode_c_command, behavioral_verdict, linked_object, run_mode_c
from modes.mode_c.mips import linked_mips, locations
from modes.mode_c.oracle import OracleError, judge_mode_c
from modes.mode_c.vectors import Parameter, Vector
from modes.mode_c.x86 import BUFFER, Contract, Frame, Stub
from modes.mode_c.plants_mode_c_x86_mips import HELPER, VA, mips, x86
from tests.binary_fixtures import COFF_TEXT, Sec, Sym, coff_object, elf_file

requires_zword = pytest.mark.skipif(not ZWORD_DEFAULT.is_file(), reason="needs Zword binary")


@pytest.fixture
def decoder(work):
    if not ZWORD_DEFAULT.is_file():
        pytest.skip("needs Zword binary")
    return Decoder(work)


def words(*values):
    return struct.pack(f"<{len(values)}I", *values)


def run(decoder, code, spec, args, arch="x86_32", results=()):
    model = decoder.model(arch, VA, code)
    return model.run(Frame(Vector("dev", 0, args, results), "junk", spec))


@pytest.mark.plant
@requires_zword
def test_proof_gate_and_json(work, capsys):
    parser = argparse.ArgumentParser()
    command = add_mode_c_command(parser.add_subparsers())
    output = work / "verdict.json"
    args = parser.parse_args(["mode-c", "--plant", "--output", str(output)])
    assert run_mode_c(args, command) == 0
    data = json.loads(output.read_bytes())
    assert data == json.loads(capsys.readouterr().out)
    assert data["mode"] == "C" and data["passed"] and data["controls"] == 5
    assert data["rejected"] == data["planted"] == 29 and not data["survived"]


@pytest.mark.parametrize("abi, code, args, expected, pop", [
    ("__cdecl", "55 8b ec 8b 45 08 5d c3", (71,), 71, 0),
    ("__stdcall", "8b 44 24 08 c2 08 00", (11, 22), 22, 8),
    ("__thiscall", "8b 01 03 44 24 04 c2 04 00", (words(32), 10), 42, 4),
    ("__fastcall", "8d 04 11 03 44 24 04 c2 04 00", (1, 2, 8), 11, 4),
])
def test_win32_frames(decoder, abi, code, args, expected, pop):
    trace = run(decoder, bytes.fromhex(code), Contract(abi), args)
    assert trace.returned == expected and dict(trace.extra)["cleanup"] == pop


@pytest.mark.parametrize("code", ["43", "46", "47", "45", "50", "c2 04 00"])
def test_wrong_preservation_or_cleanup(decoder, code):
    with pytest.raises(OracleError, match="stack|saved"):
        run(decoder, bytes.fromhex("31 c0 " + code + " c3"), Contract("cdecl"), ())


def test_x87_and_fastcall_scalar(decoder):
    spec = Contract("fastcall", "float", (1,))
    assert run(decoder, bytes.fromhex("d9 44 24 04 c2 04 00"), spec, (1, 0x80000000, 3)).returned == 0x80000000
    with pytest.raises(OracleError, match="st\\(0\\)"):
        run(decoder, bytes.fromhex("c2 04 00"), spec, (1, 2, 3))


def test_mips_arg_banks_and_slot(decoder):
    assert list(locations("o32", 5, (0, 1, 3))) == [("f", 12), ("f", 14), ("r", 6), ("r", 7), ("stack", 16)]
    assert list(locations("eabi32", 17, range(8))) == (
        [("f", i) for i in range(12, 20)] + [("r", i) for i in range(4, 12)] + [("stack", 0)])
    # O32 fifth argument from caller stack and the actual return increment in the delay slot.
    code = words(0x8FA20010, 0x03E00008, 0x24420001)
    assert run(decoder, code, Contract("o32"), (0, 0, 0, 0, 20), "mips32").returned == 21
    fp = words(0x03E00008, 0x46009806)  # mov.s f0,f19
    spec = Contract("eabi32", "float", tuple(range(8)))
    assert run(decoder, fp, spec, tuple(range(8)), "r5900").returned == 7


def test_call_sees_slot_and_pre_call_memory(decoder):
    code = mips("good").replace(words(0x0C000000 | HELPER >> 2, 0), words(0x0C000000 | HELPER >> 2, 0x24A50001))
    spec = Contract("eabi32", stubs={HELPER: Stub("helper", 2)})
    trace = run(decoder, code, spec, (bytes(8), 13), "r5900", (("helper", 0),))
    assert trace.calls[0].arguments[1] == 14
    assert trace.calls[0].memory["arg0", 0] == 13


@pytest.mark.parametrize("register", [*range(16, 24), 28, 29, 31])
def test_mips_callee_preservation_in_return_slot(decoder, register):
    code = words(0x24020001, 0x03E00008, 0x24000000 | register << 16)
    with pytest.raises(OracleError, match="changed saved"):
        run(decoder, code, Contract("o32"), (), "mips32")


def test_relocated_mips_globals_and_jump(decoder):
    code = words(0x3C080000, 0x8D020000, 0x03E00008, 0)
    sites = [RelocSite(0, "R_MIPS_HI16", "extern", "g"), RelocSite(4, "R_MIPS_LO16", "extern", "g")]
    linked = linked_mips(code, VA, sites, {"g": 0x428000}, 0)
    assert linked[:8] == words(0x3C080043, 0x8D028000)
    spec = Contract("o32", regions={0x428000: words(99)})
    assert run(decoder, linked, spec, (), "mips32").returned == 99
    site = RelocSite(0, "R_MIPS_26", "extern", "callee")
    assert linked_mips(words(0x0C000000), VA, [site], {"callee": HELPER}, 0) == words(0x0C000000 | HELPER >> 2)
    with pytest.raises(OracleError, match="unresolved"):
        linked_mips(code, VA, sites, {}, 0)
    with pytest.raises(OracleError, match="unreachable"):
        linked_mips(words(0x0C000000), VA, [site], {"callee": 0x12340000}, 0)


@pytest.mark.parametrize("arch, abi, code", [
    ("x86_32", "cdecl", bytes.fromhex("d9 fe c3")),
    ("r5900", "eabi32", words(0x70000000, 0x03E00008, 0)),
    ("mips32", "o32", words(0x03E00008)),
    ("mips32", "o32", words(0x03E00008, 0x03E00008)),
])
def test_unsupported_never_a_pass(decoder, arch, abi, code):
    backend = Backend32(decoder, arch, VA, code, Contract(abi), [Parameter("int")], "work", lambda _: code)
    report = judge_mode_c(backend, "unsigned work(unsigned x){return x;}")
    assert not report.accepted and "no verdict" in report.reasons[0] and not report.mutants


def test_unsupported_mutant_is_not_a_kill(decoder):
    code = bytes.fromhex("8b 44 24 04 c3")
    source = "unsigned work(unsigned x){return x;}"
    backend = Backend32(decoder, "x86_32", VA, code, Contract("cdecl"), [Parameter("int")], "work",
                        lambda s: code if s == source else bytes.fromhex("0f 0b"))
    report = behavioral_verdict(backend, source)
    assert not report["behavioral_accepted"] and "mutant" in report["reasons"][0]
    assert not report["mutants"] and not report["dev_failing"]
    assert report["completed"] == {f"{who}_{fill}": 96 for who in ("original", "candidate") for fill in backend.fills}


def test_wrong_original_junk_is_rejected(decoder):
    backend = Backend32(decoder, "x86_32", VA, x86("junk"), Contract("fastcall", stubs={HELPER: Stub("h", 2)}),
                        (Parameter("buffer", size=8), Parameter("int")), "work", x86)
    report = judge_mode_c(backend, "good")
    assert not report.accepted and "original itself reads" in report.reasons[0]


@pytest.mark.parametrize("ee", [True, False])
def test_linked_objects_and_external_call(work, decoder, ee):
    symbols = [Sym("work", 1, is_function=True), Sym("external", 0)]
    if ee:
        code = mips("good").replace(words(0x0C000000 | HELPER >> 2), words(0x0C000000))
        data = elf_file([Sec(".text", code, 6, ((12, "external", 4, 0),))], symbols, machine=8)
        arch, abi = "r5900", "eabi32"
    else:
        code = x86("good")
        code = code[:5] + bytes(4) + code[9:]
        data = coff_object([Sec(".text", code, COFF_TEXT, ((5, 1, 20),))], symbols)
        arch, abi = "x86_32", "fastcall"
    path = work / ("work.o" if ee else "work.obj")
    path.write_bytes(data)
    with pytest.raises(OracleError, match="unresolved"):
        linked_object(path, "work", arch, VA, {}, 0)
    linked = linked_object(path, "work", arch, VA, {"external": HELPER}, 0)
    spec = Contract(abi, stubs={HELPER: Stub("helper", 2)})
    trace = run(decoder, linked, spec, (bytes(8), 123), arch, (("helper", 27),))
    assert trace.calls[0].arguments == (BUFFER, 123)


def test_patched_inputs_must_still_be_distinct(decoder):
    spec = Contract("cdecl", patches={BUFFER: bytes(8)})
    backend = Backend32(decoder, "x86_32", VA, bytes.fromhex("c3"), spec, [Parameter("buffer", size=8)], "work", x86)
    report = judge_mode_c(backend, "good")
    assert not report.accepted and "vectors are the same" in report.reasons[0]


def test_ee_wide_add_sub_and_spill(decoder):
    # ld t0,0(a0); daddu t0,t0,a1; sd t0,8(a0); dsubu v0,t0,a1
    code = words(0xDC880000, 0x0105402D, 0xFC880008, 0x03E00008, 0x0105102F)
    trace = run(decoder, code, Contract("eabi32"), (words(0xffffffff, 2, 0, 0), 1), "r5900")
    assert trace.returned == 0xffffffff
    assert bytes(trace.writes["arg0", i] for i in range(8, 16)) == words(0, 3)
    with pytest.raises(OracleError):
        run(decoder, code, Contract("o32"), (bytes(16), 1), "mips32")


def single(x):
    return int.from_bytes(struct.pack("<f", x), "little")


@pytest.mark.parametrize("op, result", [
    ("de c1", 8), ("de c9", 12), ("de e9", 4), ("de e1", -4), ("de f9", 3), ("de f1", 1/3),
    ("d9 c9 de e9", -4), ("d8 e1 dd d9", -4), ("dc e9 dd d8", 4),
    ("d9 c1 de c9 de c1", 18), ("d9 e0 d9 e1 de c1", 8),
])
def test_x87_stack_and_operand_order(decoder, op, result):
    code = bytes.fromhex("d9 44 24 04 d9 44 24 08 " + op + " c3")
    assert run(decoder, code, Contract("cdecl", "float"), (single(6), single(2))).returned == single(result)


def test_x87_precision_and_store(decoder):
    # (2**24 + 1) - 2**24 would be zero if rounded to binary32 on every instruction.
    code = bytes.fromhex("d9 44 24 04 d9 e8 de c1 d9 54 24 08 d8 64 24 04 c3")
    assert run(decoder, code, Contract("cdecl", "float"), (single(2**24), 0)).returned == single(1)
    code = bytes.fromhex("db 44 24 04 d9 fa db 5c 24 04 8b 44 24 04 c3")
    assert run(decoder, code, Contract("cdecl"), (7,)).returned == 3
    assert run(decoder, code, Contract("cdecl"), (0xffffffff,)).returned == 0x80000000


@pytest.mark.parametrize("kind, bits", [
    ("float", 0x7f800123), ("double", 0xfff0000000001234), ("double", 1 << 63),
])
def test_indirect_stub_raw_return(decoder, kind, bits):
    spec = Contract("thiscall", kind, stubs={HELPER: Stub("f", 1, "thiscall", returns=kind)},
                    patches={BUFFER: words(0x500000)}, regions={0x50023c: words(HELPER)})
    code = bytes.fromhex("8b 01 ff 90 3c 02 00 00 c3")
    trace = run(decoder, code, spec, (bytes(4),), results=(("f", bits),))
    assert trace.returned == bits and trace.calls[0].arguments == (BUFFER,)


@pytest.mark.parametrize("code", [
    "d9 e8 d9 ee de d9 9b df e0 9e 72",  # FCOMPP, FSTSW, SAHF, JB
    "d9 e8 d9 ee df f1 dd d8 72",        # FCOMIP
    "d9 e8 d9 44 24 04 da e9 df e0 9e 7a",  # FUCOMPP unordered
    "d9 e8 d9 44 24 04 df e9 dd d8 7a",     # FUCOMIP
    "0f 57 c0 0f 2e 44 24 04 7a",       # UCOMISS
    "0f 57 c0 0f 2f 44 24 04 7a",       # COMISS
])
def test_fp_compare_flags(decoder, code):
    code = bytes.fromhex(code + " 03 31 c0 c3 b8 01 00 00 00 c3")
    assert run(decoder, code, Contract("cdecl"), (0x7fc01234,)).returned == 1


@pytest.mark.parametrize("op, x, y, expected", [
    ("58", 2, 3, 5), ("5c", 2, 3, -1), ("59", 2, 3, 6), ("5e", 2, 3, 2/3),
    ("51", 0, 4, 2), ("5e", 1, -0.0, -float("inf")), ("59", 3e38, 2, float("inf")),
])
def test_scalar_sse(decoder, op, x, y, expected):
    code = bytes.fromhex("f3 0f 10 44 24 04 f3 0f " + op + " 44 24 08 f3 0f 11 44 24 04 8b 44 24 04 c3")
    assert run(decoder, code, Contract("cdecl"), (single(x), single(y))).returned == single(expected)


def test_sse_integer_conversion(decoder):
    for op, expected in (("2d", 4), ("2c", 3)):
        code = bytes.fromhex("f3 0f 2a 44 24 04 f3 0f 5e 44 24 08 f3 0f " + op + " c0 c3")
        assert run(decoder, code, Contract("cdecl"), (7, single(2))).returned == expected


@pytest.mark.parametrize("op, expected", [
    (0x460E6000, 6), (0x460E6001, 2), (0x460E6002, 8), (0x460E6003, 2),
    (0x46006004, 2), (0x46006005, 4), (0x46006006, 4), (0x46006007, -4),
])
def test_cop1_scalar(decoder, op, expected):
    spec = Contract("o32", "float", (0, 1))
    assert run(decoder, words(0x03E00008, op), spec, (single(4), single(2)), "mips32").returned == single(expected)


@pytest.mark.parametrize("arch, op, expected", [
    ("mips32", 36, 4), ("mips32", 13, 3), ("r5900", 36, 3), ("mips_r5900", 13, 3),
])
def test_cop1_convert_to_word_and_back(decoder, arch, op, expected):
    code = words(0x46006000 | op, 0x03E00008, 0x46800020)
    assert run(decoder, code, Contract("o32", "float", (0,)), (single(3.75),), arch).returned == single(expected)


@pytest.mark.parametrize("fun, branch, expected", [
    (50, 1, 8), (60, 1, 7), (62, 0, 8), (52, 0, 8), (54, 1, 7),
])
def test_cop1_delay_slot(decoder, fun, branch, expected):
    code = words(0x460D6000 | fun, 0x45000002 | branch << 16, 0x24020007, 0x24420001, 0x03E00008, 0)
    spec = Contract("eabi32", floats=(0, 1))
    assert run(decoder, code, spec, (single(1), single(2)), "r5900").returned == expected


@pytest.mark.parametrize("offset", [4, 8, 12])
def test_ee_upper_96_bits_checked(decoder, offset):
    code = words(0x27BDFFF0, 0x7FB00000, 0xAFA00000 | offset, 0x7BB00000, 0x03E00008, 0x27BD0010)
    with pytest.raises(OracleError, match="changed saved"):
        run(decoder, code, Contract("eabi32", 0), (), "mips_r5900")


@pytest.mark.parametrize("op", [0xFFBF0004, 0xDFBF0004, 0x7FB10008, 0x7BB10008])
def test_ee_alignment(decoder, op):
    with pytest.raises(OracleError, match="unaligned"):
        run(decoder, words(op, 0x03E00008, 0), Contract("eabi32", 0), (), "r5900")


@pytest.mark.parametrize("op", [0x0085106D, 0x460D6042 | 0x30, 0x460D6007, 0x45020001, 0x46816020])
def test_reserved_fields_never_pass(decoder, op):
    with pytest.raises(OracleError):
        decoder.model("r5900", VA, words(op, 0x03E00008, 0))


@pytest.mark.parametrize("op", [0x7FB00000, 0x7BB00000, 0xFFBF0010, 0xDFBF0010, 0x0085102D, 0x0085102F])
def test_ee_decoder_fallback_restarts_at_next_word(decoder, monkeypatch, op):
    calls = []
    query = decoder._query

    def with_hole(*args):
        if args[0] == "instructions-at":
            calls.append(args[2])
            if len(calls) == 1:
                return dict(binary_id=args[1], architecture="mips32le", instructions=[],
                            undecoded=dict(address=hex(VA), size=4, bytes=words(op).hex()))
        return query(*args)

    monkeypatch.setattr(decoder, "_query", with_hole)
    rows = decoder._decode("mips_r5900", VA, words(op, 0x03E00008, 0))
    assert calls == [hex(VA), hex(VA+4)]
    assert [at for at, _, _ in rows] == [VA, VA+4, VA+8]
    assert rows[0][1] == words(op)


@pytest.mark.parametrize("arch, op", [("mips32", 0x7FB00000), ("r5900", 0x0085106D), ("r5900", 0xffffffff)])
def test_forced_hole_requires_valid_encoding_and_bytes(decoder, monkeypatch, arch, op):
    query = decoder._query

    def with_hole(*args):
        if args[0] == "instructions-at":
            raw = words(op if op != 0xffffffff else 0)
            return dict(binary_id=args[1], architecture="mips32le", instructions=[],
                        undecoded=dict(address=hex(VA), size=4, bytes=raw.hex()))
        return query(*args)

    monkeypatch.setattr(decoder, "_query", with_hole)
    with pytest.raises(OracleError):
        decoder._decode(arch, VA, words(op))


@pytest.mark.parametrize("prefix, bits", [("d9", 0x7fa12345), ("dd", 0x7ff0000012345678)])
def test_x87_raw_copy_to_buffer(decoder, prefix, bits):
    code = bytes.fromhex(prefix + " 01 " + prefix + " 59 08 c3")
    trace = run(decoder, code, Contract("thiscall", 0), (bits.to_bytes(8, "little") + bytes(8),))
    size = 4 if prefix == "d9" else 8
    assert bytes(trace.writes["arg0", i] for i in range(8, 8+size)) == bits.to_bytes(size, "little")


def test_nullable_fields_and_double_stub_vectors(decoder):
    spec = Contract("cdecl", stubs={HELPER: Stub("d", 0, returns="double")},
                    nullable_patches={BUFFER: BUFFER+4})
    backend = Backend32(decoder, "x86_32", VA, b"\xc3", spec, [Parameter("buffer", size=8)], "work", x86)
    vectors = backend.vectors()
    assert {v.arguments[0][:4] for v in vectors} == {words(0), words(BUFFER+4)}
    assert any(dict(v.results)["d"] >> 32 for v in vectors)
    assert vectors == backend.vectors()


def test_x87_binary64_precision_and_signed_zero(decoder):
    spec = Contract("cdecl", "double")
    # 2**53 + 1 rounds to 2**53 at 53-bit precision.
    code = bytes.fromhex("dd 44 24 04 d9 e8 de c1 dd 44 24 04 de e9 c3")
    assert run(decoder, code, spec, (0, 0x43400000)).returned == 0
    assert run(decoder, bytes.fromhex("d9 ee d9 e0 d9 fa c3"), spec, ()).returned == 1 << 63


@pytest.mark.parametrize("code", ["d9 ee " * 9, "d9 c9", "de d9", "d9 ee d9 ee"])
def test_x87_invalid_stack(decoder, code):
    with pytest.raises(OracleError, match="x87|st\\("):
        run(decoder, bytes.fromhex(code + " c3"), Contract("cdecl", "float"), ())
