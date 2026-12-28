"""Actual Zword decode pages, Win32 and MIPS calling conventions and behavioral proof gates."""
from __future__ import annotations

import argparse
import json
import struct

import pytest

from core.broker_zword import ZWORD_DEFAULT
from core.schema import RelocSite
from modes.mode_c_cli import Backend32, Decoder, add_mode_c_command, behavioral_verdict, linked_object, run_mode_c
from modes.mode_c_mips import linked_mips, locations
from modes.mode_c_oracle import OracleError, judge_mode_c
from modes.mode_c_vectors import Parameter, Vector
from modes.mode_c_x86 import BUFFER, Contract, Frame, Stub
from modes.plants_mode_c_x86_mips import HELPER, VA, mips, x86
from tests.binary_fixtures import COFF_TEXT, Sec, Sym, coff_object, elf_file

requires_zword = pytest.mark.skipif(not ZWORD_DEFAULT.is_file(), reason="needs Zword 0.2.3")


@pytest.fixture
def decoder(work):
    if not ZWORD_DEFAULT.is_file():
        pytest.skip("needs Zword 0.2.3")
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
    assert data["mode"] == "C" and data["passed"] and data["controls"] == 3
    assert data["rejected"] == data["planted"] == 21 and not data["survived"]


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
    ("x86_32", "cdecl", bytes.fromhex("d8 49 30 c3")),
    ("r5900", "eabi32", words(0x7FB20030, 0x03E00008, 0)),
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


def test_ee_word_move_only(decoder):
    move = words(0x03E00008, 0x0080102D)
    assert run(decoder, move, Contract("eabi32"), (42,), "r5900").returned == 42
    with pytest.raises(OracleError, match="unsupported MIPS"):
        run(decoder, words(0x03E00008, 0x0085102D), Contract("eabi32"), (1, 2), "r5900")
