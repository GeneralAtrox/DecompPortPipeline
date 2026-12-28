"""Mega Drive cartridges, MC68000 instructions, code that is followed, and the interpreter.

All code here was written for the tests. The expected clocks are those of Motorola's manual.
"""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from arch import get_adapter
from arch.m68k_decode import decode
from formats import FormatError, load_binary
from formats.md_rom import parse_md_rom
from matching.m68k.bus import Fault, MdBus
from matching.m68k.cpu import M68kCpu
from matching.m68k.plant_code import BASE, LEAVES, STREAM, Routine, cartridge
from matching.m68k.harness import Harness
from matching.m68k.msvc import installed_toolset
from matching.m68k.plant_controls import CONTROLS, SPRITES, VBLANK
from matching.m68k.vectors import start_of, synthesize_m68k_vectors
from matching.m68k.verify import FILLS, M68kOriginal
from matching.multi_ver import CompilerUnavailable

SEMANTICS = Path("C:/Tools/zword/tests/fixtures/m68k/semantics.txt")
RAM, STACK, BACK = 0xFFFF9000, 0xFFFFFE00, 0x00FF0000
X, N, Z, V, C = 16, 8, 4, 2, 1
WRAP = 0xFFFFFFFF


def test_stub_outputs_follow_the_call_ordinal_and_stay_in_their_domains():
    spec = STREAM.spec
    for vector in synthesize_m68k_vectors(spec, BASE):
        zero, junk = [start_of(spec, vector, fill).effects[0x700] for fill in FILLS]
        assert zero.at(31) == junk.at(31) and zero.calls == junk.calls
        assert len({one.ccr for one in zero.calls}) == 32
        assert len({one.registers for one in zero.calls}) == 32
        values = {int.from_bytes(one.memory[0][1], "big", signed=True) for one in zero.calls}
        assert values == set(range(-6, 7, 2))


def machine(code: str, *, d=(), a=(), ccr=0, ram=b"", sr=0x2000, **options) -> M68kCpu:
    """After running the code at BASE, which ends where it returns or at its own end."""
    text = bytes.fromhex(code)
    end = BASE + len(text)
    cpu = M68kCpu(MdBus(cartridge([(BASE, text)])), [(BASE, end)], exits=(BACK, end), **options)
    cpu.d[: len(d)], cpu.a[: len(a)] = d, a
    cpu.set_sr(sr | ccr)
    cpu.a[7] = STACK
    cpu.bus.load(STACK, BACK.to_bytes(4, "big"))
    cpu.bus.load(RAM, ram)
    cpu.clocks = cpu.run(BASE)
    return cpu


# --- cartridges


def test_a_cartridge_has_sections_vectors_and_a_header(work):
    rom = SPRITES.rom
    path = work / "game.md"
    path.write_bytes(rom)
    image = load_binary(path)
    assert (image.format_name, image.arch, image.endianness, image.entry_point) == ("md_rom", "m68k_be", "big", BASE)
    assert [(one.name, one.va, one.size) for one in image.sections] == [
        (".vectors", 0, 0x100), (".header", 0x100, 0x100), (".rom", 0x200, len(rom) - 0x200),
    ]  # fmt: skip
    names = {one.name: one.va for one in image.symbols}
    assert len(names) == 63 and {"vec_01_reset", "vec_28_hint", "vec_30_vint", "vec_32_trap0"} <= names.keys()
    assert image.header.checksum == image.computed_checksum
    assert image.header.region == "JUE" and image.header.sram is None and not image.ssf2_banked


def test_the_cartridges_own_memory_and_its_mapper_are_told():
    rom = bytearray(SPRITES.rom)
    rom[0x1B0:0x1BC] = b"RA\xf8\x20" + struct.pack(">II", 0x200001, 0x203FFF)
    sram = parse_md_rom(bytes(rom)).header.sram
    assert (sram.first, sram.last, sram.lanes, sram.is_saved) == (0x200001, 0x203FFF, "odd", True)
    assert parse_md_rom(bytes(rom).ljust(0x400002, b"\0")).ssf2_banked


def test_an_interleaved_dump_and_damaged_images_are_refused(work):
    linear = SPRITES.rom.ljust(0x4000, b"\0")
    dump = bytes(8) + b"\xaa\xbb" + bytes(0x1F6) + linear[1::2] + linear[0::2]
    for data, text in (
        (dump, "interleaved .smd dump"),
        (dump[:8] + bytes(2) + dump[10:], "interleaved .smd dump"),
        (SPRITES.rom[:-1], "even size"),
        (struct.pack(">2I", 0x00001000, BASE) + SPRITES.rom[8:], "not in work RAM"),
        (struct.pack(">2I", 0x00FFFE00, BASE + 1) + SPRITES.rom[8:], "no place for code"),
    ):
        path = work / "game.bin"
        path.write_bytes(data)
        with pytest.raises(FormatError, match=text):
            load_binary(path)
    with pytest.raises(FormatError, match="no 'SEGA'"):
        parse_md_rom(bytes(0x400))


# --- instructions and code


def test_what_capstone_gets_wrong_is_put_right():
    sbcd = decode(bytes.fromhex("8308 4e71"), 0, 0)  # sbcd -(a0),-(a1)
    assert sbcd.size == 2 and sbcd.mnemonic == "sbcd"
    for code, size in (("003cff01", 4), ("0800ff03", 4), ("0c00ff05", 4)):  # the high byte is ignored
        found, clean = decode(bytes.fromhex(code), 0, 0), decode(bytes.fromhex(code.replace("ff", "00")), 0, 0)
        assert found.size == size and (found.mnemonic, found.op_str) == (clean.mnemonic, clean.op_str)
    brief, full = (decode(bytes.fromhex(code), 0, 0) for code in ("10352000", "10352100"))
    assert full.size == brief.size == 4 and full.op_str == brief.op_str  # the MC68000 has no other form


def test_the_listings_of_the_plants_are_what_their_words_say():
    for routine in (*CONTROLS.values(), *LEAVES):
        at = BASE
        for code, text in routine.rows:
            insn = decode(code, 0, at)
            assert (insn.size, f"{insn.mnemonic} {insn.op_str}".strip()) == (len(code), text), routine.name
            at += len(code)


def test_code_is_followed_from_each_entry():
    adapter, spec = get_adapter("m68k_be"), VBLANK.spec
    first = adapter.follow(VBLANK.rom, spec.entries[:1], *spec.spans)
    second = adapter.follow(VBLANK.rom, spec.entries[1:], *spec.spans)
    assert first.insns.keys() - second.insns.keys() == {0x400, 0x406}
    assert first.callees == (0x1340,) and first.exits == (0x1E7A,) and not first.unresolved
    assert first.blocks[0x410] == first.blocks[0x418] == 0x410  # the poll is a block of its own


def test_a_call_through_a_table_has_all_its_targets():
    strip = CONTROLS["PC4_asymmetric_movem_signext"]
    assert {0x700, 0x720} <= set(get_adapter("m68k_be").extract_callees(strip.rom, BASE, strip.spec.span_bytes))


def test_a_switch_leads_to_each_case():
    # move.w table(pc,d0.w),d0; jmp table(pc,d0.w); table: dc.w a-table, b-table; a: rts; b: rts
    code = bytes.fromhex("303b0006 4efb0002 0004 0006 4e75 4e75")
    flow = get_adapter("m68k_be").follow(cartridge([(BASE, code)]), [BASE], (BASE, BASE + len(code)))
    assert set(flow.tables[BASE + 4]) == {BASE + 12, BASE + 14} and not flow.unresolved


# --- the interpreter


@pytest.mark.parametrize(
    ("code", "clocks"),
    [
        ("4e71", 4), ("7001", 4), ("d041", 4), ("d081", 8), ("3010", 8), ("2010", 12), ("30bc1234", 12),
        ("33c000ff9000", 16), ("23c000ff9000", 20), ("41f89000", 8), ("e748", 12), ("4840", 4), ("4880", 4),
        ("48e7fffe", 128), ("4cdf0001", 20), ("4cb800039000", 24), ("c0fc0000", 42), ("c0fcffff", 74),
        ("5240", 4), ("5248", 8), ("0c400001", 8), ("083800009000", 16), ("46fc2300", 16), ("4e75", 16),
    ],
)  # fmt: skip
def test_clocks_are_those_of_the_manual(code, clocks):
    assert machine(code, a=[RAM] * 7).clocks == clocks


def test_clocks_of_branches_say_whether_they_were_taken():
    for code, ccr, d0, clocks in (
        ("60000002", 0, 0, 10), ("66024e71", 0, 0, 10), ("66024e71", Z, 0, 8 + 4),
        ("67000002", Z, 0, 10), ("67000002", 0, 0, 12),
        ("51c8fffe", 0, 0, 14), ("51c8fffe", 0, 2, 10 + 10 + 14), ("54c8fffe", 0, 5, 12),
    ):  # fmt: skip
        assert machine(code, d=[d0], ccr=ccr).clocks == clocks, (code, ccr, d0)


def test_division_takes_as_long_as_its_quotient_says():
    assert machine("80fc0001", d=[0x10000]).clocks == 10 + 4  # it overflows at once
    for word, sign in ((0x80FC, 1), (0x81FC, -1)):
        found = machine(f"{word:04x}0007", d=[100])
        assert found.d[0] == (100 % 7) << 16 | 100 // 7
        assert 76 <= found.clocks - 4 <= 158, sign
    assert machine("81fc0007", d=[-100 & WRAP]).d[0] == (-2 & 0xFFFF) << 16 | (-14 & 0xFFFF)
    with pytest.raises(Fault, match="zero"):
        machine("80fc0000", d=[1])


def test_words_and_bytes_leave_the_rest_of_a_data_register():
    assert machine("d041", d=[0xA55AFFFF, 1]).d[0] == 0xA55A0000
    assert machine("1001", d=[0xA55A1234, 0xFF]).d[0] == 0xA55A12FF
    assert machine("4880", d=[0xA55A1280]).d[0] == 0xA55AFF80


def test_address_registers_take_words_with_their_sign():
    ram = bytes.fromhex("b0007fff")
    assert machine("3050", a=[RAM], ram=ram).a[0] == 0xFFFFB000
    found = machine("4c980003", a=[RAM], ram=ram)  # movem.w (a0)+,d0-d1
    assert found.d[:2] == [0xFFFFB000, 0x7FFF] and found.a[0] == RAM + 4
    found = machine("5348", a=[0], ccr=0x1F)  # subq.w #1,a0: all of it, and no condition codes
    assert found.a[0] == WRAP and found.ccr[0] == 0x1F


def test_bytes_on_the_stack_take_a_word():
    found = machine("1f00 121f", d=[0x5A])
    assert found.a[7] == STACK and found.d[1] == 0x5A and found.low[0] == STACK - 2
    assert found.bus.written() == {0xFDFE: 0x5A}


def test_condition_codes():
    for code, d, before, after in (
        ("d041", [0x7FFF, 1], 0, N | V), ("d041", [0xFFFF, 1], 0, X | Z | C), ("9041", [0, 1], 0, X | N | C),
        ("b041", [0, 1], X, X | N | C), ("3001", [0, 0], X | V | C, X | Z), ("d141", [0, 0], Z, Z),
        ("d141", [1, 0], Z, 0), ("e268", [1, 0], X, X), ("e368", [0x8000, 1], 0, X | Z | C),
        ("e340", [0x4000], 0, N | V), ("4240", [5], X | N, X | Z), ("4440", [1], 0, X | N | C),
    ):  # fmt: skip
        assert machine(code, d=d, ccr=before).ccr[0] == after, code


def test_decimal_subtraction_keeps_a_cleared_z():
    assert machine("8101", d=[0x10, 0x01], ccr=Z).d[0] == 0x09
    assert machine("c101", d=[0x99, 0x01], ccr=Z).ccr[0] & (X | C | Z) == X | C | Z


def test_an_odd_address_and_a_write_to_the_cartridge_end_the_run():
    for code, a, text in (
        ("3010", RAM + 1, "address error"), ("2010", RAM + 1, "address error"), ("3080", 0x500, "read-only"),
        ("3010", 0xC00000, "0xc00000"), ("4ed0", BASE + 0x100, "no declared exit"),
    ):  # fmt: skip
        with pytest.raises(Fault, match=text):
            machine(code, a=[a])
    assert machine("1010", a=[RAM + 1], ram=b"\1\2").d[0] == 2


def test_a_loop_with_two_ends():
    loop = "5347 5bcc fffc"  # subq.w #1,d7; dbmi d4,loop
    for d4, d7, wanted in ((3, 0, (3, 0xFFFF)), (3, 1, (2, 0xFFFF)), (1, 9, (0xFFFF, 7))):
        found = machine(loop, d=[0, 0, 0, 0, d4, 0, 0, d7])
        assert (found.d[4], found.d[7]) == wanted


def test_a_return_from_an_interrupt_brings_the_status_back():
    cpu = M68kCpu(MdBus(cartridge([(BASE, bytes.fromhex("4e73"))])), [(BASE, BASE + 2)], exits=[BACK])
    cpu.set_sr(0x2700)
    cpu.a[7] = STACK
    cpu.bus.load(STACK, struct.pack(">HI", 0x2304, BACK))
    assert cpu.run(BASE) == 20
    assert (cpu.sr, cpu.a[7], cpu.exit_pc) == (0x2304, STACK + 6, BACK)


def test_an_observer_sees_what_was_written_so_far():
    found = machine("30bc1234 7001 4e71", a=[RAM], observers=[BASE + 6], visible=[(0xFF9000, 0xFF9010)])
    (kind, at, registers, _, memory), = found.bus.events
    assert (kind, at, registers[0], memory) == ("observe", BASE + 6, 1, {0x9000: 0x12, 0x9001: 0x34})


def _mixed(seed: int, index: int) -> int:
    """How Zword's fixture fills memory."""
    x = seed + index * 0x9E3779B9 & WRAP
    x = (x ^ x >> 16) * 0x85EBCA6B & WRAP
    x = (x ^ x >> 13) * 0xC2B2AE35 & WRAP
    return x ^ x >> 16


@pytest.mark.skipif(not SEMANTICS.is_file(), reason="Zword's fixtures are not on this machine")
def test_the_interpreter_agrees_with_zwords_fixture():
    """d0-d2, the condition codes, a0 and a1 after one instruction, and twelve longs around them."""
    window, count = 0xFF1000, 0
    for line in SEMANTICS.read_text().splitlines():
        left, _, right = line.partition(">")
        if not left.startswith("68000 "):
            continue
        _, words, *numbers = left.split()
        d0, d1, d2, ccr, seed = (int(text, 16) for text in numbers[:5])
        code, after = bytes.fromhex(words), right.split()
        bus = MdBus(cartridge([(BASE, code)]))
        longs = [_mixed(seed, index) for index in range(12)]
        bus.load(window, struct.pack(">12I", *longs))
        cpu = M68kCpu(bus, [(BASE, BASE + len(code))], exits=[BASE + len(code)])
        cpu.d[:3], cpu.a[:2], cpu.a[7], cpu.ccr[0] = [d0, d1, d2], [0xFFFF1010, 0xFFFF1020], STACK, ccr
        cpu.run(BASE)
        for change in after[6:]:
            index, _, value = change.partition(":")
            longs[int(index, 16)] = int(value, 16)
        seen = (*cpu.d[:3], cpu.ccr[0], cpu.a[0] - 0xFFFF1010 & WRAP, cpu.a[1] - 0xFFFF1020 & WRAP)
        assert seen == tuple(int(text, 16) for text in after[:6]), line
        assert bytes(bus.ram[window & 0xFFFF :][:48]) == struct.pack(">12I", *longs), line
        count += 1
    assert count > 3000


# --- the harness's memory is that of the interpreter

ACCESSES = [  # address, size, how a load ends, how a store ends; None where nothing is wrong
    (0xFFFFFFFE, 4, None, "write to read-only ROM at 0x000000"),
    (0x003FFFFE, 4, "access to 0x400000, where the console has nothing", "write to read-only ROM at 0x3ffffe"),
    (0x00400000, 2, "access to 0x400000, where the console has nothing", "access to 0x400000, where the console has nothing"),
    (0x009FFFFE, 4, "access to 0x9ffffe, where the console has nothing", "access to 0x9ffffe, where the console has nothing"),
    (0x00E0FFFE, 4, None, None),
    (0x00FFFFFF, 1, None, None),
    (0x00FFFFFF, 2, "address error: word/long access at odd address 0xffffff",
     "address error: word/long access at odd address 0xffffff"),
    (0x003FFFFF, 4, "address error: word/long access at odd address 0x3fffff",
     "address error: word/long access at odd address 0x3fffff"),
]  # fmt: skip


def test_a_long_across_a_boundary_is_two_words_for_the_interpreter_and_the_harness(work):
    try:
        tools = installed_toolset()
    except CompilerUnavailable as error:
        pytest.skip(str(error))
    move = {1: "1", 2: "3", 4: "2"}
    facts = {"live_in_regs": [{"reg": "d0"}], "cycles_min": 16, "cycles_max": 100}
    originals: dict[str, tuple[M68kOriginal, str | None]] = {}  # by the C that does the same
    for address, size, *ends in ACCESSES:
        codes = f"{move[size]}039 {address:08x}", f"{move[size]}3c0 {address:08x}"  # to d0, and from it
        lines = f"m68k.d[0] = gen_load({address:#x}u, {size});", f"gen_store({address:#x}u, {size}, m68k.d[0]);"
        for code, line, wanted in zip(codes, lines, ends):
            source = f'#include "gen_native.h"\n\nvoid Cross(void)\n{{\n    {line}\n}}\n'
            routine = Routine("Cross", f"{code} | move\n4E75 | rts", facts, source)
            originals[source] = M68kOriginal(routine.rom, routine.spec, BASE), wanted
    first = next(iter(originals.values()))[0]
    starts = [(BASE, start) for fill in FILLS for start in first.starts[fill]]
    harness = Harness(work, tools, routine.rom, starts, "Cross")
    harness.load(None, originals)  # all in one program, since they start alike
    for source, (original, wanted) in originals.items():
        runs, seen = [run for fill in FILLS for run in original.runs[fill]], harness[source]
        assert {run.fault for run in runs} == {one.fault for one in seen} == {wanted}, source
        if wanted is None and "gen_load" in source and ", 4" in source:
            assert [run.registers[0] for run in runs] == [one.registers[0] for one in seen]
