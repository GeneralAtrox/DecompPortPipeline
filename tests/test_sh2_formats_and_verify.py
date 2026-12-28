"""SuperH objects, flat images, literal pools, the byte-exact check, the linter and the probe."""
from __future__ import annotations

import json
import struct
from dataclasses import replace

import pytest

import dp
from arch import get_adapter
from arch.sh_insns import pool_load
from compilers.sh2 import matrix as sh2_matrix
from compilers.sh2.drivers import check_flags, staged
from compilers.sh2.matrix import AXES, Anchor, run_matrix
from compilers.sh2.probe import probe_image
from compilers.sh2.report import probe_document, write_reports
from formats import FlatSpec, FormatError, load_flat_image, load_object
from formats.flat_image import parse_flat_image, parse_ranges
from formats.sh_coff import is_sh_coff, parse_sh_coff_object
from formats.sysrof import is_sysrof, parse_sysrof_object
from matching.sh import fixtures as fx
from matching.sh import plants as sh_plants
from matching.delay_slots import sh_illegal_in_slot, sh_slot_use
from matching.sh.fixtures import DATA, TEXT_VA, Case, words
from matching.sh.link import link
from matching.sh.pool import build_sh_code_map
from matching.sh.standin import StandinError, verify_with_standins
from matching.sh.verify import JUMPTABLE, PADDING, ShReport
from projects.sh2 import manifest as sh2_manifest
from projects.sh2.lint import (
    DUPLICATE_TYPE, INLINE_ASM, LOCAL_EXTERN, UNKNOWN_INCLUDE, UNREADABLE, lint_sources,
)  # fmt: skip
from projects.sh2.manifest import ManifestError, load_image, load_manifest
from tests.sh2_workspace import LIMIT_S, compiled, compiler, same_folder, stage_of

INSTALLED = ("shc_5.0_r26", "shc_5.1_r11", "gnu_sh_2.9_990407")


@pytest.mark.parametrize(
    ("make", "name"),
    [(fx.shc_leaf, "sysrof"), (fx.gnu_loop, "elf"), (fx.coff_pair, "sh_coff")],
)
def test_all_three_formats_load_by_their_content(make, name, tmp_path):
    fixture = make()
    path = tmp_path / "unit.o"
    path.write_bytes(fixture.write(fixture.content))
    unit = load_object(path)
    assert (unit.arch, unit.endianness) == ("sh2_be", "big")
    assert unit.format_name == name
    assert {s.name for s in unit.symbols if s.is_function} == set(fixture.content.functions)
    code = next(section for section in unit.sections if section.executable)
    sites = unit.relocs_by_section[code.index]
    assert [(s.offset, s.target_name, s.addend) for s in sites] == list(fixture.content.relocs)


def test_sysrof_switch_entries_are_worked_out_and_marked():
    unit = fx.shc_switch().unit
    assert [mark.offset for mark in unit.marks[0]] == list(range(0x18, 0x24, 2))
    assert unit.sections[0].data == fx.shc_switch().retail
    assert not unit.relocs_by_section


def test_sysrof_gap_is_a_hole_and_every_damaged_byte_is_noticed():
    pair = fx.coff_pair()
    content = replace(pair.content, holes=((0x0A, 0x0C),), marks=())
    data = fx.write_sysrof(content)
    unit = parse_sysrof_object(data)
    assert unit.holes == {0: ((0x0A, 0x0C),)}
    assert unit.sections[0].data[0x0A:0x0C] == words("0009")
    for at in range(len(data)):  # each record has a checksum
        broken = data[:at] + bytes([data[at] ^ 0x01]) + data[at + 1 :]
        with pytest.raises(FormatError):
            parse_sysrof_object(broken)
    assert not is_sysrof(b"\x80") and is_sysrof(data)


def test_elf_hints_for_relaxation_are_no_relocations():
    unit = fx.gnu_loop().unit
    assert {site.kind for site in unit.relocs_by_section[1]} == {"R_SH_DIR32"}
    assert [(mark.offset, mark.kind) for mark in unit.marks[1]] == [(0, "code"), (0x24, "data")]


@pytest.mark.parametrize(("size", "layout"), [(12, ">IIHH"), (10, ">IIH")])
def test_coff_relocations_of_other_sizes(size, layout):
    data = fx.write_coff(fx.coff_pair().content)
    symbols_at, count = struct.unpack_from(">I", data, 8)[0], struct.unpack_from(">H", data, 52)[0]
    table_at = symbols_at - 16 * count
    rows = [struct.unpack_from(">IIiH", data, table_at + 16 * i) for i in range(count)]
    table = b"".join(struct.pack(layout, *(r[0], r[1], r[3], 0)[: len(layout) - 1]) for r in rows)
    head = data[:8] + struct.pack(">I", table_at + size * count) + data[12:table_at]
    unit = parse_sh_coff_object(head + table + data[symbols_at:])
    assert unit.relocs_by_section == fx.coff_pair().unit.relocs_by_section


def test_coff_needs_more_than_its_two_magic_bytes():
    assert is_sh_coff(fx.write_coff(fx.coff_pair().content))
    assert not is_sh_coff(b"\x05\x00" + bytes(40)) and not is_sh_coff(b"\x05\x00\xff\xff" + bytes(40))


def test_flat_image_leaves_out_its_gaps(tmp_path):
    path = tmp_path / "image.bin"
    path.write_bytes(bytes(range(0x40)))
    image = load_flat_image(path, 0x06000000, parse_ranges("06000000-06000010,06000020-06000030"))
    assert [(s.va, s.size) for s in image.sections] == [(0x06000010, 0x10), (0x06000030, 0x10)]
    assert image.read_va(0x06000032, 2) == b"\x32\x33"
    for va in (0x06000000, 0x0600001E, 0x06000040):
        with pytest.raises(FormatError):
            image.read_va(va, 4)
    row = {"image": "image.bin", "base_va": "06000000", "segments": ["06000010-06000020", "06000030-06000040"]}
    assert load_image(row, tmp_path).sections == image.sections
    with pytest.raises(FormatError):
        parse_flat_image(bytes(16), FlatSpec(0x06000000, ((0x06000008, 0x06000020),)))
    with pytest.raises(ManifestError):
        load_image({**row, "image_sha256": "00" * 32}, tmp_path)


def test_only_long_loads_round_the_program_counter():
    assert pool_load(0x9101, 2).address == 8  # mov.w: 2 + 4 + 2 * 1
    assert pool_load(0xD101, 2).address == 8  # mov.l: (2 + 4 & ~3) + 4 * 1
    assert pool_load(0xC701, 2).address == 8
    assert pool_load(0x9101, 4).address == 10


def test_every_halfword_of_a_function_has_its_kind():
    switch = fx.shc_switch()
    code_map = build_sh_code_map(switch.retail, TEXT_VA, ">", [TEXT_VA])
    kinds = [code_map.kind_at(TEXT_VA + at) for at in range(0, 0x48, 2)]
    assert kinds == ["CODE"] * 12 + ["JUMPTABLE16"] * 6 + ["CODE"] * 18
    pair = fx.coff_pair()
    code_map = build_sh_code_map(pair.retail, TEXT_VA, ">", [TEXT_VA, TEXT_VA + 0x0C])
    assert code_map.kind_at(TEXT_VA + fx.SHARED_AT) == "POOL32"
    assert set(code_map.owners(TEXT_VA + fx.SHARED_AT)) == {TEXT_VA, TEXT_VA + 0x0C}


def test_delay_slots():
    delayed = (0x000B, 0x002B, 0xA000, 0xB000, 0x0023, 0x0003, 0x402B, 0x400B, 0x8D00, 0x8F00)
    assert {sh_slot_use(word) for word in delayed} == {"delayed"}
    assert {sh_slot_use(word) for word in (0x8900, 0x8B00, 0xC300)} == {"undelayed"}
    assert sh_slot_use(0x0009) == "none"
    assert all(sh_illegal_in_slot(w) for w in (*delayed, 0x8900, 0xC300, 0x9000, 0xD000, 0xC700))
    assert not any(sh_illegal_in_slot(word) for word in (0x0009, 0xE001, 0x2122, 0x4F26))


def test_adapter_masks_and_padding():
    adapter = get_adapter("sh2_be")
    assert [i.mnemonic for i in adapter.disasm(words("000B 0009"), 0)] == ["rts", "nop"]
    assert adapter.reloc_field("R_SH_DIR32", 0x24) == (0x24, b"\xff" * 4)
    assert adapter.reloc_field("R_SH_IND12W", 6) == (6, b"\x0f\xff")
    assert get_adapter("sh4_le").disasm(words("0B00"), 0)[0].mnemonic == "rts"


def test_every_plant_is_rejected_and_no_control():
    result = sh_plants.run_sh_plants()
    assert (result.report.planted, result.report.rejected) == (48, 48), result.as_json()["survived"]
    assert (result.report.controls, result.report.refused_controls) == (21, ())
    assert result.passed


def test_the_gate_fails_for_a_check_that_accepts_or_refuses_everything(monkeypatch):
    def accept(unit, image, tu, symbols, *, standins=()):
        return ShReport((), tuple(f.name for f in tu.functions), 1, standins=tuple(standins))

    monkeypatch.setattr(fx, "verify_sh_tu", accept)
    survived = sh_plants.run_sh_plants().report.survived
    assert {"mutated_sh2_opcode", "wrong_pool_const32", "endianness_mismatch"} <= set(survived)
    monkeypatch.setattr(fx, "verify_sh_tu", lambda *a, **k: ShReport((), ()))
    assert len(sh_plants.run_sh_plants().report.refused_controls) == 8


def test_every_changed_byte_of_the_game_is_noticed():
    for make in (fx.shc_leaf, fx.shc_switch, fx.gnu_loop, fx.coff_pair):
        fixture = make()
        unit = fixture.unit
        for at in range(len(fixture.retail)):
            retail = bytearray(fixture.retail)
            retail[at] ^= 0x01
            assert not replace(fixture, retail=bytes(retail)).verify(unit).verified, (make, at)


def test_entry_that_jumps_elsewhere_is_named():
    switch = fx.shc_switch()
    cases = (*switch.content.cases[:5], Case(0x22, 0x40, 0x18))
    report = replace(switch, content=replace(switch.content, cases=cases)).verify()
    assert [(i.code, i.va, i.functions) for i in report.issues] == [
        (JUMPTABLE, TEXT_VA + 0x22, ("choose",))
    ]


def test_what_the_linker_puts_into_gaps_is_given_by_the_file():
    pair = fx.coff_pair()
    content = replace(pair.content, holes=((0x0A, 0x0C),), marks=())
    unit = parse_sysrof_object(fx.write_sysrof(content))
    assert pair.verify(unit).codes == {PADDING}
    assert pair.verify(unit, replace(pair.tu, fill=0)).is_whole_file


def test_a_standin_is_never_proof():
    pair = fx.coff_pair()
    report = verify_with_standins(fx.coff_first_alone(), pair.image, pair.tu, pair.symbols, ["fn_1"])
    assert report.verified and not report.is_whole_file
    assert report.function_verified("fn_1") and not report.function_verified("fn_2")
    with pytest.raises(StandinError):
        verify_with_standins(fx.coff_first_alone(), pair.image, pair.tu, pair.symbols, ["fn_2"])


# --- the linter -------------------------------------------------------------------------------

HEADER = b"""#ifndef GAME_H
#define GAME_H
typedef unsigned char u8;
typedef struct Actor { int x; struct Actor *next; } Actor, *ActorPtr;
typedef int (*Handler)(int);
extern int counter;
int work(int);
#endif
"""


def codes(source: bytes, **headers: bytes) -> set[str]:
    files = {"game.h": HEADER, **{f"{name}.h": text for name, text in headers.items()}}
    return {finding.code for finding in lint_sources(files, {"src/a.c": source})}


def test_ordinary_c_is_accepted():
    source = b"""#include "game.h"
#include <machine.h>
static int help(int);
static void (*callback)(int);
int table[2] = { 1, 2 };
/* asm("nop"); struct Actor { */ // extern int x;
#if 0
extern int old; don't asm("nop");
#endif
int old_style(a, h) int a; Handler h; { Actor b; b.x = 3; return a * work(b.x) + help(2); }
static int help(int z) { char *s = "extern .word 5"; return z; }
"""
    assert codes(source) == set()


@pytest.mark.parametrize(
    ("source", "code"),
    [
        (b"struct Actor { int y; };", DUPLICATE_TYPE),
        (b"typedef int Handler;", DUPLICATE_TYPE),
        (b"#define T typedef struct Q { int a; } Q", DUPLICATE_TYPE),
        (b"extern int z;", LOCAL_EXTERN),
        (b"int foreign(int);", LOCAL_EXTERN),
        (b"void f(void) { int inner(int); inner(1); }", LOCAL_EXTERN),
        (b"#ifdef X\nextern int c;\n#endif", LOCAL_EXTERN),
        (b"#define E extern\nE int z;", LOCAL_EXTERN),
        (b"void f(void) { a\\\nsm(\"nop\"); }", INLINE_ASM),
        (b"#define J(a, b) a##b", INLINE_ASM),
        (b"#define X __asm__", INLINE_ASM),
        (b'#include "raw.inc"', UNKNOWN_INCLUDE),
        (b"??=pragma asm", UNREADABLE),
        (b"int f(void) { return 2 //* */ 2\n; }", UNREADABLE),
    ],
)  # fmt: skip
def test_what_the_linter_refuses(source, code):
    assert code in codes(source)


def test_stage_a_tells_the_order_of_pushes(tmp_path):
    down = words("2FE6 2FD6 2FC6 4F22 0009 4F26 6CF6 6DF6 000B 6EF6")  # r14, r13, r12 as SHC
    up = words("2F86 2F96 2FA6 2FE6 6EF3 0009 6EF6 6AF6 69F6 000B 68F6 0000")  # r8, r9, r10 as GNU
    for code, family in ((down, "shc"), (up, "gnu_sh")):
        image = parse_flat_image(code * 20, FlatSpec(0x06010000))
        look = probe_image(image, range(0x06010000, 0x06010000 + 20 * len(code), len(code)))
        assert [band.family for band in look.bands] == [family]
        document = probe_document("0" * 64, look)
        text, data = write_reports(tmp_path / family, document)
        assert json.loads(data.read_bytes())["band_attribution"][0]["family"] == family
        assert document["status"] == "narrowed" and document["winning_profile"] is None
        assert "Nothing: the status" in text.read_text("utf-8")


def test_flags_may_not_name_files():
    check_flags(["-optimize=1", "-O2", "-fomit-frame-pointer"])
    for flag in ("-o", "-object=x.obj", "-I..", "-B/x", "-Wa,-x", "x.c", "-specs=x", "-include"):
        with pytest.raises(ValueError):
            check_flags([flag])


# --- real compilers ---------------------------------------------------------------------------

SOURCE = """#include "game.h"
static int kept[4] = {1, 2, 3, 0x12345678};
int first(int a, int b) { counter = 0x12345; kept[1] += a; return b * 300; }
int second(int a)
{
  switch (a) {
  case 0: return 5; case 1: return work(7); case 2: return 1; case 3: return a * 3;
  case 4: return 9; case 5: return work(1); case 6: return 11; case 7: return counter;
  case 8: return 4; case 9: return 70; case 10: return 23; case 11: return 42;
  case 12: return 8; case 13: return 17;
  }
  return first(a, 2) / 7;
}
"""


@pytest.fixture(params=INSTALLED)
def workspace(request, tmp_path):
    """A game of one file, linked here from what the compiler makes, and its manifest."""
    made = stage_of(request.param).compile(SOURCE, headers={"game.h": HEADER}).unit()
    names = sorted({s.name for s in made.symbols if s.storage_class == "undefined" and s.name})
    symbols = {name: 0x06050000 + 0x10 * at for at, name in enumerate(names)}
    places = {".text": TEXT_VA, DATA: fx.DATA_VA + 0x400}
    linked = link(made, places, symbols)
    assert not linked.errors
    memory = bytearray(0x600)
    for placed in linked.sections.values():
        memory[placed.va - TEXT_VA : placed.end - TEXT_VA] = placed.data
    (tmp_path / "src").mkdir()
    (tmp_path / "include").mkdir()
    (tmp_path / "image.bin").write_bytes(memory)
    (tmp_path / "src" / "a.c").write_text(SOURCE)
    (tmp_path / "include" / "game.h").write_bytes(HEADER)
    own = linked.defined()
    row = {
        "image": "image.bin", "base_va": f"{TEXT_VA:08x}", "compiler": {"id": request.param},
        "symbols": symbols,
        "units": [{
            "source": "src/a.c", "va_start": TEXT_VA, "va_end": linked.sections[".text"].end,
            "functions": [{"name": name, "va": own[name]} for name in ("first", "second")],
            "data_va": places[DATA], "data_size": linked.sections[DATA].end - places[DATA],
        }],
    }  # fmt: skip
    (tmp_path / "manifest.json").write_text(json.dumps(row))
    return tmp_path


def test_manifest_with_a_real_compiler(workspace, capsys, monkeypatch):
    monkeypatch.setattr(sh2_manifest, "staged", same_folder)
    path = workspace / "manifest.json"
    run = ["sh2-verify", "--manifest", str(path)]
    assert dp.main(run) == 0, capsys.readouterr().out
    source = workspace / "src" / "a.c"
    for old, new, code in (
        ("b * 300", "b * 301", "ERR_SH_"), ("0x12345;", "0x12346;", "ERR_SH_POOL32_VALUE_MISMATCH"),
        ("return 23", "return 24", "ERR_SH_OPCODE_MISMATCH"), ("work(7)", "work(8)", "ERR_SH_"),
        ("0x12345678", "0x12345679", "ERR_SH_SECTION_LAYOUT_MISMATCH"),
        ("kept[4] = {1, 2, 3, 0x12345678}", "kept[2] = {1, 2}", "ERR_SH_SECTION_LAYOUT_MISMATCH"),
        ("int first", "static int spare(int a) { return a / 3; }\nint (*use)(int) = spare;\nint first",
         "ERR_SH_TU_SIZE_MISMATCH"),
        ("int first", "extern int more;\nint first", LOCAL_EXTERN),
    ):  # fmt: skip
        assert old in SOURCE
        source.write_text(SOURCE.replace(old, new, 1))
        capsys.readouterr()
        assert dp.main(run) == 1, new
        assert code in capsys.readouterr().out, new
    source.write_text(SOURCE.split("int second")[0])
    row = json.loads(path.read_text())
    row["units"][0].update(compiled=["first"], fill=9)  # `fill`: the linker aligns `second`
    path.write_text(json.dumps(row))
    assert dp.main([*run, "--json"]) == 4
    unit = json.loads(capsys.readouterr().out)["units"][0]
    assert unit["functions"] == {"first": True, "second": False} and unit["standins"] == ["second"]
    size = row["units"][0].pop("data_size")
    for wrong in ({**row, "data_size": size}, row):  # an unknown key, and no size for the data
        path.write_text(json.dumps(wrong))
        with pytest.raises(ManifestError):
            load_manifest(path)
    assert dp.main(run) == 2


@pytest.mark.parametrize(("name", "family"), [(INSTALLED[0], "shc"), (INSTALLED[2], "gnu_sh")])
def test_matrix_finds_the_flags_and_lists_the_open_ones(name, family, monkeypatch):
    monkeypatch.setattr(sh2_matrix, "staged", lambda found: staged(found, LIMIT_S))
    source = "int triple(int a)\n{\n  int i, s = 0;\n  for (i = 0; i < a; i++) s += i * 77777;\n  return s;\n}\n"
    found = compiler(name)
    axes = {family: AXES[family][:2]}
    wanted = axes[family][0].options[1]
    unit = compiled(name, source, wanted).unit()
    image = parse_flat_image(next(s.data for s in unit.sections if s.executable), FlatSpec(TEXT_VA))
    result = run_matrix(image, [Anchor("triple", TEXT_VA, "loop_branch", source)], [found], axes=axes)
    assert result.best.exact == 1 and result.best.vector.choice[0] == 1
    assert result.status == "narrowed"  # one kind of function is too little evidence
    document = probe_document("0" * 64, probe_image(image, [TEXT_VA]), result)
    assert document["winning_profile"]["compiler_id"] == name
    wrong = source.replace("77777", "77778")
    result = run_matrix(image, [Anchor("triple", TEXT_VA, "loop_branch", wrong)], [found], axes=axes)
    assert result.status == "blocked_missing_toolchain"
    assert result.as_json()["runner_up_diffs"][0]["differences"]["triple"]


def test_command_line(capsys):
    assert dp.main(["sh2-verify", "--plant"]) == 0
    assert "48/48 faults rejected, 0/21 controls refused" in capsys.readouterr().out
    assert dp.main(["sh2-probe", "--image", "missing.bin", "--base", "06000000"]) == 2
    with pytest.raises(SystemExit):
        dp.main(["sh2-verify"])
