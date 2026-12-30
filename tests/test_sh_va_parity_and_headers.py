"""SuperH function placement, aligned literals and compiler-specific system headers."""
import base64
import json
from dataclasses import replace
from unittest.mock import Mock

import pytest

from arch import get_adapter
from arch.sh import placement_errors
from arch.sh_code import sweep
from compilers.catalogue import CATALOGUE
from compilers.registry import ResolvedCompiler
from compilers.sh2 import drivers
from core.schema import RelocSite, SliceRecord
from core.stamp import short_temp_dir, verdict_key
from core.tu import load_sh_manifest_tus, verify_tu_object
from core.wave.project import compile_flags
from formats import load_flat_image
from matching.fast_verify import verify_slice
from matching.linked_target import LinkedTarget
from matching.multi_ver import CompileJob, Toolchain, verify_builds

SATURN = 0x06004006
DREAMCAST = 0x8C15DDDE


def _slice(*words, va=None, arch="sh2_be", align=4):
    order = "big" if arch == "sh2_be" else "little"
    raw = b"".join(w.to_bytes(2, order) for w in words)
    return SliceRecord("build", "unit", arch, "fn", va or 0, len(raw), ".text",
                       base64.b64encode(raw).decode(), linked=va is not None, section_alignment=align)


def _reject(target, made):
    result = verify_slice(target, made)
    assert not result.verified
    assert any("section alignment" in msg for msg in result.reloc_mismatches), result


def _exact(target, made):
    result = verify_slice(target, made)
    assert result.verified and result.exact_bytes and result.exact_relocs, result


@pytest.mark.plant
@pytest.mark.parametrize("opcode", [0xD002, 0xD001])
def test_plant_sh_va_mod4_eq2_movl_shifted_disp(opcode):
    tail = (11, 9, 0x1234, 0x5678, 9, 9, 9)
    _reject(_slice(0xD001, *tail, va=SATURN), _slice(opcode, *tail))


@pytest.mark.plant
def test_plant_sh_va_mod4_eq2_mova_misaligned_target():
    made = _slice(0xC701, 11, 9, 9, 9, arch="sh4_le")
    _reject(replace(made, linked=True, va=DREAMCAST), made)


@pytest.mark.plant
def test_plant_sh_va_mod4_eq2_pool_hole_drift():
    code = (0xD001, 0x7001, 11, 9)
    pool = (0x1234, 0x5678)
    _reject(_slice(0xD002, *code[1:], 9, *pool, va=SATURN), _slice(*code, *pool))


@pytest.mark.plant
@pytest.mark.parametrize("align,offset", [(16, 2), (16, 4), (8, 2), (4, 1), (1, 1)])
def test_plant_sh_align16_rejects_mod4_eq2(align, offset):
    made = _slice(0x5042, 11, 9, arch="sh4_le", align=align)
    _reject(replace(made, va=0x8C010000 + offset, linked=True), made)


@pytest.mark.plant
@pytest.mark.parametrize("align", [1, 2])
@pytest.mark.parametrize("kind", ["R_SH_IMM32", "R_SH_SWITCH32"])
def test_plant_weak_alignment_long_relocation(align, kind):
    site = RelocSite(4, kind, "extern", "value")
    made = replace(_slice(11, 9, 0, 0, align=align), relocs=(site,))
    _exact(replace(made, va=SATURN - 2, linked=True), made)
    _reject(replace(made, va=SATURN, linked=True), made)


@pytest.mark.plant
@pytest.mark.parametrize("align", [1, 2])
@pytest.mark.parametrize("opcode", [0xD001, 0xC701])
def test_plant_weak_alignment_long_reference(align, opcode):
    made = _slice(opcode, 11, 9, 9, 0x1111, 0x2222, align=align)
    _reject(replace(made, va=SATURN, linked=True), made)


@pytest.mark.plant
@pytest.mark.parametrize("opcode", [0xD001, 0xC701])
def test_plant_dead_word_load_cannot_hide_reachable_reference(opcode):
    made = _slice(0xA001, 0x0009, 0x9000, 0x0009, opcode, 0x000B, 0x0009, 0x1111, 0x2222, 0x3333)
    _reject(replace(made, va=SATURN, linked=True), made)
    assert (8, opcode) in sweep(made.raw_bytes, SATURN, ">").insns


def test_word_load_cannot_hide_branch_target():
    made = _slice(0x9001, 0xA000, 9, 0xC701, 11, 9)
    assert (6, 0xC701) in sweep(made.raw_bytes, SATURN, ">").insns


def test_word_load_cannot_hide_bsr_target_long_load():
    # Both mov.w and bsr point at +10. The callee is beyond the caller's rts.
    made = _slice(0x9003, 0xB002, 9, 11, 9, 0xD001, 11, 9, 0x1234, 0x5678)
    fields = get_adapter(made.arch).pcrel_fields(made.raw_bytes, made.va)
    assert [(f.offset, f.read_width) for f in fields] == [(0, 2), (2, 0), (10, 4)]
    _reject(replace(made, va=SATURN, linked=True), made)


def test_reachable_reference_in_apparent_pool():
    made = _slice(0x9000, 9, 0xC701, 11, 9)
    adapter = get_adapter(made.arch)
    fields = adapter.pcrel_fields(made.raw_bytes, SATURN)
    assert [field.offset for field in fields] == [0, 4]
    data = (RelocSite(4, "R_SH_IMM16", "extern", "value"),)
    assert [field.offset for field in adapter.pcrel_fields(made.raw_bytes, SATURN, data)] == [0]


@pytest.mark.plant
@pytest.mark.parametrize("kind", ["R_SH_DIR32", "R_SH_SWITCH32", "SYSROF_REL32"])
@pytest.mark.parametrize("side", ["target", "compiled"])
def test_plant_long_relocation_on_either_side(kind, side):
    site = RelocSite(4, kind, "extern", "value")
    made = _slice(11, 9, 0, 0)
    target = replace(made, va=SATURN, linked=True)
    if side == "target":
        target = replace(target, relocs=(site,))
    else:
        made = replace(made, relocs=(site,))
    _reject(target, made)


@pytest.mark.parametrize("opcode", [0xDF01, 0xC701])
@pytest.mark.parametrize("side", ["target", "compiled"])
def test_aligned_reference_on_either_side(opcode, side):
    def fields(record):
        return get_adapter(record.arch).pcrel_fields(record.raw_bytes, record.va)

    target = _slice(9, opcode if side == "target" else 9, 11, 9, 9, 9, 9, va=SATURN)
    made = _slice(9, opcode if side == "compiled" else 9, 11, 9, 9, 9, 9)
    errors = placement_errors(target, fields(target), made, fields(made))
    assert (0, "placement violates section alignment 4") in errors
    _reject(target, made)


@pytest.mark.parametrize("literal", [0xD001, 0xC701])
def test_word_literal_is_not_an_instruction(literal):
    made = _slice(0x9001, 11, 9, literal)
    _exact(replace(made, va=SATURN, linked=True), made)


@pytest.mark.parametrize("align", [1, 2, 4])
def test_register_relative_long_load(align):
    made = _slice(0x5042, 11, 9, arch="sh4_le", align=align)
    _exact(replace(made, va=DREAMCAST, linked=True), made)


def test_compiler_stamp_tracks_resolved_headers():
    name = "gnu_sh_2.6.3"
    with short_temp_dir("sh-header-stamp") as root:
        gcc = root / "gcc.exe"
        gcc.write_bytes(b"compiler")
        registry = Mock(roots=())
        registry.resolve.return_value = ResolvedCompiler(CATALOGUE[name], "local", Toolchain((gcc,)))
        header = root / "include" / "config.h"
        header.parent.mkdir()

        def stamp(value):
            header.write_text(f"#define CONFIG {value}\n")
            cc, reason = drivers.find_compiler(name, registry)
            assert cc and cc.headers == (("config.h", header),), reason
            return cc.stamp

        original = stamp(1)
        assert stamp(2) != original
        assert stamp(1) == original


@pytest.mark.plant
def test_plant_gnu_sh2_no_katana_sh4_headers():
    for name in ("gnu_sh_2.6.3", "gnu_sh_2.7_96q3"):
        assert CATALOGUE[name].headers == ("include",)
        cc, _ = drivers.find_compiler(name)
        if cc:
            for _, path in cc.headers:
                assert "R10.1_000518" not in path.as_posix()
                assert "2.9-SYSDEV-sh4p2" not in path.as_posix()
    for name in ("gnu_sh_2.9_990407", "gnu_sh_2.9_991007"):
        local, gcc, system = CATALOGUE[name].headers
        assert local == "include"
        assert "R10.1_000518" in gcc and "2.9-SYSDEV-sh4p2" in gcc
        assert "R10.1_000518" in system and system.endswith("/sh-elf/include")


def _compiler(version):
    cc, reason = drivers.find_compiler(version)
    if not cc:
        pytest.skip(reason)
    return cc


@pytest.mark.parametrize("version", ["shc_5.0_r26", "shc_5.0_r10"])
def test_saturn_word_pool(version):
    with drivers.staged(_compiler(version)) as stage:
        made = stage.compile("int word(void){return 0x1234;}\n").unit().slice_symbol("word")
    assert made.arch == "sh2_be" and made.va == 0 and made.section_alignment == 4
    assert made.raw_bytes == bytes.fromhex("9001 000b 0009 1234")
    _exact(replace(made, linked=True, va=SATURN), made)


F1 = b"int f1(int x){return x+1;}\n"
F2 = b"int f2(int *p){return p[2];}\n"
F3 = b"int f3(int x){return (x^0x12345678)+1;}\n"
F4 = b"int f4_pool(void){return 0x34567890;}\n"


def test_dreamcast_standalone_leaf():
    cc = _compiler("shc_5.1_r04")
    with drivers.staged(cc) as stage:
        unit = stage.compile(F1 + F2 + F3, fixed=cc.dreamcast_flags()).unit()
        made = stage.compile(F2, fixed=cc.dreamcast_flags()).unit().slice_symbol("f2")
    assert unit.slice_symbol("f1").size == 6
    leaf = unit.slice_symbol("f2")
    assert leaf.va == 6 and made.va == 0 and made.section_alignment == 4
    # R9 schedules the register-relative load in the return delay slot.
    assert leaf.raw_bytes == bytes.fromhex("0b00 4250")
    assert unit.slice_symbol("f3").raw_bytes[1] >> 4 == 0xD
    _exact(replace(leaf, va=DREAMCAST, linked=True), made)


@pytest.mark.parametrize("arch", ["sh2_be", "sh4_le"])
def test_sh_verdict_key_preserves_placement(arch):
    def key(target):
        return verdict_key(compiler_stamp="cc", header_stamp="h", verifier_stamp="v",
                           flags=(), source=b"", target=target)

    made = _slice(11, 9, arch=arch)
    assert key(made) != key(replace(made, va=32))
    target = replace(made, va=0x1000, linked=True)
    assert key(target) != key(replace(target, section_alignment=8))
    assert key(target) != key(replace(target, va=target.va + 16))
    assert key(target) == key(replace(target, va=target.va + 32))


def test_dreamcast_misaligned_build_cannot_share_aligned_verdict():
    cc = _compiler("shc_5.1_r04")
    flags = cc.dreamcast_flags()
    src = b"int f(void) { return 0x34567890; }\n"
    with drivers.staged(cc) as stage:
        made = stage.compile(src, fixed=flags).unit().slice_symbol("f")
    aligned = replace(made, build_id="US_aligned", va=0x8C15DDDC, linked=True)
    misaligned = replace(aligned, build_id="JP_misaligned", va=0x8C15DDDE)
    job_a = CompileJob(Toolchain(cc.files), compile_flags(flags, "shc"), cc.stamp, aligned)
    job_b = replace(job_a, target=misaligned)
    results = verify_builds(src, [job_a, job_b])
    assert job_a.key(src) != job_b.key(src)
    assert results["US_aligned"].verified, results
    rejected = results["JP_misaligned"]
    assert rejected.how == "compiled" and not rejected.verified, rejected
    assert any("section alignment" in msg for msg in rejected.report.reloc_mismatches)


def test_dreamcast_long_pool_requires_original_placement():
    cc = _compiler("shc_5.1_r04")
    flags = cc.dreamcast_flags()
    source = F1 + F2 + F3 + F4
    with drivers.staged(cc) as stage:
        obj = stage.compile(source, fixed=flags).unit()
        alone = stage.compile(F4, fixed=flags).unit().slice_symbol("f4_pool")
    base = DREAMCAST - 6
    pool = obj.slice_symbol("f4_pool")
    assert pool.va == 18 and alone.va == 0 and alone.section_alignment == 4
    assert pool.raw_bytes[1] >> 4 == alone.raw_bytes[1] >> 4 == 0xD
    target = replace(pool, va=base + pool.va, linked=True)
    _reject(target, alone)
    _exact(target, pool)

    raw = bytes.fromhex("4360 0b00 0170 0b00 4250 03d0 4a20 0b00 0170 02d0 0b00 0900 78563412 90785634")
    functions = [dict(name=name, va=base + offset, size=size) for name, offset, size in
                 (("f1", 0, 6), ("f2", 6, 4), ("f3", 10, 8), ("f4_pool", 18, 14))]
    with short_temp_dir("sh-placement") as root:
        image = root / "image.bin"
        image.write_bytes(raw)
        (root / "src").mkdir()
        (root / "include").mkdir()
        (root / "src/group.c").write_bytes(source)
        unit = dict(source="group.c", va_start=base, va_end=base + len(raw), functions=functions)
        path = root / "manifest.json"
        path.write_text(json.dumps(dict(arch="sh4_le", image=image.name, base_va=base, symbols={},
                                        compiler=dict(id=cc.compiler_id, flags=flags), units=[unit])))
        tu = load_sh_manifest_tus(path)["group.c"]
        linked = LinkedTarget(load_flat_image(image, base, arch="sh4_le"), {})
        job = CompileJob(Toolchain(cc.files), compile_flags(flags, "shc"), "", None)
        report = verify_tu_object(tu, linked, obj, source=source, job=job)
        assert report.verified, report
