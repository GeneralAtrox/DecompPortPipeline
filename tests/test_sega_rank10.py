"""SuperH proofs from hand-encoded objects and images. No tools are started."""
import json
import struct
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

import pytest

import dp
from compilers import sh2_drivers as drivers, sh2_matrix as matrix
from compilers.sh2_probe import discover_functions
from core.schema import RelocSite
from formats.flat_image import FlatSpec, parse_flat_image
from matching import sh_fixtures as fx
from matching.fast_verify import LinkedTarget, verify_object_against_target, verify_slice
from matching.sh_function import compare_function
from matching.sh_verify import LAYOUT, POOL16, POOL32, ShFunction, ShTu, verify_sh_tu
from projects import sh2_manifest as manifest

BASE = 0x1000
ARCHES = ("sh2_be", "sh4_le")
FORMATS = ("elf", "sysrof", "sh_coff")
PROFILE = drivers.Sh2Compiler("shc_5.1_r11", "shc", ())


def code(arch, words):
    raw = bytes.fromhex(words)
    return raw if arch == "sh2_be" else b"".join(raw[i:i + 2][::-1] for i in range(0, len(raw), 2))


def little_coff(content):
    # These fixtures use short names and no COFF relocation records.
    data = bytearray(fx.write_coff(content))
    _, _, _, start, count, _, _ = struct.unpack_from(">HHIIIHH", data)
    for layout, first, rows in (("HHIIIHH", 0, 1), ("8sIIIIIIHHI", 20, 3),
                                ("8sIhHBB", start, count), ("I", start + 18 * count, 1)):
        for n in range(rows):
            at = first + n * struct.calcsize(">" + layout)
            struct.pack_into("<" + layout, data, at, *struct.unpack_from(">" + layout, data, at))
    data[:2] = b"\x50\x05"
    return bytes(data)


def make(arch, fmt, raw, **kwargs):
    content = fx.Content(raw, {"f": 0}, **kwargs)
    little = arch == "sh4_le"
    if fmt == "elf":
        data = fx.write_elf(content, "<" if little else ">")
    elif fmt == "sh_coff":
        data = little_coff(content) if little else fx.write_coff(content)
    else:
        data = fx.write_sysrof(content)
        if little:
            data = data.replace(fx._run(4, b" " + bytes(8) + b"\x02SH"),
                                fx._run(4, b"(" + bytes(8) + b"\x02SH"), 1)
    unit = drivers.parse_sh_object(data)
    assert (unit.arch, unit.format_name) == (arch, fmt)
    return unit


def image(arch, raw, base=BASE):
    return parse_flat_image(raw, FlatSpec(base, arch=arch))


def fast(unit, raw, base=BASE, size=None):
    return verify_object_against_target(image(unit.arch, raw, base), unit, "f",
                                        va=base, size=size or len(raw))


def whole(unit, raw, base=BASE, **kwargs):
    tu = ShTu(base, base + len(unit.sections[0].data), (ShFunction("f", base),), **kwargs)
    return verify_sh_tu(unit, image(unit.arch, raw, base), tu, {})


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("word", ["d101", "c701", "9102"])
def test_p0_1_placement(arch, fmt, word):
    tail = {"d101": "000b 0009 0009 1234 5678", "9102": "000b 0009 0009 1234",
            "c701": "0009 0009 0009 000b 0009"}[word]
    raw = code(arch, word + " " + tail)
    unit = make(arch, fmt, raw)
    assert fast(unit, raw).verified and whole(unit, raw).is_whole_file
    allowed = fmt == "sh_coff" and word == "9102"
    assert fast(unit, raw, BASE + 2).verified == allowed
    assert whole(unit, raw, BASE + 2).is_whole_file == allowed


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("arch", ARCHES)
def test_p0_1_whole_placement(arch, fmt):
    raw = code(arch, "d101 000b 0009 0009 0009 0009")
    unit = make(arch, fmt, raw)
    assert LAYOUT in whole(unit, raw, BASE + 2).codes
    if fmt != "sh_coff":
        assert unit.sections[0].alignment == 4


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("fmt", FORMATS)
def test_p0_2_partial(arch, fmt):
    raw = code(arch, "d101 000b 0009 0009 1234 5678")
    unit = make(arch, fmt, raw)
    unit = replace(unit, symbols=tuple(replace(s, size=10) if s.name == "f" else s for s in unit.symbols))
    assert fast(unit, raw, size=10).verified
    wrong = raw[:10] + bytes(2)
    assert not fast(unit, wrong, size=10).verified
    assert not fast(unit, raw[:10], size=10).verified
    other = replace(unit, sections=(replace(unit.sections[0], data=wrong), *unit.sections[1:]))
    assert not verify_object_against_target(other, unit, "f").verified
    bare = replace(unit.slice_symbol("f"), relocs=())
    assert not verify_slice(bare, bare).verified


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("word, error", [("d101", POOL32), ("9102", POOL16)])
def test_p0_3_missing(arch, fmt, word, error):
    raw = code(arch, word + " 000b 0009 0009")
    unit = make(arch, fmt, raw)
    report = whole(unit, raw + bytes(4))
    assert not report.verified and not report.is_whole_file and error in report.codes
    assert not report.function_verified("f")
    assert not fast(unit, raw + bytes(4), size=len(raw)).verified


def test_p0_3_separate_checked_section():
    raw = code("sh2_be", "d101 000b 0009 0009")
    data = bytes.fromhex("11223344")
    unit = make("sh2_be", "elf", raw, data=data)
    layout = dict(places={".data": BASE + 8}, data_size=4)
    assert whole(unit, raw + data, **layout).is_whole_file
    assert not whole(unit, raw + bytes(4), **layout).is_whole_file


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("kind, left, right", [
    ("R_SH_IND12W", "8ffe", "890e"), ("R_SH_DIR8WPN", "affe", "af0e"),
    ("R_SH_DIR8WPZ", "d101", "d100"), ("R_SH_DIR8WPL", "9102", "9101"),
    ("R_SH_DIR32", "8ffe", "890e"), ("R_SH_REL32", "8ffe", "890e"),
    ("R_SH_PCDISP", "8ffe", "890e"), ("SYSROF_PCREL12", "8ffe", "890e"),
])
def test_p0_4_incompatible(arch, kind, left, right):
    raw, linked = (code(arch, w + " 0009 000b 0009 1234 5678") for w in (left, right))
    site = RelocSite(0, kind, "extern", "work")
    unit = make(arch, "elf", raw)
    ours = replace(unit.slice_symbol("f"), relocs=(site,))
    theirs = replace(make(arch, "elf", linked).slice_symbol("f"), relocs=(site,))
    assert not verify_slice(theirs, ours).verified
    assert not verify_slice(ours, ours).verified
    target = LinkedTarget(image(arch, linked), {"work": BASE + 0x20})
    found = target.slice_for(ours, va=BASE, size=len(linked))
    assert found.relocs[0].target_kind == "invalid"
    assert not verify_slice(found, ours).verified


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("word, kind", [("b00e", "R_SH_IND12W"), ("890e", "R_SH_DIR8WPN"),
                                        ("8f0e", "R_SH_DIR8WPN")])
def test_p0_4_compatible(arch, word, kind):
    raw = code(arch, word + " 0009 000b 0009")
    obj = make(arch, "elf", raw).slice_symbol("f")
    ours = replace(obj, relocs=(RelocSite(0, kind, "extern", "work"),))
    target = LinkedTarget(image(arch, raw), {"work": BASE + 0x20})
    assert verify_slice(target.slice_for(ours, va=BASE, size=len(raw)), ours).verified


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("pool", ["2f86 4f22", "4f22 2f86", "b001 0009"])
def test_p1_1_discovery(arch, pool):
    raw = code(arch, "d101 000b 0009 0009 " + pool + " 2fe6 4f22 000b 0009")
    assert discover_functions(image(arch, raw)) == [BASE + 12]


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("word", ["d101", "9102"])
def test_p1_2_missing_cannot_lock(arch, word):
    raw = code(arch, word + " 000b 0009 0009")
    anchors = [matrix.Anchor(cat, BASE, cat, "") for cat in matrix.CATEGORIES]
    for extra in (b"", bytes.fromhex("12345678")):
        data = raw + extra
        match = compare_function(make(arch, "elf", data), "f", image(arch, data), BASE)
        trial = matrix.Trial(matrix.Vector("cc", ()), (), {a.name: match for a in anchors})
        assert (matrix._judge(anchors, [trial])[0] == "locked") == bool(extra)
        assert match.exact == (match.score == 1) == bool(extra)
        other = raw if extra else raw + bytes(4)
        assert not compare_function(make(arch, "elf", data), "f", image(arch, other), BASE).exact


def test_p1_3_manifest_flags():
    flags = PROFILE.dreamcast_flags(align16=True)
    config = {"id": PROFILE.compiler_id, "flags": list(flags)}
    assert manifest._compiler_flags(config) == flags
    for bad in (["-cpu=sh4"], [*flags, "-cpu=sh2"], [*flags, "-object=x"]):
        with pytest.raises(manifest.ManifestError):
            manifest._compiler_flags(dict(config, flags=bad))


def test_p1_3_manifest_compile(monkeypatch):
    raw = code("sh4_le", "000b 0009")
    unit = make("sh4_le", "sysrof", raw)
    stage = Mock()
    stage.compile.return_value.unit.return_value = unit
    monkeypatch.setattr(manifest, "find_compiler", lambda _: (PROFILE, ""))
    monkeypatch.setattr(manifest, "staged", lambda _: nullcontext(stage))
    flags = PROFILE.dreamcast_flags()
    source = b"void f(void) {}"
    row = {
        "image": "test.bin", "arch": "sh4_le", "base_va": BASE,
        "compiler": {"id": PROFILE.compiler_id, "flags": list(flags)},
        "units": [{"source": "a.c", "va_start": BASE, "va_end": BASE + 4,
                   "functions": [{"name": "f", "va": BASE}]}],
    }
    monkeypatch.setattr(manifest, "read_document", lambda _: row)
    monkeypatch.setattr(manifest, "read_folder", lambda _, ext: {"a.c": source} if ext == ".c" else {})
    monkeypatch.setattr(Path, "read_bytes", lambda _: raw)
    project = manifest.load_manifest("manifest.json")
    findings, results = manifest.verify_manifest(project)
    assert not findings and results[0].status == "MATCH"
    stage.compile.assert_called_once_with(source, (), {}, fixed=flags)
    row["arch"] = "sh2_be"
    with pytest.raises(manifest.ManifestError):
        manifest.load_manifest("manifest.json")


def test_p1_3_cli(monkeypatch, capsys):
    raw = code("sh4_le", "000b 0009")
    unit = make("sh4_le", "sysrof", raw)
    stage = Mock(compiler=PROFILE)
    stage.compile.return_value.unit.return_value = unit
    monkeypatch.setattr(drivers, "installed_compilers", lambda: ([PROFILE], {}))
    monkeypatch.setattr(matrix, "staged", lambda _: nullcontext(stage))
    monkeypatch.setattr(manifest, "read_anchors", lambda _: ([matrix.Anchor("f", BASE, "leaf", "x")], {}, {}))
    monkeypatch.setattr(Path, "read_bytes", lambda _: raw)
    args = ["sh2-probe", "--image", "test.bin", "--base", "1000", "--json", "--anchors", "a.json"]
    assert dp.main([*args, "--arch", "sh4_le"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["arch"] == "sh4_le"
    assert result["winning_profile"]["base_flags"] == list(PROFILE.dreamcast_flags())
    assert all(c.kwargs.get("fixed") == PROFILE.dreamcast_flags() for c in stage.compile.call_args_list)
    assert dp.main([*args, "--profile", "dreamcast"]) == 0
    assert json.loads(capsys.readouterr().out) == result
    assert dp.main([*args, "--profile", "dreamcast", "--arch", "sh2_be"]) == 2
    assert dp.main(args[:-2]) == 0
    assert json.loads(capsys.readouterr().out)["arch"] == "sh2_be"


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("addr", [0x800, 0x2010])
def test_p1_4_rel32(arch, addr):
    raw = code(arch, "d101 000b 0009 0009 0000 0000")
    endian = ">" if arch == "sh2_be" else "<"
    content = fx.Content(raw, {"f": 0}, relocs=(fx.Reloc(8, "work", 4),))
    data = bytearray(fx.write_elf(content, endian))
    headers = struct.unpack_from(endian + "I", data, 32)[0]
    rela = struct.unpack_from(endian + "I", data, headers + 4 * 40 + 16)[0]
    info = struct.unpack_from(endian + "I", data, rela + 4)[0]
    struct.pack_into(endian + "I", data, rela + 4, (info & ~255) | 2)
    unit = drivers.parse_sh_object(bytes(data))
    assert unit.relocs_by_section[1][0].kind == "R_SH_REL32"
    distance = (addr + 4 - (BASE + 8)) & 0xffffffff
    data = raw[:8] + distance.to_bytes(4, unit.endianness)

    def check(address):
        target = LinkedTarget(image(arch, data), {"work": address})
        return verify_object_against_target(target, unit, "f", va=BASE, size=len(raw))

    assert check(addr).verified
    assert not check(addr + 4).verified


@pytest.mark.parametrize("arch", ARCHES)
def test_p0_4_linked_branch(arch):
    left = code(arch, "8ffe 0009 000b 0009")
    right = code(arch, "890e 0009 000b 0009")
    unit = make(arch, "elf", left)
    site = RelocSite(0, "R_SH_IND12W", "extern", "work")
    ours = replace(unit.slice_symbol("f"), relocs=(site,))
    target = LinkedTarget(image(arch, right), {"work": BASE + 0x20})
    found = target.slice_for(ours, va=BASE, size=len(right))
    assert not verify_slice(found, ours).verified
    assert found.relocs[0].target_kind == "invalid"


@pytest.mark.parametrize("arch", ARCHES)
def test_p0_1_nonzero_symbol_offset(arch):
    raw = code(arch, "d101 000b 0009 1234 5678")
    content = fx.Content(code(arch, "0009") + raw, {"f": 2})
    unit = drivers.parse_sh_object(fx.write_elf(content, "<" if arch == "sh4_le" else ">"))
    assert fast(unit, raw, BASE + 2).verified
    assert not fast(unit, raw).verified


@pytest.mark.parametrize("arch", ARCHES)
def test_p0_2_shared_cell_and_changed_displacement(arch):
    raw = code(arch, "d101 000b 0009 0009 1234 5678 1234 5678")
    unit = make(arch, "elf", raw)
    unit = replace(unit, symbols=tuple(replace(s, size=8) if s.name == "f" else s for s in unit.symbols))
    assert fast(unit, raw, size=8).verified
    assert not fast(unit, code(arch, "d102") + raw[2:], size=8).verified
    assert not fast(unit, raw[:10] + bytes(2) + raw[12:], size=8).verified


def test_p0_2_shared_relocated_cell():
    pair = fx.coff_pair()
    size = pair.unit.symbol("fn_1").size

    def check(symbols):
        return verify_object_against_target(LinkedTarget(pair.image, symbols), pair.unit, "fn_1",
                                            va=fx.TEXT_VA, size=size)

    assert check(pair.symbols).verified
    assert not check(dict(pair.symbols, g_first=pair.symbols["g_first"] + 4)).verified


@pytest.mark.parametrize("arch", ARCHES)
def test_p0_3_hole_is_not_a_literal(arch):
    raw = code(arch, "d101 000b 0009 0009 1234 0009")
    unit = make(arch, "sysrof", raw, holes=((10, 12),))
    assert POOL32 in whole(unit, raw).codes
    assert not fast(unit, raw).verified
    assert not compare_function(unit, "f", image(arch, raw), BASE).exact


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("word, kind", [("9102", "R_SH_DIR8WPZ"), ("d101", "R_SH_DIR8WPL"),
                                        ("c701", "R_SH_DIR8WPL")])
def test_p0_4_pool_opcode_controls(arch, word, kind):
    raw = code(arch, word + " 000b 0009 0009 1234 5678")
    unit = make(arch, "elf", raw)
    obj = replace(unit.slice_symbol("f"), relocs=(RelocSite(0, kind, "self", "f", 8),))
    assert verify_slice(obj, obj).verified
    target = LinkedTarget(image(arch, raw)).slice_for(obj, va=BASE, size=len(raw))
    assert verify_slice(target, obj).verified


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("linked", [False, True], ids=["direct", "linked"])
class TestRank10R1:
    def check(self, arch, linked, raw, target, sites, work, *, size=None, valid=False):
        def candidate(data):
            unit = make(arch, "elf", data, relocs=(fx.Reloc(8, "work"),))
            symbols = tuple(replace(s, size=size or len(data)) if s.name == "f" else s for s in unit.symbols)
            return replace(unit, symbols=symbols, relocs_by_section={1: sites}).slice_symbol("f")

        obj = candidate(raw)
        if linked:
            found = LinkedTarget(image(arch, target), {"work": work}).slice_for(obj, va=BASE, size=obj.size)
        else:
            found = candidate(target)
        report = verify_slice(found, obj)
        assert report.verified == valid and (report.match_ratio == 1) == valid, report
        if not valid:
            assert not report.exact_relocs
            if linked:
                assert all(s.target_kind == "invalid" for s in found.relocs)

    @pytest.mark.parametrize("case", ["same", "branch", "overlap"])
    def test_r1_1(self, arch, linked, case):
        prefix = code(arch, "d101 000b 0009 0009")
        order = "big" if arch == "sh2_be" else "little"
        site = RelocSite(8, "R_SH_DIR32", "extern", "work")
        if case == "branch":
            raw = code(arch, "b00e 0009 000b 0009 0009 0009")
            branch = replace(site, offset=0, kind="R_SH_IND12W")
            self.check(arch, linked, raw, raw, (branch, branch), BASE + 0x20)
        elif case == "overlap":
            data = (0x1020).to_bytes(2, order) * 3
            self.check(arch, linked, prefix + bytes(6), prefix + data, (site, replace(site, offset=10)), 0x10201020)
        else:
            data = (0x18).to_bytes(4, order)
            self.check(arch, linked, prefix + bytes(4), prefix + data,
                       (site, replace(site, kind="R_SH_REL32")), BASE + 0x20)

    @pytest.mark.parametrize("kind, left, right, work", [
        ("R_SH_IND12W", "8ffe", "890a", 0x1020), ("R_SH_DIR8WPN", "89fe", "890a", 0x1020),
        ("R_SH_DIR8WPL", "d1fe", "d10a", 0x1034),
    ])
    def test_r1_2(self, arch, linked, kind, left, right, work):
        raw, target = (code(arch, "d101 000b 0009 0009 " + word + " 0009") for word in (left, right))
        self.check(arch, linked, raw, target, (RelocSite(8, kind, "extern", "work"),), work, size=8)

    @pytest.mark.parametrize("kind", ["R_SH_DIR32", "R_SH_REL32"])
    def test_r1_3(self, arch, linked, kind):
        raw, target = (code(arch, "b002 0009 000b 0009 " + word + " 000b 0009") for word in ("e000", "e001"))
        delta = 0x10000 if arch == "sh2_be" else 1
        work = delta + (BASE + 8 if kind == "R_SH_REL32" else 0)
        site = make(arch, "elf", raw, relocs=(fx.Reloc(8, "work"),)).relocs_by_section[1][0]
        self.check(arch, linked, raw, target, (replace(site, kind=kind),), work)

    @pytest.mark.parametrize("kind", ["R_SH_DIR32", "R_SH_REL32"])
    @pytest.mark.parametrize("size", [8, 12])
    def test_pool_control(self, arch, linked, kind, size):
        prefix = code(arch, "d101 000b 0009 0009")
        value = BASE + 0x20 if kind == "R_SH_DIR32" else 0x18
        data = value.to_bytes(4, "big" if arch == "sh2_be" else "little")
        self.check(arch, linked, prefix + bytes(4), prefix + data,
                   (RelocSite(8, kind, "extern", "work"),), BASE + 0x20, size=size, valid=True)
