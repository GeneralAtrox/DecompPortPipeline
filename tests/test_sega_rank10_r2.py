"""SuperH slice boundaries and branch destinations, with synthetic objects and images."""
from dataclasses import replace

import pytest

from core.schema import RelocSite
from formats.base import address_site
from matching.fast_verify import LinkedTarget, verify_slice
from matching.sh_fixtures import Reloc
from tests.test_sega_rank10 import ARCHES, BASE, code, image, make

DATA = ("R_SH_DIR32", "R_SH_REL32")
BRANCHES = (("b000", "R_SH_IND12W"), ("affe", "R_SH_IND12W"),
            ("8900", "R_SH_DIR8WPN"), ("8bfe", "R_SH_DIR8WPN"))
WORK = 0x2000


def candidate(arch, raw, sites, start=0, size=None):
    unit = make(arch, "elf", raw, relocs=(Reloc(8, "work"),))
    symbols = tuple(replace(s, offset=start, size=size or len(raw) - start, dropped_padding=0)
                    if s.name == "f" else s for s in unit.symbols)
    return replace(unit, symbols=symbols, relocs_by_section={1: sites}).slice_symbol("f")


def check(obj, target, valid=False):
    report = verify_slice(target, obj)
    assert report.verified == valid and (report.match_ratio == 1) == valid, report
    assert report.exact_relocs == valid, report


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("linked", [False, True], ids=["direct", "linked"])
class TestRank10R2:
    @pytest.mark.parametrize("kind", DATA)
    @pytest.mark.parametrize("start,size,at", [
        (0, 6, 6), (0, 6, 10),  # the cell at +8 is outside the slice
        (0, 14, 6), (0, 14, 10),  # the same cell inside the slice
        (8, 6, 6), (0, 8, 6),  # crossing the left or right function boundary
    ])
    def test_r2_1(self, arch, linked, kind, start, size, at):
        raw = code(arch, "d101 000b 0009 0009 000b 0009 0009")
        site = RelocSite(at, kind, "extern", "work")
        obj = candidate(arch, raw, (site,), start, size)
        value = int.from_bytes(raw[at:at + 4], "big" if arch == "sh2_be" else "little")
        work = value + (BASE + at if kind == "R_SH_REL32" else 0)
        target = LinkedTarget(image(arch, raw), {"work": work})
        found = target.slice_for(obj, va=BASE + start, size=size) if linked else obj
        check(obj, found)
        assert any(s.target_kind == "invalid" for s in obj.relocs)
        assert any(s.target_kind == "invalid" for s in found.relocs)

    @pytest.mark.parametrize("kind", DATA)
    @pytest.mark.parametrize("word,branch", BRANCHES)
    def test_r2_2(self, arch, linked, kind, word, branch):
        # The encoded displacement leads to +4 or +0. The resolved destination is f+8.
        raw, changed = (code(arch, word + " 0009 000b 0009 " + value + " 000b 0009")
                        for value in ("e000", "e001"))
        sites = (RelocSite(0, branch, "defined", "f", 8), RelocSite(8, kind, "extern", "work"))
        obj = candidate(arch, raw, sites)
        assert obj.relocs[0].target_kind == "self" and obj.relocs[0].addend == 8
        if linked:
            # Loader fixups give the final addresses before the fields have been patched.
            fixups = ((BASE, address_site(0, branch, BASE + 8)), (BASE + 8, address_site(0, kind, WORK)))
            target = replace(image(arch, changed), format_name="rel", fixups=fixups)
            found = LinkedTarget(target, {"work": WORK}).slice_for(obj, va=BASE, size=len(raw))
        else:
            found = candidate(arch, changed, sites)
        check(obj, found)
        if linked:
            assert found.relocs[1].target_kind == "invalid"

    @pytest.mark.parametrize("word,branch", BRANCHES)
    def test_branch_control(self, arch, linked, word, branch):
        raw = code(arch, word + " 0009 000b 0009 e000 000b 0009")
        obj = candidate(arch, raw, (RelocSite(0, branch, "defined", "f", 8),))
        final = code(arch, word[:2] + "02" if branch == "R_SH_DIR8WPN" else word[0] + "002") + raw[2:]
        target = LinkedTarget(image(arch, final))
        check(obj, target.slice_for(obj, va=BASE, size=len(raw)) if linked else obj, valid=True)

    @pytest.mark.parametrize("at", [4, 8, 12])
    def test_boundary_control(self, arch, linked, at):
        raw = code(arch, "d101 0009 0009 0009 0000 0000 0009 0009")
        site = RelocSite(at, "R_SH_DIR32", "extern", "work")
        # Adjacent fields outside the function can end at the cell or start just after it.
        obj = candidate(arch, raw, (site,), size=4)
        value = WORK.to_bytes(4, "big" if arch == "sh2_be" else "little")
        final = raw[:8] + value + raw[12:] if at == 8 else raw
        target = LinkedTarget(image(arch, final), {"work": WORK})
        check(obj, target.slice_for(obj, va=BASE, size=4) if linked else obj, valid=True)

    def test_r2_2_offset_from_another_symbol(self, arch, linked):
        raw = code(arch, "0009 0009 b000 0009 000b 0009 e000 000b 0009")
        unit = make(arch, "elf", raw, relocs=(Reloc(12, "work"),))
        anchor = replace(unit.symbol("f"), name="before", size=4)
        sites = (RelocSite(4, "R_SH_IND12W", "defined", "before", 12),
                 RelocSite(12, "R_SH_DIR32", "extern", "work"))
        symbols = (anchor, replace(unit.symbol("f"), offset=4, size=len(raw) - 4), unit.symbol("work"))
        obj = replace(unit, symbols=symbols, relocs_by_section={1: sites}).slice_symbol("f")
        assert (obj.relocs[0].target_kind, obj.relocs[0].addend) == ("self", 8)
        final = code(arch, "b002") + raw[6:]
        target = LinkedTarget(image(arch, final))
        found = target.slice_for(obj, va=BASE, size=obj.size) if linked else obj
        check(obj, found)


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("at", [6, 10])
def test_r2_1_image_fixup(arch, at):
    raw = code(arch, "d101 000b 0009 0009 0000 0000 0009")
    obj = candidate(arch, raw, (), size=6)
    fixups = ((BASE + at, address_site(0, "R_SH_DIR32", WORK)),)
    target = LinkedTarget(replace(image(arch, raw), fixups=fixups))
    check(obj, target.slice_for(obj, va=BASE, size=6))


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("kind", DATA)
def test_r2_2_linked_address(arch, kind):
    raw = code(arch, "b000 0009 000b 0009 e000 000b 0009")
    branch = replace(address_site(0, "R_SH_IND12W", BASE + 4), addend=4)
    sites = (branch, address_site(8, kind, WORK))
    record = image(arch, raw).slice_va(BASE, len(raw), "f", sites)
    check(record, record)


@pytest.mark.parametrize("arch", ARCHES)
def test_r2_2_linked_name(arch):
    raw = code(arch, "b000 0009 000b 0009 e000 000b 0009")
    sites = (RelocSite(0, "R_SH_IND12W", "extern", "inside", 4),
             RelocSite(8, "R_SH_DIR32", "extern", "work"))
    obj = replace(candidate(arch, raw, ()), relocs=sites)
    target = LinkedTarget(image(arch, raw), {"inside": BASE + 4})
    found = target.slice_for(obj, va=BASE, size=len(raw))
    assert found.relocs[1].target_kind == "invalid"
