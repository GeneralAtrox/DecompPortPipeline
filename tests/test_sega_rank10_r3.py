"""SuperH branch destinations in parsed ELF, patched images and pending loader fixups."""
import struct
from dataclasses import replace

import pytest

from core.schema import RelocSite
from formats.base import address_site
from formats.elf import parse_elf_object
from formats.elf_sh import SH_KINDS
from matching.address_proof import Place
from matching.fast_verify import LinkedTarget, verify_object_against_target, verify_slice
from matching.sh.fixtures import Content, Reloc, write_elf
from tests.test_sega_rank10 import ARCHES, BASE, code, image
from tests.test_sega_rank10_r2 import BRANCHES, DATA, WORK, candidate, check


def parsed(arch, raw, branch, kind, call, *, define_g=False):
    """Use real ELF32 RELA rows. Cancel the data field so only its instruction bytes differ."""
    order = "big" if arch == "sh2_be" else "little"
    endian = ">" if order == "big" else "<"
    value = int.from_bytes(raw[8:12], order, signed=True)
    rows = (call, Reloc(8, "work", -value))
    functions = {"f": 0}
    if define_g:
        functions["g"] = 32
        raw = raw.ljust(32, b"\0") + code(arch, "000b 0009")
    data = bytearray(write_elf(Content(raw, functions, relocs=rows), endian))
    headers = struct.unpack_from(endian + "I", data, 32)[0]
    rela = struct.unpack_from(endian + "I", data, headers + 4 * 40 + 16)[0]
    # The fixture writer defaults to DIR32. Replace just the type byte of each r_info.
    for index, name in enumerate((branch, kind)):
        data[rela + index * 12 + (7 if order == "big" else 4)] = SH_KINDS[name]
    return parse_elf_object(bytes(data))


def pending(arch, raw, offset, branch, dest, kind):
    fixups = ((BASE + offset, address_site(0, branch, BASE + dest)),
              (BASE + 8, address_site(0, kind, WORK)))
    return LinkedTarget(replace(image(arch, raw), format_name="rel", fixups=fixups), {"work": WORK})


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("kind", DATA)
@pytest.mark.parametrize("word,branch", BRANCHES)
def test_r3_1(arch, kind, word, branch):
    raw, changed = (code(arch, word + " 0009 000b 0009 " + value + " 000b 0009")
                    for value in ("e000", "e001"))
    # The in-place branch adds four for B000/8900 and zero for AFFE/8BFE.
    call = Reloc(0, "f", 4 if word.endswith("00") else 8)
    unit = parsed(arch, raw, branch, kind, call)
    other = parsed(arch, changed, branch, kind, call)
    for target in (other, pending(arch, changed, 0, branch, 8, kind)):
        report = verify_object_against_target(target, unit, "f", va=BASE, size=len(raw))
        assert not report.verified and not report.exact_relocs and report.match_ratio < 1, report
    site, data = unit.slice_symbol("f").relocs
    assert (site.kind, site.target_kind, site.addend, data.addend) == (branch, "self", 8, 0)


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("kind", DATA)
@pytest.mark.parametrize("source", ["slice", "elf"])
@pytest.mark.parametrize("mode", ["direct", "patched", "pending"])
def test_r3_2(arch, kind, source, mode):
    raw = code(arch, "d101 0009 a000 0009 0000 0000 000b 0009")
    branch = "R_SH_IND12W"
    if source == "elf":
        obj = parsed(arch, raw, branch, kind, Reloc(4, "f", 8)).slice_symbol("f")
    else:
        sites = (RelocSite(4, branch, "defined", "f", 12), RelocSite(8, kind, "extern", "work"))
        obj = candidate(arch, raw, sites)

    def target(dest):
        if mode == "pending":
            linked = pending(arch, raw, 4, branch, dest, kind)
        else:
            value = WORK if kind == "R_SH_DIR32" else WORK - (BASE + 8)
            cell = value.to_bytes(4, "big" if arch == "sh2_be" else "little")
            jump = code(arch, "a002" if dest == 12 else "a000")
            final = raw[:4] + jump + raw[6:8] + cell + raw[12:]
            linked = LinkedTarget(image(arch, final), {"work": WORK})
        return linked.slice_for(obj, va=BASE, size=len(raw))

    if mode == "direct":
        check(obj, obj, valid=True)
    else:
        check(obj, target(12), valid=True)
        # A genuine branch to the pool still fails, whether encoded or recorded by the loader.
        check(obj, target(8))


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("kind", DATA)
@pytest.mark.parametrize("define_g", [False, True], ids=["external", "same-section"])
def test_r4_1(arch, kind, define_g):
    # A000 would branch into the pool at +8. The relocation goes to g outside f.
    raw = code(arch, "d101 0009 a000 0009 0000 0000 000b 0009")
    branch = "R_SH_IND12W"
    obj = parsed(arch, raw, branch, kind, Reloc(4, "g", -4), define_g=define_g)
    site = obj.slice_symbol("f").relocs[0]
    target_kind = "function" if define_g else "extern"
    assert (site.target_kind, site.target_name, site.addend) == (target_kind, "g", 0)
    img = pending(arch, raw, 4, branch, 32, kind).image
    target = LinkedTarget(img, {"work": WORK, "g": BASE + 32})
    report = verify_object_against_target(target, obj, "f", va=BASE, size=len(raw))
    assert report.verified and report.match_ratio == 1, report


@pytest.mark.parametrize("arch", ARCHES)
@pytest.mark.parametrize("kind", DATA)
def test_r4_1_known_symbol(arch, kind):
    # The BSR goes to g+4. Only a symbol map places g relative to f in these objects.
    def record(value):
        raw = code(arch, "b000 0009 000b 0009 " + value + " 000b 0009")
        return parsed(arch, raw, "R_SH_IND12W", kind, Reloc(0, "g", 0)).slice_symbol("f")

    before, after = record("e000"), record("e001")
    sides = {}
    known = {"f": [Place(BASE, before.size)], "g": [Place(BASE + 4, 0)]}
    report = verify_slice(before, after, sides=sides, known_symbols=known)
    assert not report.verified and not report.exact_relocs and report.match_ratio < 1, report
    known["g"] = [Place(BASE + 32, 0)]
    assert verify_slice(before, after, sides=sides, known_symbols=known).verified
