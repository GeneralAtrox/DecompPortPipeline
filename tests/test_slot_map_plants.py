"""Stack diagnostics never turn a near match into an accepted function."""
from __future__ import annotations

import base64
from dataclasses import replace
from pathlib import Path

import pytest

from arch import get_adapter
from compilers.registry import load_registry
from core.schema import SliceRecord
from core.stamp import short_temp_dir
from formats import load_object
from matching.dossier import DossierInput, build_dossier
from matching.fast_verify import verify_slice
from matching.multi_ver import CompileJob, Toolchain, run_compiler
from matching.slot_map import analyze_slot_mapping


def sample(code, arch="x86_32"):
    data = bytes.fromhex(code)
    return SliceRecord("b", "bin", arch, "f", 0, len(data), ".text", base64.b64encode(data).decode())


def check_swap(a, b, offsets):
    result = verify_slice(a, b)
    assert not result.verified and not result.exact_bytes and result.match_ratio < 1
    report = analyze_slot_mapping(a, b)
    assert report and report.slot_neutral_opcodes_equal and report.is_bijection
    assert not report.splits and not report.merges and not report.residual_non_slot_insns
    x, y = offsets
    assert report.swaps == ((x, y), (y, x))
    assert result.mismatch_class.frame_layout and result.mismatch_class.slot_perm_only


@pytest.mark.plant
@pytest.mark.parametrize("arch,left,right,stack", [
    ("x86_32", "8b4110 8b5114", "8b4114 8b5110", "8b442404"),
    ("ppc_32_be", "80830010 80a30014", "80830014 80a30010", "80610008"),
    ("mips_32_le", "1000828c 1400838c", "1400828c 1000838c", "0800a28f"),
    ("sh4_le", "4451 4552", "4551 4452", "f251"),
    ("arm_32_le", "100094e5 141094e5", "140094e5 101094e5", "08009de5"),
    ("x86_32", "8b4510", "8b4514", "8b442404"),
    ("x86_64", "8b4510", "8b4514", "8b442404"),
    ("ppc_32_be", "807f0010", "807f0014", "80610008"),
    ("mips_32_le", "1000c28f", "1400c28f", "0800a28f"),
    ("sh4_le", "e451", "e551", "f251"),
    ("arm_64_le", "a01340b9", "a01740b9", "e00b40b9"),
])
def test_plant_non_stack_offsets(arch, left, right, stack):
    # With no stack access the API abstains. An unchanged stack anchor forces a report.
    assert analyze_slot_mapping(sample(left, arch), sample(right, arch)) is None
    a, b = (sample(stack + code, arch) for code in (left, right))
    report = analyze_slot_mapping(a, b)
    assert report and not report.slot_neutral_opcodes_equal and report.residual_non_slot_insns
    result = verify_slice(a, b)
    assert not result.verified
    assert not result.mismatch_class.slot_perm_only and not result.mismatch_class.frame_layout


@pytest.mark.plant
@pytest.mark.parametrize("arch,left,right", [
    ("x86_32", "8b442410 8b542414", "8b442414 8b542410"),
    ("x86_64", "8b442410 8b542414", "8b442414 8b542410"),
    ("ppc_32_be", "80610010 80810014", "80610014 80810010"),
    ("ppc_64_be", "80610010 80810014", "80610014 80810010"),
    ("mips_32_le", "1000a28f 1400a38f", "1400a28f 1000a38f"),
    ("mips_32_be", "8fa20010 8fa30014", "8fa20014 8fa30010"),
    ("sh4_le", "f451 f552", "f551 f452"),
    ("sh2_be", "51f4 52f5", "51f5 52f4"),
    ("arm_32_le", "10009de5 14109de5", "14009de5 10109de5"),
    ("thumb_32_le", "0498 0599", "0598 0499"),
    ("arm_64_le", "e01340b9 e11740b9", "e01740b9 e11340b9"),
    ("ppc_32_be", "7c3f0b78 807f0010 809f0014", "7c3f0b78 807f0014 809f0010"),
    ("mips_32_le", "25f0a003 1000c28f 1400c38f", "25f0a003 1400c28f 1000c38f"),
    ("sh4_le", "f36e e451 e552", "f36e e551 e452"),
    ("arm_64_le", "fd030091 a01340b9 a11740b9", "fd030091 a01740b9 a11340b9"),
])
def test_plant_swap_is_diagnostic_only(arch, left, right):
    check_swap(sample(left, arch), sample(right, arch), (16, 20))


@pytest.mark.plant
@pytest.mark.parametrize("arch,offset", [("x86_32", 12), ("x86_64", 4)])
def test_plant_push_depth(arch, offset):
    a, b = sample("5051 8b442414", arch), sample("8b442414 5051", arch)
    report = analyze_slot_mapping(a, b)
    assert report.swaps == ((offset, 20),)
    assert not report.slot_neutral_opcodes_equal and not report.is_bijection
    assert not verify_slice(a, b).mismatch_class.slot_perm_only


def test_sharing_and_dossier():
    a, b = sample("8b442410 8b542410"), sample("8b442410 8b542414")
    split, merge = analyze_slot_mapping(a, b), analyze_slot_mapping(b, a)
    assert split.splits == ((16, (16, 20)),) and merge.merges == (((16, 20), 16),)
    assert split.slot_neutral_opcodes_equal and not split.is_bijection and not merge.is_bijection
    result = verify_slice(a, b)
    assert not result.mismatch_class.slot_perm_only
    data = DossierInput("f", {}, slot_diff=(result, a, b))
    assert split.summary in build_dossier(data).markdown
    assert "Stack slots" not in build_dossier(replace(data, slot_diff=(verify_slice(a, a), a, a))).markdown


def test_partial_shift_and_changed_operand():
    a, b = sample("8b442410 8b542414"), sample("8b442410 8b542418")
    assert not verify_slice(a, b).mismatch_class.frame_layout
    assert not analyze_slot_mapping(a, sample("8b442410 8b4c2418")).slot_neutral_opcodes_equal


def toolchain(version, machine):
    if version == "14.44":
        for root in (Path("C:/Program Files/Microsoft Visual Studio"), Path("C:/Program Files (x86)/Microsoft Visual Studio")):
            for cl in root.glob(f"*/*/VC/Tools/MSVC/14.44.*/bin/Hostx64/{machine}/cl.exe"):
                return Toolchain((cl, cl.with_name("c1xx.dll"), cl.with_name("c2.dll")))
    else:
        for config in ("config.local.json", "D:/DecompilePipeline/config.local.json"):
            tool = load_registry(config=config).resolve(version).toolchain
            if tool:
                return tool
    pytest.skip(f"{version} {machine} unavailable")


@pytest.mark.parametrize("version,machine,base", [
    (v, "x86", reg) for v in ("msvc6.5_sp5", "msvc7.1", "14.44") for reg in ("esp", "ebp")
] + [("14.44", "x64", "rsp")])
def test_real_two_locals(version, machine, base):
    tc = toolchain(version, machine)
    flags = ("/nologo", "/O2", "/Oy-" if base == "ebp" else "/Oy", "/c", "{src}", "/Fo{obj}")
    if machine == "x64":
        flags = tuple(f for f in flags if f != "/Oy")
    if version == "14.44":
        flags += ("/GS-",)
    job = CompileJob(tc, flags, "h", sample("c3", "x86_64" if machine == "x64" else "x86_32"))

    def compile_pair(x, y):
        src = (f'extern "C" int f(int n) {{ volatile int a[2]; a[{x}]=n; a[{y}]=3; '
               f'return a[{x}]-a[{y}]; }}')
        with short_temp_dir("slots") as folder:
            unit = load_object(run_compiler(job, src.encode(), folder), "b")
            return unit.slice_symbol("f" if machine == "x64" else "_f")

    a, b = compile_pair(0, 1), compile_pair(1, 0)
    listing = get_adapter(a.arch).disasm(a.raw_bytes)
    assert any("[" + base in i.op_str for i in listing)
    check_swap(a, b, {"ebp": (-12, -8), "esp": (-8, -4), "rsp": (16, 20)}[base])

@pytest.mark.plant
def test_plant_relocation_and_slot_change():
    from core.schema import RelocSite

    site = RelocSite(5, "IMAGE_REL_I386_REL32", "extern", "_first")
    a = replace(sample("8b442410 e800000000"), relocs=(site,))
    b = replace(sample("8b442414 e800000000"), relocs=(replace(site, target_name="_other"),))
    report = analyze_slot_mapping(a, b)
    assert not report.slot_neutral_opcodes_equal and report.residual_non_slot_insns == 1
    assert not verify_slice(a, b).mismatch_class.slot_perm_only
    assert analyze_slot_mapping(a, replace(b, relocs=(site,))).slot_neutral_opcodes_equal


@pytest.mark.parametrize("prefix", ["558bec 8bed 33ed", "558bec 5d", "558bec 8be9"])
def test_frame_register_no_longer_established(prefix):
    assert analyze_slot_mapping(sample(prefix + "8b4510"), sample(prefix + "8b4514")) is None


@pytest.mark.parametrize("arch,prefix,left,right,offsets", [
    ("x86_32", "83ec10 5051 59 83c404", "8b442410", "8b442414", (0, 4)),
    ("x86_64", "55 4889e5 4883ec20", "8b45f8", "8b45fc", (-16, -12)),
    ("arm_32_le", "0db0a0e1", "10009be5", "14009be5", (16, 20)),
    ("thumb_32_le", "00af", "3869", "7869", (16, 20)),
    ("ppc_32_be", "9421ffe0", "80610010", "80610014", (-16, -12)),
    ("mips_32_le", "e0ffbd27", "1000a28f", "1400a28f", (-16, -12)),
    ("sh4_le", "e07f", "f451", "f551", (-16, -12)),
])
def test_frame_arithmetic(arch, prefix, left, right, offsets):
    report = analyze_slot_mapping(sample(prefix + left, arch), sample(prefix + right, arch))
    assert report.swaps == (offsets,) and report.slot_neutral_opcodes_equal


def test_unknown_architecture():
    assert analyze_slot_mapping(sample("00", "unknown"), sample("00")) is None

def test_zero_displacement_sh_and_x64_partial_register_clobber():
    check_swap(sample("f261 f152", "sh4_le"), sample("f151 f262", "sh4_le"), (0, 4))
    a, b = (sample("4889e5 89cd 8b45" + value, "x86_64") for value in ("10", "14"))
    assert analyze_slot_mapping(a, b) is None


def test_no_diagnostics_on_exact_bytes(monkeypatch):
    from matching import mismatch, slot_map
    from matching.plants import x86_sample

    def unexpected(*args):
        pytest.fail("exact bytes should bypass slot analysis")

    monkeypatch.setattr(mismatch, "compare_listings", unexpected)
    monkeypatch.setattr(slot_map, "analyze_slot_mapping", unexpected)
    a, b = x86_sample(), x86_sample(callee="_other")
    for other in (a, b):
        result = verify_slice(a, other)
        assert result.exact_bytes and result.verified == (other == a)
        packet = build_dossier(DossierInput("f", {}, slot_diff=(result, a, other)))
        assert "Stack slots" not in packet.markdown


def _reject_layout(a, b):
    result = verify_slice(a, b)
    assert not result.verified
    assert not result.mismatch_class.slot_perm_only and not result.mismatch_class.frame_layout
    return result


@pytest.mark.plant
@pytest.mark.parametrize("branch", ["7408", "7400", "eb00"])
def test_plant_branch_keeps_store_and_load_cfas(branch):
    # Store x and y, then compute y - x instead of x - y.
    prefix = "83ec10 894c2404 89542408 85c9 " + branch
    a, b = (sample(prefix + code + "83c410 c3") for code in ("8b442408 2b442404", "8b442404 2b442408"))
    report = analyze_slot_mapping(a, b)
    assert report and not report.is_bijection and report.splits and report.merges
    _reject_layout(a, b)


@pytest.mark.plant
@pytest.mark.parametrize("change", [
    "83e4f0", "8d642410", "29cc", "01dc", "ffd0", "85c9 7401 50", "50 75fd",
])
def test_plant_unproven_stack_depth(change):
    prefix = "83ec10 894c240c " + change
    a, b = (sample(prefix + code + "c3") for code in ("8b442404 2b442408", "8b442408 2b442404"))
    report = analyze_slot_mapping(a, b)
    assert report and not report.is_bijection
    _reject_layout(a, b)


@pytest.mark.plant
def test_plant_alignment_before_first_access():
    a, b = (sample("83e4f0 50 " + code + "c3") for code in ("8b442404 2b442408", "8b442408 2b442404"))
    assert not analyze_slot_mapping(a, b).is_bijection
    _reject_layout(a, b)


def test_forward_jump_skips_unreachable_stack_change():
    prefix = "83ec10 eb03 83e4f0 "
    a, b = (sample(prefix + code + "c3") for code in ("8b442404 2b442408", "8b442408 2b442404"))
    check_swap(a, b, (-12, -8))


@pytest.mark.parametrize("branch", ["7406", "eb00", "7401 50", "ffd0"])
def test_invariant_frame_pointer(branch):
    prefix = "55 8bec 83ec10 85c9 " + branch
    a, b = (sample(prefix + code + "c9c3") for code in ("8b45fc 2b45f8", "8b45f8 2b45fc"))
    check_swap(a, b, (-12, -8))


@pytest.mark.plant
def test_plant_bad_global_and_swapped_slot_on_same_instruction():
    from core.schema import RelocSite

    site = RelocSite(4, "IMAGE_REL_I386_DIR32", "extern", "_first")
    a = replace(sample("c7442410 00000000 8b442414 c3"), relocs=(site,))
    b = replace(sample("c7442414 00000000 8b442410 c3"), relocs=(replace(site, target_name="_WRONG_GLOBAL"),))
    result = _reject_layout(a, b)
    assert result.reloc_mismatches and "operand" in result.diff_shapes
    assert not analyze_slot_mapping(a, b).is_bijection
    check_swap(a, replace(b, relocs=(site,)), (16, 20))


@pytest.mark.plant
@pytest.mark.parametrize("count", [1, 2])
def test_plant_single_wrong_array_index(count):
    _reject_layout(sample("8b442410" * count + "c3"), sample("8b442414" * count + "c3"))


@pytest.mark.plant
@pytest.mark.parametrize("left,right", [
    ("8b442410 8b542414", "8b442414 8b542418"),
    ("83ec10 8b442404 83c410", "83ec14 8b442404 83c414"),
    ("8b442410", "51 8b442410 59"),
])
def test_plant_frame_shift_is_not_a_permutation(left, right):
    flags = verify_slice(sample(left + "c3"), sample(right + "c3")).mismatch_class
    assert flags.frame_layout and not flags.slot_perm_only


@pytest.mark.plant
def test_plant_frame_change_cannot_hide_an_unrelated_edit():
    a = sample("83ec10 8b442404 40 83c410 c3")
    b = sample("83ec14 8b442404 48 83c414 c3")
    _reject_layout(a, b)
