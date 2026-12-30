"""Real object checks for post-match local renaming. No target execution or model calls."""
from dataclasses import replace

import pytest

from compilers.registry import load_registry
from compilers.sh2 import drivers
from core.wave.lint_gate import apply_lint_gate, check_source_lint
from core.wave.project import compile_flags
from core.worker.sandbox import CheckResult
from core.worker.sealed_text import SealedText
from matching.cxx_types import TypedFunction
from matching.doctor.doctor_fixtures import MSVC_ROOT
from matching.doctor.permuter_batch import symbol_of
from matching.fast_verify import verify_slice
from matching.multi_ver import CompileJob, Toolchain
from matching.variant_compile import CompilerBackend
from modes.mode_a.cleanup import builds_verifier, clean_up, noncode_mismatch, other_function
from modes.mode_a.rename_locals import rename_placeholder_locals


@pytest.fixture(scope="module")
def vc():
    tc = load_registry(MSVC_ROOT.parents[2]).resolve("msvc6.5_sp5").toolchain
    if not tc:
        pytest.skip("MSVC 6.5 unavailable")
    return CompilerBackend(tc, ("/nologo", "/TC", "/O2", "/c", "{src}", "/Fo{obj}"), "work.c")


def job(cc, source, build="A", function="f"):
    unit = cc.compile_one(source)
    target = replace(unit.slice_symbol(symbol_of(unit, function)), build_id=build)
    return CompileJob(cc.toolchain, cc.flags, "fixture", target, cc.source_name, env=cc.env,
                      sealed_files=cc.sealed_files)


def proposals(source, function="f"):
    fn = TypedFunction(source, function)
    return [fn.with_edits(edits) for _, edits in rename_placeholder_locals(fn)]


@pytest.mark.plant
def test_plant_rename_static_local_c_bss_hash_swap(vc):
    # Scope 6 is part of the decorated name and reproduces the hash swap on SP5.
    source = ("int f(int x) {" + "{" * 5 + "static int a0; static int z9; extern int v1; "
              "a0 += x; z9 -= x; return a0 + z9;" + "}" * 6 + "\n")
    assert not proposals(source)
    forced = source.replace("a0", "z_first").replace("z9", "a_second")
    before, after = map(vc.compile_one, (source, forced))

    def offsets(unit, names):
        return [next(s.offset for s in unit.symbols if s.section == ".bss" and f"?{n}@" in s.name)
                for n in names]

    assert offsets(before, ("a0", "z9")) == [4, 0]
    assert offsets(after, ("z_first", "a_second")) == [0, 4]
    assert before.slice_symbol("_f").raw_bytes == after.slice_symbol("_f").raw_bytes
    assert noncode_mismatch(before, after) == "non-function symbols"
    assert not builds_verifier([job(vc, source)], before=source)(forced)


@pytest.mark.plant
def test_symbol_only_swap_and_noncode_sections(vc):
    source = "int left = 0, right = 0; int *link = &left; int f(int x) { return x; }\n"
    unit = vc.compile_one(source)
    objects = [s for s in unit.symbols if s.name in ("_left", "_right")]
    assert sorted(s.offset for s in objects) == [0, 4]
    changed = replace(unit, symbols=tuple(
        replace(s, offset=4 - s.offset) if s in objects else s for s in unit.symbols))
    assert other_function(unit, changed) is None
    assert noncode_mismatch(unit, changed) == "non-function symbols"
    data = next(s for s in unit.sections if s.name == ".data")
    for section in (replace(data, name=".other"), replace(data, size=data.size + 1),
                    replace(data, data=b"X" + data.data[1:])):
        assert noncode_mismatch(unit, replace(unit, sections=tuple(
            section if s == data else s for s in unit.sections)))
    assert unit.relocs_by_section[data.index]
    assert noncode_mismatch(unit, replace(unit, relocs_by_section={}))
    # No code relocation refers to either global. Only the data relocation changes.
    forced = source.replace("&left", "&right")
    assert other_function(unit, vc.compile_one(forced)) is None
    assert not builds_verifier([job(vc, source)], before=source)(forced)


@pytest.mark.plant
def test_plant_rename_macro_collision_rollback(vc):
    cc = replace(vc, sealed_files=(SealedText.of("hidden.h", "#define count (*g_err_ptr)\n"),))
    source = '#include "hidden.h"\nint get_count(void); int f(void) { int v1 = get_count(); return v1; }\n'
    assert proposals(source) == [source.replace("v1", "count")]
    result = clean_up(source, "f", builds_verifier([job(cc, source)]))
    assert result.was_match and result.trials == 2 and not result.kept and result.source == source


@pytest.mark.plant
def test_plant_rename_cpp_member_shadow(vc):
    cc = replace(vc, flags=tuple("/TP" if f == "/TC" else f for f in vc.flags))
    source = ("struct Node { int value; int calc(int); };\n"
              "int Node::calc(int a1) { int v1 = a1 + 1; return value + v1; }\n")
    result = clean_up(source, "Node::calc", builds_verifier([job(cc, source, function="calc")]))
    assert result.was_match and len(result.kept) == 2
    assert "int value =" not in result.source and "return value +" in result.source
    assert not check_source_lint(result.source)
    assert proposals(source.replace("a1 + 1", "get_value()"), "Node::calc")[-1].count("value_2") == 2


@pytest.mark.plant
def test_plant_rename_multibuild_ifdef_divergence(vc):
    header = SealedText.of("extra.h", "#ifdef BUILD_B\nint idx;\n#endif\n")
    a = replace(vc, sealed_files=(header,))
    b = replace(a, flags=("/DBUILD_B", *a.flags))
    source = ('int f(int x) {\n#include "extra.h"\nint v1;\n'
              'for (v1 = 0; v1 < x; ++v1) x -= 2; return x; }\n')
    jobs = job(a, source), job(b, source, "B")
    candidate = source.replace("v1", "idx")
    assert proposals(source) == [candidate]
    assert builds_verifier(jobs[:1], before=source)(candidate)
    assert not builds_verifier(jobs[1:], before=source)(candidate)
    result = clean_up(source, "f", builds_verifier(jobs))
    assert result.was_match and result.trials == 2 and result.source == source


@pytest.mark.plant
@pytest.mark.parametrize("stem", ["result", "unkThing", "pad0", "gap", "arg1", "local_aa",
                                  "v2", "a3", "switch", "m_size", "param_2", "field_0x20"])
def test_plant_rename_never_emits_lint_banned_stem(stem):
    source = f"int f() {{ int v1 = get_{stem}(); return v1; }}"
    [new] = proposals(source)
    assert new == source.replace("v1", "val")
    assert len(check_source_lint(new)) < len(check_source_lint(source))


@pytest.mark.parametrize("decl", ["static int", "extern int", "register int", "typedef int",
                                  "__declspec(align(8)) int", "int __attribute__((unused))",
                                  "[[maybe_unused]] int", "int\n#ifdef OPT\nstatic\n#endif\n"])
def test_excluded_declarations(decl):
    assert not proposals(f"int f() {{ {decl} v1; return 1; }}")


def test_inference_and_token_boundaries():
    source = ("int f(int param_1, int arg0) { int item; int v1; v1 = find_item(); "
              "int local_ab = items[0]; int iVar1 = slSin(arg0); int result = p->position; "
              "return v1 + param_1 + p->v1 + local_ab + iVar1 + result; }")
    clean = clean_up(source, "f", lambda _: True).source
    assert "int input, int input_2" in clean
    assert "item_2 = find_item()" in clean and "item_3 = items" in clean
    assert "sin_val = slSin(input_2)" in clean and "position_2 = p->position" in clean
    assert "p->v1" in clean
    assert not proposals("int f(int v1) { { static int v1; } return v1; }")
    assert not proposals("#define STORE static\nint f() { STORE int v1; return v1; }")
    assert not proposals("int f() { int v1(int); return v1(1); }")
    assert not proposals("int f() { storage int v1; return v1; }")


SOURCE = """int f(int x) {
    int iVar1 = x + 7;
    int local_8 = iVar1 * 3;
    int v1 = local_8 ^ x;
    int result = v1 - 2;
    return result;
}
"""


@pytest.mark.parametrize("name", ["msvc6.5_sp5", "shc_5.1_r04", "gnu_sh_2.7_96q3"])
def test_real_lint_gate(name, request):
    if name == "msvc6.5_sp5":
        cc = request.getfixturevalue("vc")
    else:
        driver, reason = drivers.find_compiler(name)
        if not driver:
            pytest.skip(reason)
        if driver.family == "shc":
            cc = CompilerBackend(Toolchain(driver.files), compile_flags(driver.dreamcast_flags(), "shc"))
        else:
            tools = str(driver.files[0].parent)
            cc = CompilerBackend(Toolchain(driver.files), ("-m2", "-mb", "-O2", "-c", "{src}", "-o", "{obj}"),
                                 "work.c", env={"GCC_EXEC_PREFIX": tools + "\\", "PATH": tools})
    build = job(cc, SOURCE)
    gate = CheckResult(1.0, verified=True, cfg_matches=True)
    assert apply_lint_gate(gate, SOURCE.encode()).lint_rejected
    result = clean_up(SOURCE, "f", builds_verifier([build]))
    assert result.was_match and len(result.kept) == 4
    before, after = map(cc.compile_one, (SOURCE, result.source))
    report = verify_slice(build.target, after.slice_symbol(build.target.symbol_id))
    assert report.verified and report.exact_bytes and report.exact_relocs
    assert noncode_mismatch(before, after) is None
    assert apply_lint_gate(gate, result.source.encode()).verified


def test_automatic_local_all_64_declaration_residues(vc):
    for residue in range(64):
        prefix = "".join(f"extern int slot{i};\n" for i in range(residue))
        source = prefix + "int f(int x) { int v1 = x * 7; return v1 ^ x; }\n"
        [candidate] = proposals(source)
        before, after = map(vc.compile_one, (source, candidate))
        assert other_function(before, after) is None, residue
        assert noncode_mismatch(before, after) is None, residue
