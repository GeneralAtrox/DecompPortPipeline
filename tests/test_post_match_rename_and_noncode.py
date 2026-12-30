"""Real object checks for post-match local renaming. No target execution or model calls."""
from dataclasses import replace
from pathlib import Path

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


@pytest.fixture
def cc(name, request):
    if name == "msvc6.5_sp5":
        yield request.getfixturevalue("vc")
        return
    driver, reason = drivers.find_compiler(name)
    if not driver:
        pytest.skip(reason)
    if driver.family == "shc":
        yield CompilerBackend(Toolchain(driver.files), compile_flags(driver.dreamcast_flags(), "shc"))
        return
    with drivers.staged(driver) as stage:
        env = stage.environment()
        tools = Toolchain(tuple(Path(env["PATH"]) / p.name for p in driver.files))
        yield CompilerBackend(tools, ("-m2", "-mb", "-O2", "-c", "{src}", "-o", "{obj}"),
                              "work.c", env=env)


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
                    replace(data, readonly=True), replace(data, bss=True), replace(data, is_comdat=True),
                    replace(data, associated_with=1), replace(data, coff_selection=2),
                    replace(data, data=b"X" + data.data[1:])):
        assert noncode_mismatch(unit, replace(unit, sections=tuple(
            section if s == data else s for s in unit.sections)))
    for attr in ({"is_weak": True}, {"weak_default": "_right"}, {"is_comdat": True}):
        assert noncode_mismatch(unit, replace(unit, symbols=tuple(
            replace(s, **attr) if s == objects[0] else s for s in unit.symbols)))
    assert unit.relocs_by_section[data.index]
    assert noncode_mismatch(unit, replace(unit, relocs_by_section={}))
    # No code relocation refers to either global. Only the data relocation changes.
    forced = source.replace("&left", "&right")
    assert other_function(unit, vc.compile_one(forced)) is None
    assert not builds_verifier([job(vc, source)], before=source)(forced)


@pytest.mark.plant
@pytest.mark.parametrize("name", ["msvc6.5_sp5", "gnu_sh_2.9_990407"])
def test_linkage_change(cc):
    source = "static int g = 5; int f(void) { return g; }\n"
    changed = source.removeprefix("static ")
    before, after = map(cc.compile_one, (source, changed))
    assert [next(s.storage_class for s in u.symbols if s.name in ("g", "_g"))
            for u in (before, after)] == ["static", "external"]
    assert noncode_mismatch(before, after) == "non-function symbols"
    verify = builds_verifier([job(cc, source)])
    assert verify(source) and not verify(changed)


@pytest.mark.plant
@pytest.mark.parametrize("name", ["gnu_sh_2.9_990407"])
def test_alignment_change(cc):
    source = "int g __attribute__((aligned(4))) = 5; int f(void) { return g; }\n"
    changed = source.replace("aligned(4)", "aligned(16)")
    before, after = map(cc.compile_one, (source, changed))
    assert [next(s.alignment for s in u.sections if s.name == ".data")
            for u in (before, after)] == [4, 16]
    assert noncode_mismatch(before, after) == "non-executable sections"
    verify = builds_verifier([job(cc, source)])
    assert verify(source) and not verify(changed)


@pytest.mark.plant
@pytest.mark.parametrize("name", ["gnu_sh_2.7_96q3"])
def test_sh_coff_table_in_code(cc):
    source = "static const short t[4] = {1,2,3,4}; int f(int i) { return t[i]; }\n"
    changed = source.replace("3,4", "9,4")
    before, after = map(cc.compile_one, (source, changed))
    assert before.text_data and before.text_data == after.text_data
    assert before.slice_symbol("f").raw_bytes == after.slice_symbol("f").raw_bytes
    assert noncode_mismatch(before, after) == "data in executable sections"
    verify = builds_verifier([job(cc, source)])
    assert verify(source) and not verify(changed)


@pytest.mark.plant
@pytest.mark.parametrize("name", ["shc_5.1_r04"])
def test_sysrof_uninitialized_range(cc):
    unit = cc.compile_one("int g = 5; int f(void) { return g; }\n")
    data = next(s for s in unit.sections if s.name == ".data")
    changed = replace(unit, holes={**unit.holes, data.index: ((1, 4),)})
    assert noncode_mismatch(unit, changed) == "non-executable sections"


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
                                  "__asm__", "_asm",
                                  "__declspec(align(8)) int", "int __attribute__((unused))",
                                  "[[maybe_unused]] int", "int\n#ifdef OPT\nstatic\n#endif\n"])
def test_excluded_declarations(decl):
    assert not proposals(f"int f() {{ {decl} v1; return 1; }}")


@pytest.mark.plant
@pytest.mark.parametrize("shadow", [
    "if (0) static int *v1;", "if (0) {} else extern int *v1;", "while (0) register int *v1;",
    "{ static *v1; use(v1); }", "{ extern *v1; use(v1); }", "{ register *v1 = 0; use(v1); }",
    "{ static *const volatile *v1; }", "if (int *v1 = get_p()) use(v1);",
    "while (int *v1 = get_p()) use(v1);", "switch (int v1 = get_i()) { default: break; }",
    "for (int *v1 = get_p(); v1; ++v1) use(v1);", "try {} catch (Err &v1) { use(v1); }",
])
def test_shadowed_placeholder(shadow):
    assert not proposals(f"int f(int v1) {{ {shadow} return v1; }}")


_MISSED_SHADOWS = (
    "if (0) { static int (*v1)(int); }",
    "{ int (*v1)(int) = 0; if (v1) return 1; }",
    "{ extern int (*v1)(void); }",
    "{ static *a, *v1; }",
    "{ typedef int (*v1)(int); }",
    "{ struct { int x; } v1 = {0}; if (v1.x) return 1; }",
)


@pytest.mark.plant
@pytest.mark.parametrize("shadow", [
    *_MISSED_SHADOWS,
    "{ int (*v1)[4]; }", "{ int (v1); }", "{ int a, (*v1)(int); }",
    "{ struct Node (v1); }", "{ T (*a)(int), (*v1)(int); }",
    "{ int __attribute__((unused)) (*v1)(int); }", "{ int __declspec(align(8)) (v1); }",
    "{ union U { int x; } a, *v1; }", "{ enum E { a, v1 }; }",
    "{ __asm { mov eax, v1 } }", "for (int a, (*v1)(int); ; ) break;",
    "if (static int x = v1; x) return 0;", "while (int x __attribute__((unused)) = v1) break;",
    "switch (static int x = v1; x) {}", "try {} catch (int (*v1)(int)) {}",
    "{ using ns::v1; int n = sizeof(v1); }", "{ Box<int> v1 = {0}; if (v1.x) return 1; }",
    "{ Box<int> *v1 = 0; if (v1) return 1; }", "{ int (Node::*v1)(int) = 0; if (v1) return 1; }",
    "{ int &&v1 = 0; }", "{ int *[[maybe_unused]] v1 = 0; }",
    "{ ::T (*a)(int), (*v1)(int); }", "{ T (*v1) = 0; }", "{ T (v1) = 0; }", "{ T (*v1), *a; }",
    "if (0) { ext_int (*v1); }", "try {} catch (...) {} int a = 1, v1 = 2;",
    "try { int a = 1, v1 = 2; } catch (...) {}", "{ auto [a, v1] = pair; }",
    "{ decltype(v1) v1 = 0; }", "{ auto g = [=](int v1) { return v1; }; }",
])
def test_missed_declarator(shadow):
    source = f"int f(int v1) {{ {shadow} return v1 + 1; }}"
    assert not proposals(source)


@pytest.mark.plant
@pytest.mark.parametrize("name", ["msvc6.5_sp5", "shc_5.1_r04"])
@pytest.mark.parametrize("shadow", (*_MISSED_SHADOWS, "{ T (*v1) = 0; if (v1) return 1; }",
                                    "{ T (v1) = 0; if (v1) return 1; }",
                                    "{ T (*v1), *a; v1 = 0; a = v1; if (a) return 1; }"))
def test_missed_declarator_cleanup(cc, shadow):
    source = f"typedef int T;\nint f(int v1) {{ {shadow} return v1 + 1; }}\n"
    result = clean_up(source, "f", builds_verifier([job(cc, source)]))
    assert result.was_match and not result.kept and result.source == source


@pytest.mark.plant
@pytest.mark.parametrize(("prefix", "body"), [
    ("namespace ns { extern char v1[4]; }\n", "int n = 0; { using ns::v1; n = sizeof(v1); } return v1 + n;"),
    ("template <class U> struct Box { U x; };\n", "{ Box<int> v1 = {0}; if (v1.x) return 1; } return v1 + 1;"),
    ("template <class U> struct Box { U x; };\n", "{ Box<int> *v1 = 0; if (v1) return 1; } return v1 + 1;"),
    ("struct Node { int m(int); };\n", "{ int (Node::*v1)(int) = 0; if (v1) return 1; } return v1 + 1;"),
    ("typedef int T;\n", "{ ::T (*a)(int), (*v1)(int); v1 = 0; if (v1) return 1; } return v1 + 1;"),
    ("", "{ try {} catch (...) {} int a = 1, v1 = 2; if (a + v1) return 1; } return v1 + 1;"),
    ("", "try { int a = 1, v1 = 2; if (a + v1) return 1; } catch (...) {} return v1 + 1;"),
])
def test_cpp_missed_declarator_and_using_cleanup(vc, prefix, body):
    cc = replace(vc, flags=("/GX", *("/TP" if f == "/TC" else f for f in vc.flags)))
    source = f"{prefix}int f(int v1) {{ {body} }}\n"
    result = clean_up(source, "f", builds_verifier([job(cc, source)]))
    assert result.was_match and not result.kept and result.source == source


@pytest.mark.plant
@pytest.mark.parametrize("macro", ["#define ext_int extern int\n", "#define ext_int static int\n"])
def test_sealed_header_storage_macro_cleanup(vc, macro):
    cc = replace(vc, sealed_files=(SealedText.of("defs.h", macro),))
    source = '#include "defs.h"\nint f(int v1) { if (0) { ext_int (*v1); } return v1 + 1; }\n'
    result = clean_up(source, "f", builds_verifier([job(cc, source)]))
    assert result.was_match and not result.kept and result.source == source


def test_call_and_condition_are_separate_from_unsafe_declarations():
    source = ("int f(int v1) { int x = read(0, v1); if (v1) { static int y; use(v1); } "
              "if (x > v1) x >>= v1; return (v1) + x; }")
    assert proposals(source) == [source.replace("v1", "input")]


def test_pointer_use_after_expression_keyword():
    source = "int f(int *v1) { return *v1 + sizeof *v1; }"
    assert proposals(source) == [source.replace("v1", "ptr")]


def test_constructor_initializer_target(vc):
    header = SealedText.of("hit.h", "struct Hit { int result; Hit(int); };\n")
    cc = replace(vc, flags=tuple("/TP" if f == "/TC" else f for f in vc.flags), sealed_files=(header,))
    source = '#include "hit.h"\nHit::Hit(int result) : result(result) {}\n'
    expected = '#include "hit.h"\nHit::Hit(int input) : result(input) {}\n'
    assert proposals(source, "Hit::Hit") == [expected]
    verify = builds_verifier([job(cc, source, function=r"\?0Hit")])
    assert clean_up(source, "Hit::Hit", verify).source == expected


def test_braced_initializer_before_constructor_body():
    source = "Hit::Hit(int result) : flags(0), result{result} { use(result); }"
    expected = "Hit::Hit(int input) : flags(0), result{input} { use(input); }"
    assert proposals(source, "Hit::Hit") == [expected]


@pytest.mark.parametrize("base", ["ns::Base", "Base<int>", "ns::Base<Box<int>>"])
def test_qualified_braced_base_initializer(base):
    source = f"Hit::Hit(int result) : {base}{{}}, result(result) {{ int x = result; }}"
    expected = f"Hit::Hit(int input) : {base}{{}}, result(input) {{ int x = input; }}"
    assert proposals(source, "Hit::Hit") == [expected]


def test_multibuild_local_declarations(vc):
    a = replace(vc, flags=("/DBUILD_A", *vc.flags))
    source = ("int f(int x) {\n#ifdef BUILD_A\n int v1 = x + 1;\n#else\n int v1 = x + 2;\n"
              "#endif\n return v1; }\n")
    jobs = job(a, source), job(vc, source, "B")
    assert jobs[0].target.raw_bytes != jobs[1].target.raw_bytes
    expected = source.replace("v1", "val")
    assert proposals(source) == [expected]
    assert clean_up(source, "f", builds_verifier(jobs)).source == expected
    assert not proposals(source.replace("int v1 = x + 2", "static int v1 = 2"))
    assert not proposals(source.replace("#else", "#endif\n#ifdef BUILD_B"))
    assert not proposals(source.replace("#else", "#else\n use(v1);"))
    assert not proposals(source.replace("int v1 = x + 2;", "{ int v1 = x + 2; }"))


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
def test_real_lint_gate(cc):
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
