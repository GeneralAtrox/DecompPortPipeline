"""WS3 plants and compiled byte comparisons. No linked image is executed."""
import os
from unittest.mock import patch

import pytest

from compilers.registry import load_registry
from core.onboard.pe_tables import PeTables
from formats.base import BinaryImage, SectionView
from matching.cxx_types import TypedFunction
from matching.doctor.doctor import rules_for
from matching.doctor.doctor_fixtures import goal_of, has_msvc, msvc
from matching.doctor.permuter import permute_near_miss
from matching.doctor.permuter_plants import _numbers
from matching.doctor.rewrites_unify import block_scope_narrow, guard_merge, return_unify
from matching.doctor.rewrites_x86_fp import fp_paren_expr
from matching.starter import cold_sig_bridge as bridge
from matching.starter.indexed import IndexedNames
from matching.starter.win32_tables import resolve_unresolved_calls
from matching.variant_compile import CompilerBackend
from modes.mode_a.lint import lint_source
from modes.mode_a.plants_mode_a import STRICT


def _variants(rule, source):
    fn = TypedFunction(source, "f")
    return [fn.with_edits(edits) for edits in rule(fn)]


@pytest.mark.plant
@pytest.mark.parametrize("control", [
    "for(;x;) return x;", "while(x) return x;", "switch(x){case 1:return x;}",
    "do {return x;} while(x);", "if(x) return x; x++;", "goto end; end: x++;",
])
def test_pf31_non_tail(control):
    assert not _variants(return_unify, "int f(int x){" + control + "if(x) return x; return 0;}")


@pytest.mark.plant
@pytest.mark.parametrize("rule,body", [
    (guard_merge, "if(p)return p; p++; if(p)return p;"),
    (guard_merge, "if(p){if(int x=p)return x;}"),
    (guard_merge, "if(int x=p){if(x)return x;}"),
    (guard_merge, "if(p)return 1; if(!p)return 1;"),
    (block_scope_narrow, "int v; if(p){v=p;}else{v=p+1;}"),
    (block_scope_narrow, "int v; while(p){v=p; p=v-1;}"),
    (block_scope_narrow, "int v; if(p){v=p; while(v){v--;}}"),
    (block_scope_narrow, "int v=p; if(p){p=v;}"),
])
def test_pf32_unsafe_merge_or_move(rule, body):
    assert not _variants(rule, "int f(int p){" + body + "return p;}")


@pytest.mark.plant
@pytest.mark.parametrize("label", ["case B:", "default:", "entry:"])
@pytest.mark.parametrize("body", ["if(a) {} if(b) return 7;", "if(a) if(b) {} return 7;"])
def test_guard_merge_keeps_controlled_labels(label, body):
    source = "int f(int x,int a,int b){switch(x){case A: " + body.format(label) + " break;} return 0;}"
    assert not _variants(guard_merge, source)


@pytest.mark.plant
def test_guard_merge_skips_goto():
    assert not _variants(guard_merge, "int f(int a,int b){goto L; L: if(a){if(b)return 7;}return 0;}")


@pytest.mark.plant
@pytest.mark.parametrize("source", [
    "int f(int x){ if(x>0) return 1; return 1; }",
    "int f(int x){ if(x>0) return x + 1; return x+1; }",
])
def test_return_unify_does_not_introduce_identical_arms(source):
    assert not lint_source(source, policy=STRICT).bans
    for variant in _variants(return_unify, source):
        assert not lint_source(variant, policy=STRICT).bans


@pytest.mark.plant
@pytest.mark.parametrize("body", ["if(a)return a;return b;", "int rv; if(a)rv=a;else rv=b;return rv;"])
def test_return_unify_filters_strict_bans_in_both_directions(body):
    source = "int f(int a,int b){" + body + "}"
    assert _variants(return_unify, source)
    assert not _variants(return_unify, "/* unapproved comment */ " + source)


@pytest.mark.plant
@pytest.mark.parametrize("prefix,condition", [
    ("reg(&a);", "(*fp)()"), ("", "(*fp)()"), ("", "ops[i]()"), ("reg(&a);", "flag"), ("reg(&(a));", "flag"),
])
def test_return_unify_preserves_default_read(prefix, condition):
    source = "int f(int a){" + prefix + " if (" + condition + ") return 1; return a; }"
    variants = _variants(return_unify, source)
    assert len(variants) == 1 and "else rv = (a);" in variants[0]


@pytest.mark.plant
@pytest.mark.parametrize("inner", ["Inner(); ~Inner();", "Unknown value;", "P cycle;"])
def test_scope_narrow_requires_trivial_fields(inner):
    source = ("struct Inner {" + inner + "}; struct P { Inner m; int x; }; "
              "int f(int a){P p; if(a){p.x=a;return p.x;}return 0;}")
    assert not _variants(block_scope_narrow, source)
    assert _variants(block_scope_narrow, source.replace(inner, "int value;"))


_CASES = [
    (return_unify, "int f(int x,int y){if(x>y)return x+y; if(x==y)return x;return y;}",
     "int f(int x,int y){int rv; if(x>y)rv=x+y;else if(x==y)rv=x;else rv=y;return rv;}"),
    (guard_merge, "int f(int x,int y){if(x>y)return x;if(y<0)return x;return y;}",
     "int f(int x,int y){if((x>y)||(y<0))return x;return y;}"),
    (block_scope_narrow, "int f(int x){int v; {int w=x; x=w+1;} if(x){v=x;return v+x;}return x;}",
     "int f(int x){{int w=x; x=w+1;} if(x){int v; v=x;return v+x;}return x;}"),
    (fp_paren_expr, "float f(float a,float b,float c){return (a*b)*c;}",
     "float f(float a,float b,float c){return a*(b*c);}"),
]


@pytest.mark.plant
@pytest.mark.parametrize("rule,source", [(r, s) for r, s, _ in _CASES] + [
    (return_unify, _CASES[0][2]),
    (return_unify, "int f(int a){int rv=0; if(a)rv=a;return rv;}"),
    (return_unify, "int *f(int *a){if(a)return a;return 0;}"),
    (return_unify, "int f(int a){if(a>1)return 2; if(a<3)return 4;return 5;}"),
    (guard_merge, "int f(int a){if(a){if(a>1)return 2;}return a;}"),
    (block_scope_narrow, "struct P{int x;}; int f(int a){P p; if(a){p.x=a;return p.x;}return 0;}"),
    (fp_paren_expr, "float f(float a,float b){return a+b*2.0f;}"),
    (fp_paren_expr, "float f(float a,float b){return a+(b+1.0f);}"),
    (fp_paren_expr, "float f(float a,float b){return a-(-b);}"),
])
def test_pf33_literal_sequence_and_lint(rule, source):
    variants = _variants(rule, source)
    assert 0 < len(variants) <= (12 if rule == fp_paren_expr else 8)
    for text in variants:
        assert _numbers(text) == _numbers(source)
        assert not lint_source(text, policy=STRICT).bans
        TypedFunction(text, "f").body


def _image(caller, callee):
    data = bytes.fromhex(caller).ljust(64, b"\xcc") + bytes.fromhex(callee)
    section = SectionView(1, ".text", 0x401000, len(data), 0, data, executable=True)
    return BinaryImage("pe", "x86_32", "little", (section,), 0x401000)


@pytest.mark.plant
def test_pf34_conflicting_cleanups_preserve_all_arguments():
    # Two calls to the same entry followed by add esp,4 and add esp,8.
    image = _image("6a01 e839000000 83c404 6a02 6a01 e82d000000 83c408 c3", "8b442404 c3")
    tables = IndexedNames({}, {}, image, PeTables()).tables
    assert tables.cold_callees[0x401040].variadic
    source = '{sub_401040("text");return sub_401040("a,b", nested(a,b), 7);}'
    body, decls = resolve_unresolved_calls(source, "f", tables, set())
    assert body == source.replace("sub_401040", "helperCall1")
    assert "__cdecl helperCall1(...)" in decls[0]


@pytest.mark.plant
def test_leave_cleanup_preserves_variadic_arguments():
    # The first call cleans four bytes explicitly. The second leaves both pushes to leave.
    image = _image("558bec 6a01 e836000000 83c404 6a02 6a01 e82a000000 c9c3", "8b442404 c3")
    tables = IndexedNames({}, {}, image, PeTables()).tables
    proto = tables.cold_callees[0x401040]
    assert proto.convention == "__cdecl" and proto.stack_bytes == 4
    assert proto.variadic and not proto.can_trim
    body, decls = resolve_unresolved_calls("{return sub_401040(fmt, arg2);}", "f", tables, set())
    assert body == "{return helperCall1(fmt, arg2);}"
    assert "__cdecl helperCall1(...)" in decls[0]


def test_cdecl_cleanup_alone_cannot_prove_arity():
    image = _image("6a01 e839000000 83c404 c3", "8b442404 c3")
    tables = IndexedNames({}, {}, image, PeTables()).tables
    assert not tables.cold_callees[0x401040].can_trim
    body, _ = resolve_unresolved_calls("{return sub_401040(fmt, arg2);}", "f", tables, set())
    assert body == "{return helperCall1(fmt, arg2);}"


def test_exact_callee_and_cache():
    image = _image("6a01 e839000000 c3", "8b442404 c20400")
    with patch.object(bridge, "recover_signatures", wraps=bridge.recover_signatures) as recover:
        tables = IndexedNames({}, {}, image, PeTables()).tables
        IndexedNames({}, {}, image, PeTables())
        assert recover.call_count == 1
    body, decls = resolve_unresolved_calls("{return sub_401040(x, junk);}", "f", tables, set())
    assert decls == ['extern "C" unsigned int __stdcall helperCall1(int);']
    assert body == "{return helperCall1(x);}"
    assert tables.fn_sigs_by_va == {}


def test_custom_registers_are_diagnostics_only():
    image = _image("6a01 e839000000 c3", "03c6 03c7 c20400")
    tables = IndexedNames({}, {}, image, PeTables()).tables
    body, decls = resolve_unresolved_calls("{return fn_401040(x,y);}", "f", tables, set())
    assert "helperCall1(x,y)" in body
    assert "LTCG live-ins: eax, edi, esi" in decls[0]
    assert "__asm" not in decls[0] and "__stdcall" not in decls[0]


def test_architecture_packs():
    for arch, compiler in [("x86_32", "msvc7.1"), ("ppc_32_be", "mwcc_2.4"), ("mips_32_le", "mwps2_3")]:
        rules = {r.rewrite for r in rules_for(arch, compiler)}
        assert {return_unify, guard_merge, block_scope_narrow} <= rules
        assert (fp_paren_expr in rules) == (arch == "x86_32")


def _backend(version):
    if version == "msvc6.5":
        tool = msvc().toolchain if has_msvc() else None
    else:
        registry = load_registry(config=os.getenv("DP_TEST_COMPILER_CONFIG", "config.local.json"))
        tool = registry.resolve(version).toolchain
    if not tool:
        pytest.skip(f"{version} unavailable")
    return CompilerBackend(tool, ("/nologo", "/Od", "/Gy", "/c", "{src}", "/Fo{obj}"))


@pytest.mark.parametrize("version", ["msvc6.5", "msvc7.1"])
@pytest.mark.parametrize("rule,near,wanted", _CASES)
def test_zero_token_closure(version, rule, near, wanted):
    backend = _backend(version)
    goal = goal_of(backend.compile_one(wanted), "f")
    done = permute_near_miss(near, goal, backend, arch="x86_32", compiler=version, deadline_s=10)
    print(version, rule.__name__, done.closed_by, f"{done.seconds:.3f}s")
    assert not done.start.verified and done.verified
    assert done.closed_by == rule.__name__.replace("_", "-")
    assert done.llm_tokens == 0 and done.seconds < 10
    assert not lint_source(done.source, policy=STRICT).bans


@pytest.mark.parametrize("cc,stack,args,expected", [
    ("__cdecl", 4, "x", "helperCall1(x)"),
    ("__stdcall", 0, "junk", "helperCall1()"),
    ("__fastcall", 4, "x,y,z,junk", "helperCall1(x,y,z)"),
    ("__thiscall", 4, "x,y,junk", "((helperCall1Owner*)(x))->helperCall1(y)"),
    ("__thiscall", 0, "x,junk", "((helperCall1Owner*)(x))->helperCall1()"),
    ("__thiscall", 0, "x", "((helperCall1Owner*)(x))->helperCall1()"),
])
def test_abi_compiles(cc, stack, args, expected):
    proto = bridge.CalleeProto(cc, stack, "float")
    tables = bridge.Win32Tables(PeTables(), {0x401040: proto})
    body, decls = resolve_unresolved_calls("{return sub_401040(" + args + ");}", "f", tables, set())
    assert body == "{return " + expected + ";}"
    assert "..." not in decls[0]
    if cc == "__thiscall":
        assert "struct helperCall1Owner" in decls[0] and "__thiscall" not in decls[0]
    else:
        assert cc in decls[0]
    _backend("msvc7.1").compile_one(decls[0] + "\nfloat f(int x,int y,int z)" + body)


@pytest.mark.plant
def test_surplus_effects_are_kept():
    proto = bridge.CalleeProto("__stdcall", 4, "int")
    tables = bridge.Win32Tables(PeTables(), {0x401040: proto})
    source = "{return sub_401040(x, g(y++));}"
    body, decls = resolve_unresolved_calls(source, "f", tables, set())
    assert body == source.replace("sub_401040", "helperCall1")
    assert "..." in decls[0]


@pytest.mark.plant
@pytest.mark.parametrize("expr", ["a-b", "a+(-b)", "g(a)*b", "a+g(b)"])
def test_existing_fp_sites_are_skipped(expr):
    assert not _variants(fp_paren_expr, "float g(float); float f(float a,float b){return " + expr + ";}")


def test_return_roundtrip_and_default_evaluation():
    source = "int f(int a,int b){if(a)return a;return b;}"
    variants = _variants(return_unify, source)
    assert any("rv = b;" in text for text in variants)
    for text in variants:
        assert _variants(return_unify, text)
    changed = _variants(return_unify, source.replace("if(a)", "if(b++)"))
    assert len(changed) == 1 and "else" in changed[0]
    assert not _variants(return_unify, "void f(int a){if(a)return;return;}")
    assert not _variants(return_unify, "struct P{int x;}; P f(P a,P b){if(a.x)return a;return b;}")
