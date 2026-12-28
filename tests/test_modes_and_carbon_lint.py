"""Phase 5's completion modes. The faults live in `modes/plants_*.py`; a suite passes when it
refuses every one of them and accepts its controls."""
from __future__ import annotations

import pytest

from compilers.catalogue import CATALOGUE
from core.cxx.c_phases import SAFE_PRAGMAS
from matching.starter.starter import synthesize_starter
from modes.mode_a.lint_steers import ban_findings, classify_steers, has_match_only_steer
from modes.mode_plants import VOLATILE_NONSTORAGE, VOLATILE_STORAGE, suites
from modes.mode_a.plants_mode_a import run_lint_plants
from projects.authentic import authentic_sources

AUTHENTIC = authentic_sources()
FOUND, MISSING = suites(AUTHENTIC)
CODEWARRIOR = {
    "peephole", "optimization_level", "scheduling", "dont_inline", "cplusplus", "push", "pop",
    "unused", "opt_propagation", "readonly_strings",
}  # fmt: skip


@pytest.mark.plant
@pytest.mark.parametrize("name", [*FOUND, *MISSING])
def test_planted_faults_are_refused_and_controls_accepted(name):
    if name in MISSING:
        pytest.skip("its compiler is not on this machine")
    report = FOUND[name]()
    assert report.survived == () and report.refused_controls == ()
    assert report.passed


@pytest.mark.parametrize("path", [path for path, _ in AUTHENTIC], ids=lambda path: path.name)
def test_an_authentic_file_is_not_refused(path):
    if not path.is_file():
        pytest.skip("not on this machine")
    assert f"authentic {path.name}" not in run_lint_plants(AUTHENTIC).refused_controls


@pytest.mark.plant
@pytest.mark.parametrize("parameter,decl,dead", [
    ("int x", "X x(0)", False), ("int x", "volatile int x(0)", False),
    ("", "int x(0)", True), ("", "volatile int *x", True), ("", "int *volatile x", False),
    ("int x", "int *volatile x", False), ("", "int *volatile *x", True),
])
def test_r2_direct_and_pointer_stores(parameter, decl, dead):
    stores = "x = 0; x = 0;" if "*" in decl else "x = 1; x = 2;"
    text = f"void F({parameter}) {{ {{ {decl}; {stores} }} }}"
    assert any("dead-overwrite" in f.text for f in ban_findings(text)) is dead


def test_codewarrior_pragmas_and_compilers_are_known():
    assert CODEWARRIOR <= SAFE_PRAGMAS
    places = [place for spec in CATALOGUE.values() for place in spec.places]
    assert places.index("GC/1.2.5n") < places.index("GC/1.2.5")
    assert {"GC/1.3", "GC/1.3.2r", "GC/2.0", "GC/2.5", "GC/2.7", "GC/3.0a3"} <= set(places)


def test_a_starter_holds_no_alias_no_numbered_names_and_no_notes():
    ghidra = "int __thiscall Abode::Get(void *this,int param_1)\n{\n  return *(int *)((int)this + 4) + param_1;\n}\n"
    source = synthesize_starter("?Get@Abode@@QAEHH@Z", 0x1000, ghidra_code=ghidra).source_code
    assert "this" in source and "self" not in source and "//" not in source
    assert "arg1" not in source and "param_" not in source


@pytest.mark.parametrize("source", VOLATILE_STORAGE)
def test_volatile_storage_is_banned(source):
    assert classify_steers("int x;", source) == "ban"
    assert any(f.text.startswith("volatile ") for f in ban_findings(source))


@pytest.mark.parametrize("source", VOLATILE_NONSTORAGE)
def test_volatile_without_global_or_static_storage_requires_verification(source):
    assert classify_steers("int x;", source) == "match_only"
    assert has_match_only_steer("int x;", source)
    assert not ban_findings(source)


def test_volatile_storage_line_among_declarations():
    source = "typedef int (* volatile Callback)();\nint (* volatile fp)();\nint f() volatile;"
    assert [f.line for f in ban_findings(source)] == [2]


def test_volatile_prototype_gains_storage_in_a_later_declarator():
    before = "typedef int (*Callback)();\nvolatile int fn(Callback);"
    after = before[:-1] + ", var;"
    assert classify_steers(before) == "match_only"
    assert not ban_findings(before)
    assert classify_steers(before, after) == "ban"
    assert [f.line for f in ban_findings(after)] == [2]


def test_volatile_alias_applies_to_storage_only_in_its_scope():
    source = """using V = volatile int;
typedef V Register;
Register read();
void f(){ using V = int; static V local; }
void g(){ static Register saved; }
V global;
"""
    assert classify_steers(source) == "ban"
    assert [f.line for f in ban_findings(source)] == [5, 6]


def test_prototypes_and_initializers_share_only_visible_names():
    source = """struct Regs {};
typedef int (*A)(int, int), (*B)(int, int);
volatile int read(Regs), run(B);
int N, b;
void f(){ using N = int; }
volatile int g(N*b);
"""
    assert [f.line for f in ban_findings(source)] == [6]


def test_qualified_types_values_and_linkage_survive_scope_exit():
    source = """namespace N { extern "C" { typedef int Index; } using V = volatile int; int count; }
namespace Other { using V = int; using count = int; }
struct Config { enum { Low, High = 4 }; };
namespace N { volatile int read(Index); }
volatile int a(N::count);
volatile int b(Config::High);
volatile int read(Other::count);
N::V saved;
Other::V ordinary;
namespace More { int count{1}; volatile int c(More::count); }
"""
    assert [f.line for f in ban_findings(source)] == [5, 6, 8, 10]


def test_static_initializers_use_visible_parameters_and_local_values():
    source = """typedef int value_t;
void f(int N, int b) {
    static volatile int product(N*b);
    { int value_t{1}; static volatile int g(value_t); }
    static volatile int read(value_t);
}
volatile int read(value_t);
"""
    assert [f.line for f in ban_findings(source)] == [3, 4]


def test_condition_values_shadow_types_in_both_arms_and_expire_afterward():
    source = """typedef int value_t;
void f(int x) {
    if (int value_t=x) { static volatile int g(value_t); }
    else if (x) { static volatile int h(value_t); }
    else static volatile int i(value_t);
    static volatile int after(value_t);
    while (int value_t=x) static volatile int j(value_t);
    static volatile int after_loop(value_t);
}"""
    assert [f.line for f in ban_findings(source)] == [3, 4, 5, 7]


def test_global_pointer_aliases_and_braced_values_keep_their_qualifiers():
    source = """namespace N {
    typedef volatile int *Reg, (*Read)(), (*Bank)[4];
    int a{1}, middle{get(1, 2)}, value{2};
}
static ::N::Reg port;
const ::N::Bank bank = nullptr;
static ::N::Read handler;
volatile int g(N::middle);
volatile int h(N::value);
volatile int read(N::Reg);
"""
    assert [f.line for f in ban_findings(source)] == [5, 6, 8, 9]


def test_function_signature_qualifiers_do_not_qualify_callback_storage():
    source = """using V = volatile int;
typedef V (*Read)(), (* volatile Saved)();
using Write = void (*)(V*);
Read read;
Write write;
Saved saved;
using Flagged = void (* volatile)(volatile int*);
Flagged flagged;
using Run = void(int*, volatile int*);
Run run;
"""
    assert [f.line for f in ban_findings(source)] == [6, 8]


@pytest.mark.parametrize("declarator", ["(*p)[4]", "(&a)[4]", "(&cb)()"])
def test_grouped_parameter_does_not_hide_a_later_storage_declarator(declarator):
    prototype = f"volatile int f(int {declarator})"
    assert classify_steers(prototype + ";") == "match_only"
    assert [f.line for f in ban_findings(prototype + ", saved;")] == [1]
