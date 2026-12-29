"""TU assembly consumes only source strings."""
import pytest

from core.tu.preamble import StitchConflictError, StitchInput, assemble_tu_source, parse_fragment
from core.tu.preamble_plants import run_preamble_plants


def stitch(*sources, **kwargs):
    return assemble_tu_source([StitchInput(str(i), i, s) for i, s in enumerate(sources)], **kwargs)


def test_plants():
    report = run_preamble_plants()
    assert report.passed, report
    assert (report.rejected, report.controls) == (18, 8)


@pytest.mark.parametrize("kind,left,right", [
    ("type", "union X { int x; };", "union X { float x; };"),
    ("type", "enum class X : int;", "enum class X : long { Y };"),
    ("type", "enum class X { Y };", "enum class X { Z };"),
    ("type", "class X { char c = ' '; };", "class X { char c = 'a'; };"),
    ("typedef", "typedef int X;", "using X = long;"),
    ("typedef", "typedef struct { int i; } X;", "typedef struct { float i; } X;"),
    ("typedef", "using X = int;", "using X = int*;"),
    ("typedef", "typedef void (*X)(int);", "typedef int (*X)(int);"),
    ("extern", "extern int X[5];", "extern int X[6];"),
    ("extern", "extern int X ( int );", "extern long X(int);"),
    ("extern", "extern int X(int a);", "extern long X(int b);"),
    ("extern", 'extern "C" { int X(int); }', 'extern "C" int X(float);'),
    ("extern", "extern int X;", "extern long X(int);"),
    ("extern", 'extern "C" int X(int);', 'extern "C" int X(float);'),
    ("extern", 'extern "C" int X(int);', 'extern int X(float);'),
    ("extern", "extern void (*X)(int);", "extern void (*X)(float);"),
    ("define", '#define X "a  b"', '#define X "a b"'),
    ("define", "#define X(a) a", "#define X (a) a"),
])
def test_conflicts(kind, left, right):
    with pytest.raises(StitchConflictError) as caught:
        stitch(left, right)
    error = caught.value
    assert error.kind == ("macro_conflict" if kind == "define" else "odr_" + kind)
    assert error.symbol == "X" and error.units == ("0", "1") and error.detail


def test_overloads():
    a, b = "extern int f(int);", "extern int f(float);"
    assert stitch(a, b, a, b).hoisted_decls == (a, b)
    with pytest.raises(StitchConflictError, match="odr_extern"):
        stitch(a, b, "extern float f(float);")


def test_c_linkage():
    a, b = 'extern "C" int f(int);', 'extern "C" int g();'
    assert stitch('extern "C" { int f(int); int g(); }', a, b).hoisted_decls == (a, b)


def test_typedef_after_tag_body():
    source = "typedef struct Node { void (*next)(int); } Node;"
    assert stitch(source, source).hoisted_decls == (source,)


@pytest.mark.parametrize("tag", ["class", "struct", "union", "enum class"])
def test_forward_both_ways(tag):
    forward, full = f"{tag} X;", f"{tag} X {{}};"
    assert stitch(forward, forward).hoisted_decls == (forward,)
    assert stitch(forward, full, full).hoisted_decls == (forward, full)
    assert stitch(full, forward, full).hoisted_decls == (full,)


def test_dependent_forward_order():
    decls = ("struct Foo;", "struct Bar { int x; };", "struct Foo { struct Bar b; };")
    assert stitch(*decls).hoisted_decls == decls
    with pytest.raises(StitchConflictError):
        stitch(*decls, "struct Foo { int y; };")


def test_comments_and_layout():
    a = "struct X { int a; }; extern int f(int);"
    b = "struct /* comment */ X{int   a ;};extern int f ( int ) ;"
    assert stitch(a, b).hoisted_decls == ("struct X { int a; };", "extern int f(int);")
    assert stitch("# define X  1 // note", "#define X 1").hoisted_decls == ("# define X  1 // note",)


def test_include_order_and_tags():
    a = StitchInput("a", 0xA, '#include "a.h"\n#include <b.h>\n// BUILD1 0000000a\nvoid a() {}')
    b = StitchInput("b", 0xB, '#include  "a.h" // note\n#include <a.h>\nvoid b() {}', build_tag="B")
    result = assemble_tu_source([b, a], address_build_tag="BUILD1")
    assert result == assemble_tu_source([a, b], address_build_tag="BUILD1")
    assert result.includes == ('#include "a.h"', '#include <b.h>', '#include <a.h>')
    assert result.text == ('#include "a.h"\n#include <b.h>\n#include <a.h>\n\n'
                           '// BUILD1 0000000a\nvoid a() {}\n\n// BUILD1 0000000b\nvoid b() {}\n')
    assert result.ordered_fn_ids == ("a", "b")


def test_nested_conditional_is_not_hoisted():
    block = '#if A\n#ifdef B\n#include "x"\n#else\n#define X 1\n#endif\n#elif C\n#endif'
    part = parse_fragment("f", 0, block + '\n#include "y"\nextern int g;\nvoid f() {}')
    assert part.includes[0].key == (False, "y") and len(part.includes) == 1
    assert [d.name for d in part.preamble_decls] == ["g"]
    assert block in part.body


@pytest.mark.parametrize("source", [
    "#if 0", "#ifndef A", "#ifdef A\n#if B\n#endif", "#else", "#elif X", "#endif",
    "#if A\n#else\n#else\n#endif", "#if A\n#else\n#elif B\n#endif",
])
def test_conditionals(source):
    with pytest.raises(StitchConflictError, match="unbalanced_pp"):
        stitch(source)


@pytest.mark.parametrize("source", [
    '#pragma optimize("", off)', "#pragma auto_inline(on)", '#pragma code_seg("A")',
    "#pragma pack(pop)", "#pragma pack(push)\n#pragma warning(pop)",
    "#if A\n#pragma pack(push)\n#else\n#pragma pack(pop)\n#endif",
    "#pragma pack(push)\n#if A\n#pragma pack(pop)\n#endif",
    "#pragma pack(push)\n#pragma pack(pop, 2)", "#pragma optimize(push)\n#pragma optimize(pop)",
    "void f() {\n# pragma pack(1)\n}", "#prag\\\r\nma warning(disable: 1)",
    "??=pragma pack(1)", "%:pragma pack(1)", "__pra\\\ngma(pack(1))",
    '#define P _Pragma("pack(1)")', '#if 0\n_Pragma("pack(1)")\n#endif',
    "#define P __pragma(pack(push))\n#pragma pack(pop)",
])
def test_pragma_bleed(source):
    with pytest.raises(StitchConflictError, match="pragma_bleed"):
        stitch(source)


@pytest.mark.parametrize("source", [
    "#pragma warning(push)\n#pragma warning(pop)",
    '_Pragma("pack(push, 1)")\nstruct X { int x; };\n_Pragma("pack(pop)")',
    "__pragma(pack(push, 1))\n__pragma(pack(pop))",
    "#if A\n#pragma pack(push)\n#pragma pack(pop)\n#endif",
])
def test_scope_preserved(source):
    part = parse_fragment("a", 0, source)
    assert part.body == source and len(part.pragmas) == 2


def test_allow_is_by_head_only():
    allowed = frozenset({"optimize"})
    for s in ['#pragma optimize("", off)', '_Pragma("optimize")', '__pragma(optimize("", on))']:
        assert stitch(s, allow_pragmas=allowed).text.strip() == s
    with pytest.raises(StitchConflictError, match="pragma_bleed"):
        stitch("#pragma optimize_more", allow_pragmas=allowed)


def test_lexical_boundaries():
    source = r'''// continued \
#pragma pack(1)
/* #if X
#include <ignore.h>
*/
static const char *s = R"tag(" /*
#pragma pack(1)
#include "ignore"
struct Fake { };
)tag";
void f() {
    char c = '}';
    auto fn = []() { struct X {}; return "_Pragma(\"pack(1)\")"; };
    if (c) { fn(); }
}'''
    assert stitch(source).text == source + "\n"


def test_physical_spelling():
    source = "void f() {\r\n  return \\\r\n    1;\r\n}"
    part = parse_fragment("a", 0, '#inc\\\nlude "x"\n' + source)
    assert part.body == source and part.includes[0].target == "x"


def test_invalid_inputs():
    with pytest.raises(StitchConflictError, match="empty_source"):
        stitch()
    with pytest.raises(StitchConflictError, match="empty_source"):
        stitch(" \t\n")
    with pytest.raises(StitchConflictError, match="duplicate_va"):
        assemble_tu_source([StitchInput(name, 0, "void f();") for name in "ab"])


@pytest.mark.parametrize("wrapper", [
    "#pragma pack(push)\n#pragma pack(2)\n%s\n#pragma pack(pop)",
    "#pragma warning(push)\n#pragma warning(disable: 4786)\n%s\n#pragma warning(pop)",
    "#if A\n%s\n#endif", "void f(){\n%s\n}",
    "__pragma(pack(push,1))\n%s\n__pragma(pack(pop))",
])
@pytest.mark.parametrize("left,right,kind", [
    ("#define M 1", "#define M 2", "macro_conflict"),
    ("#undef M", "#define M 2", "macro_conflict"),
    ("struct M {int x;};", "struct M {short x;};", "odr_type"),
    ("typedef int M;", "typedef long M;", "odr_typedef"),
])
def test_in_place_conflicts(wrapper, left, right, kind):
    original = wrapper % left
    assert stitch(original).text.strip() == original
    with pytest.raises(StitchConflictError, match=kind):
        stitch(original, right)


def test_undef_after_hoist():
    with pytest.raises(StitchConflictError, match="macro_conflict"):
        stitch("#define M 1\n#undef M")


def test_conditional_braces():
    body = "void f(){\n#if A\nif(x){\n#elif B\nif(y){\n#else\nif(z){\n#endif\n}\n}"
    result = stitch(body + "\nextern int g;")
    assert result.hoisted_decls == ("extern int g;",) and body in result.text
    with pytest.raises(StitchConflictError, match="unbalanced_pp"):
        stitch("#if A\n{\n#endif\n}")


@pytest.mark.parametrize("left", ["typedef struct T { int x; } Alias;", "struct T { int x; } g;"])
def test_embedded_tag(left):
    with pytest.raises(StitchConflictError, match="odr_type T"):
        stitch(left, "struct T { float x; };")


@pytest.mark.parametrize("a,b", [
    ("unsigned", "unsigned int"), ("signed", "int"), ("signed int", "int"),
    ("short int", "short"), ("long int", "long"), ("unsigned short int", "unsigned short"),
    ("int (*cb)(float)", "int (*other)(float)"),
])
def test_equivalent_parameters(a, b):
    with pytest.raises(StitchConflictError, match="odr_extern f"):
        stitch(f"extern void f({a});", f"int f({b});")


def test_callback_and_c_overloads():
    assert parse_fragment("f", 0, "extern void f(int (*cb)(float));").preamble_decls[0].name == "f"
    with pytest.raises(StitchConflictError, match="odr_extern f"):
        stitch("int f(int);", "int f(float);", language="c")
