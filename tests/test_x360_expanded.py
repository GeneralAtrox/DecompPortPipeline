"""What the lint of an Xbox 360 source says of text whose macros the compiler has replaced. The text is
written here as the compiler writes it, so nothing is compiled."""
import pytest

from projects.x360_expanded import expanded_findings, plain_macros
from projects.x360_preprocessed import Chunk, kit_headers, project_text
from projects.x360_vectors import with_vectors

SOURCE, HEADER, KIT = "unit.cpp", "own.h", "c:\\kit\\xtl.h"
VEC = "struct Vec3 { int a; };\n"


def rules(source="", header="", written="", kit="", of_kit=(), behind=(), text=""):
    """`written` is the header before its macros were replaced, `text` the source, `of_kit` and `behind` are
    what the kit has by itself, and behind the plain macros of the project."""
    chunks = [Chunk(SOURCE, False, 1, ""), Chunk(HEADER, False, 1, header), Chunk(KIT, True, 7, kit), Chunk(SOURCE, False, 3, source)]
    read = project_text(SOURCE, chunks, {(KIT, 7, line) for line in of_kit})
    found = expanded_findings(read, SOURCE, text, {HEADER: written}, lambda _: {(KIT, 7, line) for line in behind})
    return {finding.rule for finding in found}


@pytest.mark.parametrize("number", ["07777775570", "01", "00", "08", "09", "0778", "0x60000000", "1610612736", "9" * 5000])
def test_an_opcode_is_refused_however_its_number_is_written(number):
    assert "raw-bytes" in rules(f"void f() {{ __emit({number}); }}\n")


@pytest.mark.parametrize(("number", "is_pause"), [("017777775570", True), ("2147482488", True), ("07777775570", False)])
def test_an_octal_number_is_read_as_the_compiler_reads_it(number, is_pause):
    read = project_text(SOURCE, [Chunk(SOURCE, False, 1, f"void f()\n{{\n    __emit({number});\n}}\n")], ())
    assert read.pauses == (((SOURCE, 3),) if is_pause else ())


@pytest.mark.parametrize(("text", "rule"), [
    ("__declspec(selectany) int g_n = 0;", "policy"),
    ("int sub_82010000(int);", "placeholder-name"),
    ("int other(int param_1);", "decompiler-name"),
    ("namespace own { struct Vec3 { int bad; }; }", "duplicate_header_type"),
    ("static const unsigned long s_blob[2] = { 0x7d8802a6, 0x4e800020 };", "raw-bytes"),
])  # fmt: skip
def test_what_a_macro_gives_is_refused_wherever_it_is(text, rule):
    text += "\n"
    assert rule in rules(text, header=VEC, written=VEC)
    if rule != "duplicate_header_type":
        assert rule in rules(header=text)
        assert not rules(header=text, written=text)  # so it is written, and no macro hides it
    assert rule in rules(header=VEC, written=VEC, kit=text)
    assert not rules(header=VEC, written=VEC, kit=text, of_kit=[text.strip()])
    assert not rules(header=VEC, written=VEC, kit=text, behind=[text.strip()])


def test_code_and_specifiers_may_not_be_spread_over_files():
    chunks = [Chunk(SOURCE, False, 1, "const unsigned long s_blob[2] = {\n"), Chunk(HEADER, False, 1, "0x7d8802a6, 0x4e800020\n"),
              Chunk(SOURCE, False, 3, "};\n__declspec(\n"), Chunk(HEADER, False, 1, "naked\n"), Chunk(SOURCE, False, 5, ") void f() {}\n")]  # fmt: skip
    found = expanded_findings(project_text(SOURCE, chunks, ()), SOURCE, "", {}, lambda _: ())
    assert {finding.rule for finding in found} == {"raw-bytes", "policy"}


def test_usual_macros_are_no_trick():
    own = "class {0} : public Base {{ typedef Base Super; struct Info {{ int size; }}; }};\n"
    macro = "#define DECLARE(own) typedef own Super; struct Info { int size; };\n"
    assert not rules(own.format("A"), header=own.format("B") + own.format("C"), written=macro)
    assert not rules(header="template <class A> void call(A arg0, A arg1);\n", written="#define ARGUMENT(n) A arg##n\n")


@pytest.mark.parametrize(("made", "named", "is_refused"), [
    ("*((__vector4*)((char*)(this) + (16))) = (v);", "__stvx(v, this, 16)", False),
    ("*((__vector4*)((char*)(this) + (16))) = (v);", "*((__vector4*)((char*)(this) + (16))) = (v);", True),
    ("return (int&)(*((__vector4*)((char*)(this) + (16))));", "return (int&)__lvx(this, 16);", True),
])  # fmt: skip
def test_only_a_store_by_the_macro_of_the_kit_is_no_cast(made, named, is_refused):
    read, by_name = (
        project_text(SOURCE, [Chunk(SOURCE, False, 1, f"void A::f(__vector4 v) {{ {body} }}\n")], ()) for body in (made, named)
    )
    found = expanded_findings(with_vectors(read, by_name), SOURCE, "", {}, lambda _: ())
    assert {finding.rule for finding in found} == ({"offset-cast"} if is_refused else set())


def test_a_header_is_known_by_the_file_that_includes_it():
    marks = [(SOURCE, False, 1), ("a", True, 1), ("b", True, 1), ("a", True, 9), (SOURCE, False, 4), ("c", True, 22), ("b", True, 1),
             ("c", True, 30), (HEADER, False, 1), ("d", True, 5), (HEADER, False, 3), (SOURCE, False, 9), ("a", True, 1)]  # fmt: skip
    assert kit_headers([Chunk(file, is_kit, line, "") for file, is_kit, line in marks]) == ["a", "c", "d", "a"]


def test_only_plain_macros_set_up_the_kit():
    text = "#define INITGUID\n#define _WIN32_WINNT (0x0500)\n#define CONST sub_82010000\n#undef NOMINMAX\n#include <xtl.h>\n#define LATE 1\n"
    lines = plain_macros(text, SOURCE, {}).split("\n")
    assert [line for line in lines if line.startswith("#define")] == ["#define INITGUID ", "#define _WIN32_WINNT (0x0500)"]
    assert "#undef NOMINMAX" in lines


@pytest.mark.parametrize("qualifier", ["__restrict", "restrict", "__unaligned", "__restrict__ volatile"])
def test_qualified_object_pointer_in_initializer(qualifier):
    head = f"H(const Own* {qualifier} p)"
    assert rules("struct H { int x; " + head + " : x(*(const int*)((const char*)p + 16)) {} };") == {"offset-cast"}


@pytest.mark.parametrize("pointer", ["p", "this->p"])
@pytest.mark.parametrize("outside", [False, True])
def test_initializer_reads_its_own_pointer_member(pointer, outside):
    head = "H(const Own* q)"
    init = f" : p(q), x(*(const int*)((const char*){pointer} + 16)) {{}}"
    definition = head + "; }; inline H::" + head + init if outside else head + init + " };"
    source = "namespace A { struct H { const char* p; }; } struct H { const Own* p; int x; " + definition
    assert rules(source) == {"offset-cast"}
    raw = source.replace("const char*", "const Other*").replace("const Own*", "const char*")
    assert not rules(raw)


def test_initializer_parameter_hides_pointer_member():
    assert not rules("struct H { const Own* p; int x; H(const char* p) : x(*(const int*)((const char*)p + 16)) {} };")


def vector_rules(source):
    named, made = (
        project_text(SOURCE, [Chunk(SOURCE, False, 1, source.replace("LOAD", load))], ())
        for load in ("__lvx(p, 16)", "(*((__vector4*)((char*)(p) + (16))))")
    )
    return {finding.rule for finding in expanded_findings(with_vectors(made, named), SOURCE, "", {}, lambda _: ())}


@pytest.mark.parametrize("kind", ["struct", "class", "union", "enum"])
def test_conditional_type_body_still_needs_its_semicolon(kind):
    body = "item" if kind == "enum" else "int i; void operator=(const __vector4& v) { i = v.u[0]; }"
    start = "struct Own { __vector4 pos; }; void f(const Own* p) { __if_exists(Own) { "
    definition = f"{kind} C {{ {body} }}"
    assert vector_rules(start + definition + " } pos; pos = LOAD; }") == {"offset-cast"}
    assert not vector_rules(start + definition + "; } __vector4 pos; pos = LOAD; }")


@pytest.mark.parametrize("guard", ["__if_exists(Own)", "__if_not_exists(Missing)"])
@pytest.mark.parametrize("scope", ["", "A::", "inside"])
def test_constructor_uses_only_its_own_conditional_member(guard, scope):
    owner = "struct H { " + guard + " { MEMBER pos; } H(const Own* p); }; "
    other = "struct H { OTHER pos; }; "
    init = "inline H::H(const Own* p) : pos(LOAD) {}"
    if scope == "":
        source = "namespace A { " + other + "} " + owner + init
    elif scope == "inside":
        source = other + "namespace A { " + owner + init + " }"
    else:
        source = other + "namespace A { " + owner + "} inline A::H::H(const Own* p) : pos(LOAD) {}"
    assert vector_rules(source.replace("MEMBER", "const __vector4 &").replace("OTHER", "__vector4")) == {"offset-cast"}
    assert not vector_rules(source.replace("MEMBER", "__vector4").replace("OTHER", "const __vector4 &"))
