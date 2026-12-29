"""Faults and controls for stitching independent matched sources."""
from core.tu.preamble import StitchConflictError, StitchInput, assemble_tu_source
from symbols.plant_report import PlantReport, judge_plants


def _inputs(*sources):
    return [StitchInput(f"f{i}", 0x401000 + i * 16, text) for i, text in enumerate(sources)]


def _escaped(kind, units):
    try:
        assemble_tu_source(units)
    except StitchConflictError as exc:
        return exc.kind != kind
    return True


def run_preamble_plants() -> PlantReport:
    cases = [
        ("odr_type", "struct Foo { char pad[4]; };", "struct Foo { char pad[8]; };"),
        ("odr_type", "enum Mode { A = 0 };", "enum Mode { A = 1 };"),
        ("odr_typedef", "typedef int MyInt;", "typedef unsigned int MyInt;"),
        ("odr_extern", "extern int g_val;", "extern float g_val;"),
        ("macro_conflict", "#define SCALE 2", "#define SCALE 4"),
        ("pragma_bleed", '#pragma optimize("g", off)'),
        ("pragma_bleed", "#pragma pack(push, 1)"),
        ("pragma_bleed", r'_Pragma("optimize(\"\", off)")'),
        ("pragma_bleed", "__pragma(pack(1))"),
        ("pragma_bleed", "#if 1\n#pragma optimize\n#endif"),
        ("unbalanced_pp", "#ifdef FOO\nint f() {}"),
        ("macro_conflict", "#undef SCALE", "#define SCALE 2"),
        ("macro_conflict", "void f(){\n#define M 1\n}", "#define M 2"),
        ("odr_type", "#if A\nstruct T {int i;};\n#endif", "struct T {float i;};"),
        ("odr_extern", "int f(unsigned);", "void f(unsigned int);"),
        ("unbalanced_pp", "#if A\n{\n#else\n#endif"),
        ("empty_source", "  \n"),
    ]
    faults = {kind + " " + args[0]: _escaped(kind, _inputs(*args)) for kind, *args in cases}
    faults["duplicate address"] = _escaped("duplicate_va", _inputs("int f();") * 2)

    def accepts(sources, check):
        try:
            result = assemble_tu_source(_inputs(*sources)[::-1], address_build_tag="BUILD1")
        except StitchConflictError:
            return False
        return check(result)

    shared = '#include "common.h"\n#include <stdint.h>\n'
    declarations = "extern int g_shared;\n#define MAX_N 16\n"
    masked = ('// #pragma optimize\n/* struct Foo { int bad; }; */\n'
              'const char *f() { return "#pragma optimize"; }')
    packed = "#pragma pack(push, 1)\nstruct P { int x; };\n#pragma pack(pop)"
    nested = ("namespace N {\ntemplate<class T> T f(T x) {\n"
              "  return [=]() { if (x) { return x + \\\n1; } return x; }();\n}\n}")
    label = "// BUILD1 00401000"
    controls = {
        "headers and order": accepts(
            [shared + f"void f{i}() {{}}" for i in range(3)],
            lambda r: r.includes == tuple(shared.splitlines()) and r.text.count("#include") == 2
            and r.ordered_fn_ids == ("f0", "f1", "f2")
            and r.text.index("f0()") < r.text.index("f1()") < r.text.index("f2()")),
        "forward": accepts(["struct Obj;", "struct Obj;", "struct Obj { int x; };"],
                           lambda r: r.hoisted_decls == ("struct Obj;", "struct Obj { int x; };")),
        "duplicates": accepts([declarations] * 2,
                              lambda r: r.hoisted_decls == tuple(declarations.splitlines())),
        "masked": accepts([masked], lambda r: masked in r.text and not r.hoisted_decls),
        "scoped warning": accepts(["#pragma warning(push)\n#pragma warning(disable: 4786)\n"
                                    "#pragma warning(pop)"], lambda r: "4786" in r.text),
        "packed": accepts([packed], lambda r: packed in r.text),
        "labels": accepts([label + "\nvoid f() {}", "void g() {}"],
                          lambda r: r.text.count(label) == 1 and "// BUILD1 00401010\nvoid g" in r.text),
        "nested": accepts([nested, "void g() {}"],
                          lambda r: r.text.index(nested) < r.text.index("void g()")),
    }
    return judge_plants(faults, controls)
