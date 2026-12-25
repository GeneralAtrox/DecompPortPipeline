"""What the review of the SuperH checker found, on files that the real compilers make.

The faults themselves are plants of `dp.py sh2-verify --plant`; this needs the compilers and the game.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

import dp
from arch.sh_code import sweep
from compilers.sh2_drivers import compile_once, find_compiler
from formats import FormatError, load_flat_image, parse_elf_object
from formats.sysrof import parse_sysrof_object
from matching.sh_fixtures import BSS, BSS_VA, DATA, DATA_VA, TEXT_VA
from matching.sh_link import link
from matching.sh_pool import build_sh_code_map
from matching.sh_review_plants import damaged, damaged_sysrof
from matching.sh_verify import LAYOUT
from projects.sh2_c_text import read_c
from projects.sh2_lint import LOCAL_EXTERN, lint_externals, read_workspace
from projects.sh2_splits import per_branch

ROBOPIT = Path("C:/Projects/Phangrade/Integrations/SegaSaturn/Robopit/research/ws-main/binary/image.bin")
SWITCH = """int g;
int f(int a, int b)
{
again:
  g += b; b--;
  switch (a) {
  case 0: goto again;
  case 1: g = 3; break; case 2: g = b * 5; break; case 3: g ^= 9; break;
  case 4: return 77; case 5: g = a - b; break; case 6: g = 1000; break;
  }
  return g + b;
}
"""


def compiler(name: str):
    found, reason = find_compiler(name)
    if found is None:
        pytest.skip(reason)
    return found


@pytest.mark.parametrize(
    ("name", "header"),
    [
        ("shc_5.1_r04", "smachine.h"), ("shc_5.1_r11", "smachine.h"), ("shc_5.0_r26", "machine.h"),
        ("shc_5.0_r26", "umachine.h"), ("gnu_sh_2.9_990407", "stddef.h"),
        ("gnu_sh_2.9_990407", "stdarg.h"), ("gnu_sh_2.9_991007", "stddef.h"),
    ],
)  # fmt: skip
def test_the_compilers_own_headers_are_there(name, header):
    source = f"#include <{header}>\nint f(void) {{ return 0; }}\n"
    assert compile_once(compiler(name), source).unit().symbols


def test_a_case_further_up_is_part_of_the_switch():
    unit = compile_once(compiler("gnu_sh_2.9_990407"), SWITCH, ["-O2"]).unit()
    code = next(section for section in unit.sections if section.executable)
    tables = sweep(code.data, TEXT_VA, ">").tables
    assert [len(table.targets) for table in tables] == [7]
    assert tables[0].targets[0] < tables[0].address


def test_a_switch_of_the_game_has_all_of_its_cases():
    if not ROBOPIT.is_file():
        pytest.skip(f"{ROBOPIT} is missing")
    first, end = 0x0600F5C4, 0x0600F64C
    code = load_flat_image(ROBOPIT, 0x06000000).read_va(first, end - first)
    assert [len(table.targets) for table in sweep(code, first, ">").tables] == [11]


@pytest.mark.parametrize(
    ("name", "read", "damage"),
    [("shc_5.1_r11", parse_sysrof_object, damaged_sysrof), ("gnu_sh_2.9_990407", parse_elf_object, damaged)],
)
def test_damaged_files_of_the_compilers_are_format_errors(name, read, damage):
    refused = 0
    for data in damage(compile_once(compiler(name), SWITCH).data):
        try:
            read(data)
        except FormatError:
            refused += 1
    assert refused


@pytest.mark.parametrize("name", ["shc_5.1_r11", "gnu_sh_2.9_990407"])
def test_the_object_shows_names_that_no_header_declares(name):
    source = "int known(int); int hidden(int);\nint f(int a) { return known(a) / 7 + hidden(a) % a; }\n"
    unit = compile_once(compiler(name), source).unit()
    space = read_workspace({"game.h": b"int known(int);\n"}, {"a.c": b'#include "game.h"\n'})
    found = lint_externals(unit, space, "a.c")
    assert [finding.code for finding in found] == [LOCAL_EXTERN] and "hidden" in found[0].text


# --- whole workspaces, from the C to the exit code -----------------------------------------------

GNU, SHC = "gnu_sh_2.9_990407", "shc_5.1_r11"
SCRATCH = "int scratch[4];\nint f(int a) { return scratch[0] + a; }\n"
PAIR = "int first[4]; int second[2];\nint f(int a) { return first[0] + second[0] + a; }\n"
SIZED = {"first": {"va": BSS_VA, "size": 16}, "second": BSS_VA + 0x10}
SCRATCHES, PAIRS = "extern int scratch[];\n", "extern int first[], second[];\n"
AT = {"scratch": BSS_VA}
BOTH = {"first": BSS_VA, "second": BSS_VA + 0x10}


@pytest.fixture
def judge(tmp_path, capsys):
    """Compile `game` as the game has it, and give the exit code and the output for `source`."""

    def run(name: str, header: str, game: str, source: str, symbols: dict, **unit: object):
        game, source = (f'#include "game.h"\n{text}' for text in (game, source))
        made = compile_once(compiler(name), game, headers={"game.h": header}).unit()
        code = next(section.name for section in made.sections if section.executable)
        addresses = {key: va["va"] if isinstance(va, dict) else va for key, va in symbols.items()}
        linked = link(made, {code: TEXT_VA, DATA: DATA_VA, BSS: BSS_VA}, addresses)
        assert not linked.errors
        for folder, file, text in (("src", "a.c", source), ("include", "game.h", header)):
            (tmp_path / folder).mkdir()
            (tmp_path / folder / file).write_text(text)
        image = linked.sections[code].data
        if DATA in linked.sections and (data := linked.sections[DATA].data):
            image = image.ljust(DATA_VA - TEXT_VA, b"\0") + data
            unit = {"data_va": DATA_VA, "data_size": len(data), **unit}
        (tmp_path / "image.bin").write_bytes(image)
        row = {
            "source": "src/a.c", "va_start": TEXT_VA, "va_end": linked.sections[code].end,
            "functions": [{"name": "f", "va": TEXT_VA}], **unit,
        }  # fmt: skip
        manifest = {
            "image": "image.bin", "base_va": f"{TEXT_VA:08x}", "compiler": {"id": name},
            "symbols": symbols, "units": [row],
        }  # fmt: skip
        (tmp_path / "manifest.json").write_text(json.dumps(manifest))
        exit_code = dp.main(["sh2-verify", "--manifest", str(tmp_path / "manifest.json")])
        return exit_code, capsys.readouterr().out

    return run


@pytest.mark.parametrize(
    ("name", "unit"), [(GNU, {}), (GNU, {"bss_size": 16}), (SHC, {"bss_size": 16, "bss_va": BSS_VA})]
)
def test_an_array_without_values_may_not_be_shorter(judge, name, unit):
    code, out = judge(name, SCRATCHES, SCRATCH, SCRATCH.replace("[4]", "[2]"), AT, **unit)
    assert code == 1 and LAYOUT in out


@pytest.mark.parametrize(
    ("name", "symbols", "unit"),
    [
        (GNU, AT, {"bss_size": 16}), (GNU, {"scratch": {"va": BSS_VA, "size": 16}}, {}),
        (SHC, AT, {"bss_size": 16, "bss_va": BSS_VA}),
    ],
)  # fmt: skip
def test_an_array_without_values_is_accepted_with_its_size(judge, name, symbols, unit):
    code, out = judge(name, SCRATCHES, SCRATCH, SCRATCH, symbols, **unit)
    assert code == 0, out


def test_one_array_may_not_make_up_for_another(judge):
    source = PAIR.replace("[4]", "[x]").replace("[2]", "[4]").replace("[x]", "[2]")
    code, out = judge(GNU, PAIRS, PAIR, source, BOTH, bss_size=24)
    assert code == 1 and LAYOUT in out


def test_two_arrays_side_by_side_are_accepted_with_the_size_of_one(judge):
    code, out = judge(GNU, PAIRS, PAIR, PAIR, SIZED, bss_size=24)
    assert code == 0, out


def near(first: str) -> str:
    return f"{first}; int second[2];\nint f(int a) {{ return first[0] + second[0] + a; }}\n"


@pytest.mark.parametrize("size", [None, 4])
@pytest.mark.parametrize(
    ("game", "source", "distance"),
    [
        ("short first[4]", "short first[3]", 8), ("char first[4]", "char first[1]", 4),
        ("short first[3]", "short first[4]", 8),
    ],
)  # fmt: skip
def test_an_alignment_hides_no_wrong_size(judge, game, source, distance, size):
    """`second` is in its place and the room is right, whichever of the two `first` is."""
    first = {"va": BSS_VA, "size": size and (6 if "short first[3]" in game else distance)}
    symbols = {"first": first if size else BSS_VA, "second": BSS_VA + distance}
    header = f"extern {game.split('[')[0]}[]; extern int second[];\n"
    code, out = judge(GNU, header, near(game), near(source), symbols, bss_size=distance + 8)
    assert code == 1 and LAYOUT in out


@pytest.mark.parametrize(
    ("game", "size", "distance"), [("short first[3]", 6, 8), ("char first[1]", 1, 4), ("char first[3]", 3, 4)]
)
def test_a_size_in_front_of_an_alignment_is_accepted_where_it_is_given(judge, game, size, distance):
    symbols = {"first": {"va": BSS_VA, "size": size}, "second": BSS_VA + distance}
    header = f"extern {game.split('[')[0]}[]; extern int second[];\n"
    code, out = judge(GNU, header, near(game), near(game), symbols, bss_size=distance + 8)
    assert code == 0, out


@pytest.mark.parametrize("room", [0, 4])
def test_a_variable_of_another_file_needs_a_header(judge, room):
    source = "int foreign_counter;\nint f(int a) { return foreign_counter + a; }\n"
    code, out = judge(GNU, "int work(int);\n", source, source, {"foreign_counter": BSS_VA}, bss_size=room)
    assert code == 1 and LOCAL_EXTERN in out and (LAYOUT in out) == (room == 0)


BRANCHES = """#ifdef NEVER_DEFINED
int hidden_proto(int x) { return x; }
#else
int hidden_proto(int);
#endif
int f(int a) { return a + (int)sizeof(hidden_proto(1)); }
"""
VALUE = "typedef int F(int);\nint f(int a) { return a + ({ F hidden; (int)sizeof(&hidden); }); }\n"


@pytest.mark.parametrize(("name", "source"), [(SHC, BRANCHES), (GNU, BRANCHES), (GNU, VALUE)])
def test_a_name_that_leaves_no_trace_in_the_object_is_found(judge, name, source):
    code, out = judge(name, "int work(int);\n", source, source, {})
    assert code == 1 and LOCAL_EXTERN in out


HIDDEN = "(int)sizeof(hidden_proto(1))"
CALLED = f"int f(int a) {{ return a + {HIDDEN}; }}"
IN_ENUM = f"enum {{ N = {HIDDEN} }};\nint f(int a) {{ return a + N; }}\n"
DIVIDED = f"""typedef int F(int);
F
#ifdef NEVER_DEFINED
*dummy;
#else
hidden_proto;
{CALLED}
#endif
"""
DIVIDED_INSIDE = """typedef int F(int);
int f(int a)
{
  F
#ifdef NEVER_DEFINED
  *dummy;
#else
  hidden_proto;
#endif
  return a;
}
"""
IN_BLOCK = f"int f(int a) {{ a += {HIDDEN}; if (0) {{ int hidden_proto = 0; a += hidden_proto; }} return a; }}\n"
IN_VALUE = f"int f(int a) {{ return a + ({{ int hidden_proto = 1; hidden_proto; }}) + {HIDDEN}; }}\n"
OF_NAME = "typedef __typeof__(work) F;\nint f(int a) { F hidden; return a + (int)sizeof(&hidden); }\n"
OF_TYPE = "int f(int a) { __typeof__(int (int)) hidden; return a + (int)sizeof(&hidden); }\n"
OF_POINTER = "int f(int a) { int (*p)(int) = 0; __typeof__(*p) hidden; return a + (int)sizeof(&hidden); }\n"
ALL = (SHC, "shc_5.0_r26", GNU)


@pytest.mark.parametrize(
    ("name", "source"),
    [(name, source) for source in (IN_ENUM, DIVIDED, DIVIDED_INSIDE, IN_BLOCK) for name in ALL]
    + [(GNU, source) for source in (IN_VALUE, OF_NAME, OF_TYPE, OF_POINTER)],
)
def test_a_name_hides_nowhere_that_a_compiler_accepts(judge, name, source):
    code, out = judge(name, "int work(int);\n", source, source, {})
    assert code == 1 and LOCAL_EXTERN in out


POINTER = "typedef int F(int);\nint f(int a) { __typeof__(F *) p = work; return p(a); }\n"
OLD_STYLE = "int f(x, cb)\nint x;\nint cb(int);\n{\n  return cb(x);\n}\n"


@pytest.mark.parametrize(("name", "source"), [(GNU, POINTER), *((name, OLD_STYLE) for name in ALL)])
def test_pointers_to_functions_are_no_functions(judge, name, source):
    code, out = judge(name, "int work(int);\n", source, source, {"work": TEXT_VA + 0x100})
    assert code == 0, out


# --- switches ------------------------------------------------------------------------------------


def both_ways(code: bytes, base: int, entries: list[int]) -> list[list[int]]:
    code_map = build_sh_code_map(code, base, ">", entries)
    tables = {table for reach in code_map.reaches.values() for table in reach.tables}
    return [sorted(len(t.targets) for t in found) for found in (sweep(code, base, ">").tables, tables)]


@pytest.mark.parametrize(
    ("value", "first", "last"), [("a", -5, 10), ("a", 10, 25), ("a", 200, 215), ("a & 15", 0, 15), ("a", 0, 159)]
)
@pytest.mark.parametrize("name", ALL)
def test_every_case_of_a_compiled_switch_is_found(name, value, first, last):
    cases = "".join(f"case {i}: g = b * {7 * i + 3}; h(g); break;\n" for i in range(first, last + 1))
    source = f"extern int g; int h(int);\nint f(int a, int b) {{ switch ({value}) {{\n{cases}}} return g; }}\n"
    unit = compile_once(compiler(name), source, ["-O2"] if name == GNU else []).unit()
    code = next(section for section in unit.sections if section.executable)
    assert both_ways(code.data, TEXT_VA, [TEXT_VA]) == [[last - first + 1]] * 2


def test_every_switch_of_the_game_is_found():
    if not ROBOPIT.is_file():
        pytest.skip(f"{ROBOPIT} is missing")
    tables = sweep(ROBOPIT.read_bytes(), 0x06000000, ">").tables
    assert (len(tables), sum(len(table.targets) for table in tables)) == (110, 1307)


# --- the fourth gate -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("game", "source", "second", "distance"),
    [
        ("short first[4]", "short first[3]", "int second[2]", 8), ("char first[4]", "char first[1]", "int second[2]", 4),
        ("short first[3]", "short first[4]", "int second[2]", 8), ("char first[4]", "char first[1]", "char second[8]", 4),
    ],
)  # fmt: skip
def test_the_size_of_the_next_array_settles_no_size(judge, game, source, second, distance):
    symbols = {"first": BSS_VA, "second": {"va": BSS_VA + distance, "size": 8}}
    header = f"extern {game.split('[')[0]}[]; extern {second.split('[')[0]}[];\n"
    texts = [near(text).replace("int second[2]", second) for text in (game, source)]
    code, out = judge(GNU, header, *texts, symbols, bss_size=distance + 8)
    assert code == 1 and LAYOUT in out


@pytest.mark.parametrize(("distance", "size"), [(18, None), (16, 16)])
def test_static_arrays_are_accepted_beside_a_common_one(judge, distance, size):
    """Two bytes in front of `short shared[4]` are another file's; where there are none, the size of
    `local` must be given."""
    source = "static int local[4]; short shared[4];\nint f(int a) { return local[a] + shared[a]; }\n"
    symbols = {"shared": {"va": BSS_VA + distance, "size": 8}}
    symbols |= {"local": {"va": BSS_VA, "size": size}} if size else {}
    code, out = judge(GNU, "extern short shared[];\n", source, source, symbols, bss_va=BSS_VA, bss_size=24)
    assert code == 0, out


BESIDE = "int hidden(int), x = (int)sizeof(struct { int a; });\nint f(int a) { return a + x + (int)sizeof(hidden(1)); }\n"
UNUSED = "int work(int), hidden(int), x = (int)sizeof(struct { int a; });\nint f(int a) { return a + x; }\n"
BEHIND_CAST = "int f(int a) { return a + (int)sizeof((int)(hidden)(1)); }\n"
BEHIND_EQUALS = """typedef int F(int);
int f(int a) { F *p = 0; __typeof__(*(a == 0 ? p : 0)) hidden; return a + (int)sizeof(&hidden); }
"""


@pytest.mark.parametrize(
    ("name", "source"),
    [(name, source) for source in (BESIDE, UNUSED) for name in ALL]
    + [(SHC, BEHIND_CAST), ("shc_5.0_r26", BEHIND_CAST), (GNU, BEHIND_EQUALS)],
)
def test_a_name_hides_behind_no_type_cast_or_operator(judge, name, source):
    code, out = judge(name, "int work(int);\n", source, source, {"x": DATA_VA})
    assert code == 1 and LOCAL_EXTERN in out and out.count("ERR_") == out.count(LOCAL_EXTERN)


CASTS = """int f(int x) {
  int a = (int)(short)x;
#ifdef FLAG_A
  if (a == 1) { a += 1; }
#endif
#ifdef FLAG_B
  if (a == 2) { a += 2; }
#endif
  return a;
}
"""
CASES = " ".join(f"case {i}: return b + {3 * i + 1};" for i in range(3, 16))
LOOP = f"""int f(unsigned int a, unsigned int b) {{
  if (a <= 2) goto loop;
bad: return -1;
loop: switch (a) {{
  case 0: a = b; break; case 1: return b + 4; case 2: a = b + 1; break; {CASES} default: goto bad; }}
  goto loop;
}}
"""
AROUND = f"""int f(int a, int b) {{
  if (a <= 3) goto sw;
def: return -1;
sw: switch (VALUE) {{
  case 0: return b + 1; case 1: return b + 4; case 2: return b + 7; {CASES} default: goto def; }}
}}
"""
SWITCHES = [LOOP, *(AROUND.replace("VALUE", v) for v in ("a & 15", "(unsigned char)a", "(short)a", "a"))]


@pytest.mark.parametrize(("name", "source"), [(n, s) for s in (CASTS, *SWITCHES) for n in ALL])
def test_casts_and_limited_switches_are_accepted(judge, name, source):
    code, out = judge(name, "int work(int);\n", source, source, {})
    assert code == 0, out
    unit = compile_once(compiler(name), source, ["-O2"] if name == GNU else []).unit()
    text = next(section for section in unit.sections if section.executable)
    assert both_ways(text.data, TEXT_VA, [TEXT_VA]) == ([[], []] if source == CASTS else [[16], [16]])


def test_a_type_with_an_attribute_goes_on_behind_its_bracket():
    source = b"struct __attribute__((aligned(4))) S { int a; }\n#ifdef A\n*one;\n#else\ntwo;\n#endif\n"
    found = "".join(token.text for token in per_branch(read_c("a.c", source).tokens)[0])
    assert found.count("S{inta;}") == 2
