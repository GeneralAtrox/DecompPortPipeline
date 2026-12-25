"""What the review of the SuperH checker found, on files that the real compilers make.

The faults themselves are plants of `dp.py sh2-verify --plant`; this needs the compilers and the game.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from arch.sh_code import sweep
from compilers.sh2_drivers import compile_once, find_compiler
from formats import FormatError, load_flat_image, parse_elf_object
from formats.sysrof import parse_sysrof_object
from matching.sh_fixtures import TEXT_VA
from matching.sh_review_plants import damaged, damaged_sysrof
from projects.sh2_lint import LOCAL_EXTERN, lint_externals, read_workspace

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
