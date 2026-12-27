"""What the fifth and sixth gates of the SuperH checker found, on files that the real compilers make."""
from __future__ import annotations

import subprocess
import sys
import time
from dataclasses import replace

import psutil
import pytest

from compilers.sh2_drivers import Sh2Compiler, Stage
from formats.flat_image import FlatSpec, parse_flat_image
from matching.multi_ver import CompilerUnavailable
from matching.sh_fixtures import BSS_VA, TEXT_VA, words
from matching.sh_link import link
from matching.sh_pool import build_sh_code_map
from matching.sh_verify import LAYOUT, UNMAPPED, ShFunction, ShTu, verify_sh_tu
from projects.sh2_lint import DUPLICATE_TYPE, LOCAL_EXTERN, lint_object
from tests.sh2_workspace import compiled, judge, stage_of  # noqa: F401

GNU, SHC = "gnu_sh_2.9_990407", ("shc_5.1_r11", "shc_5.0_r26")
ALL = (*SHC, GNU)
USE = "int f(int a) { return local1[0] + shared[0] + a; }\n"


# Variables without values


def test_an_array_does_not_take_over_the_bytes_of_one_that_is_not_there(judge):
    game = f"static int local1[2]; static int local2[2]; int shared[2];\n{USE}"
    symbols = {"local1": {"va": BSS_VA, "size": 8}, "local2": {"va": BSS_VA + 8, "size": 8}, "shared": BSS_VA + 16}
    source = f"static int local1[2]; int shared[4];\n{USE}"
    code, out = judge(GNU, "extern int shared[];\n", game, source, symbols, bss_va=BSS_VA, bss_size=24)
    assert code == 1 and LAYOUT in out and "local2" in out


@pytest.mark.parametrize("game", ["int shared[2]", "short shared[4]"])
def test_all_static_arrays_and_one_common_are_accepted(judge, game):
    source = f"static int local1[2]; static int local2[2]; {game};\n{USE.replace(' + a', ' + local2[a]')}"
    symbols = {"local1": {"va": BSS_VA, "size": 8}, "local2": {"va": BSS_VA + 8, "size": 8}, "shared": BSS_VA + 16}
    header = f"extern {game.split('[')[0]}[];\n"
    code, out = judge(GNU, header, source, source, symbols, bss_va=BSS_VA, bss_size=24)
    assert code == 0, out


BEHIND_STATIC = "static short local_a[7]; short shared[5];\nint f(int a) { return local_a[a] + shared[a]; }\n"
THREE = "short first[3]; int mid[2]; short last[5];\nint f(int a) { return first[a] + mid[a] + last[a]; }\n"
OF_STATIC = {"local_a": {"va": BSS_VA, "size": 14}, "shared": BSS_VA + 16}
OF_THREE = {"first": {"va": BSS_VA, "size": 6}, "mid": {"va": BSS_VA + 8, "size": 8}, "last": BSS_VA + 18}


@pytest.mark.parametrize(
    ("game", "source", "symbols", "unit", "is_right"),
    [
        (BEHIND_STATIC, BEHIND_STATIC, OF_STATIC, {"bss_va": BSS_VA}, True),
        (BEHIND_STATIC, BEHIND_STATIC.replace("shared[5]", "shared[4] __attribute__((aligned(4)))"), OF_STATIC,
         {"bss_va": BSS_VA}, False),
        (THREE, THREE, OF_THREE, {}, True), (THREE, THREE.replace("last[5]", "last[4]"), OF_THREE, {}, False),
    ],
)  # fmt: skip
def test_two_bytes_of_another_file_are_not_counted(judge, game, source, symbols, unit, is_right):
    header = "extern short first[], last[], shared[]; extern int mid[];\n"
    code, out = judge(GNU, header, game, source, symbols, bss_size=24, **unit)
    assert (code, LAYOUT in out) == ((0, False) if is_right else (1, True)), out


# The C

TYPE = "typedef int F(int);\n"
REVERSED = f"{TYPE}int f(int a) {{ F *p[1]; __typeof__(*0[p]) hidden; return a + (int)sizeof(hidden(1)); }}\n"
ELSEWHERE = f"""{TYPE}#ifdef NEVER
typedef int P;
#else
static F *P[1];
#endif
int f(int a) {{ __typeof__(*(P)[0]) hidden; return a + (int)sizeof(hidden(1)); }}
"""


@pytest.mark.parametrize(
    ("source", "unit"),
    [(REVERSED, {}), *((s, {"bss_va": BSS_VA, "bss_size": 4}) for s in (ELSEWHERE, ELSEWHERE.replace("(P)[0]", "0[(P)]")))],
)
def test_no_subscript_hides_a_function(judge, source, unit):
    code, out = judge(GNU, "int work(int);\n", source, source, {}, **unit)
    assert code == 1 and LOCAL_EXTERN in out and out.count("ERR_") == out.count(LOCAL_EXTERN)


def of_value(value: str) -> str:
    return f"""{TYPE}#ifdef NEVER
typedef int P;
typedef int work;
#else
int P(int a) {{ return a; }}
#endif
int f(int a) {{ F *p[1]; int *q = 0; __typeof__({value}) hidden; return a + (int)sizeof(hidden); }}
"""


NUMBERS = ["q - q", "q == q", "q != q", "q < q", "q && q", "((int *)0) - ((int *)0)"]
OF_FUNCTIONS = [*(f"*({number})[p]" for number in NUMBERS), "(P)", "((P))", "(work)", "((work))", "(0, (P))"]
OF_OTHERS = ["(q - q)[p]", "q - q", "(P) + 0", "&(P)", "(work) == p[0]", "((P), a)"]


@pytest.mark.parametrize(
    ("value", "is_function"), [*((v, True) for v in OF_FUNCTIONS), *((v, False) for v in OF_OTHERS)]
)
def test_only_a_value_that_is_a_function_declares_one(judge, value, is_function):
    """The compiler says what each is: only a function has the size 1."""
    source, header = of_value(value), "int work(int);\n"
    unit = stage_of(GNU).compile(f'#include "game.h"\n{source}', ["-O2"], {"game.h": header}).unit()
    code = next(section.data for section in unit.sections if section.executable)
    assert (b"\x74\x01" in code[-8:] or b"\x70\x01" in code[-8:]) == is_function  # add #1
    second = next(s.offset for s in unit.symbols if s.name == "f")
    functions = [{"name": "P", "va": TEXT_VA}, {"name": "f", "va": TEXT_VA + second}]
    result, out = judge(GNU, header, source, source, {}, ["-O2"], functions=functions)
    assert (result, LOCAL_EXTERN in out, out.count("ERR_")) == ((1, True, 1) if is_function else (0, False, 0)), out


PAIR = """struct Pair { int a; };
struct Pair (pair_of)(int a) { struct Pair s; s.a = a; return s; }
"""
USE_PAIR = "int f(int a) { return pair_of(a).a; }\n"
CHOOSE = "struct Pair (*choose(int a))(int) { return pair_of; }\nint f(int a) { return choose(a)(a).a; }\n"


IN_ONE = PAIR.replace("(pair_of)(int a)", "(pair_of(int a))")  # which SHC refuses


@pytest.mark.parametrize(
    ("name", "text", "others"),
    [(name, PAIR + USE_PAIR, ["pair_of"]) for name in ALL]
    + [(name, PAIR + CHOOSE, ["pair_of", "choose"]) for name in ALL] + [(GNU, IN_ONE + USE_PAIR, ["pair_of"])],
)  # fmt: skip
def test_a_function_in_brackets_defines_no_type(judge, name, text, others):
    unit = compiled(name, text).unit()
    functions = [{"name": s.name, "va": TEXT_VA + s.offset} for s in unit.symbols if s.is_function]
    assert {row["name"] for row in functions} == {"f", *others}
    functions.sort(key=lambda row: row["va"])
    code, out = judge(name, "int work(int);\n", text, text, {}, functions=functions)
    assert code == 0 and DUPLICATE_TYPE not in out, out


# The end that SHC writes behind a function once more

FOUND = "int fn(int *p, int a) { for (;;) { if (*p == a) goto found; *p += 2; } found: return 7; }\n"
SAVED = """int g(int);
int fn(int *p, int a, int b, int c) {
  int i = 0, s = 0, t = b * c, u = b + c;
  for (;;) { s += g(i++); if (s == a) goto found; t ^= g(u); *p += t; }
found: return s + t * u + b;
}
"""
LARGE = """int g(int *);
int fn(int a) { int b[100]; for (;;) { b[a] = g(b); if (b[3] == a) goto found; a++; } found: return b[7]; }
"""
# The constants stand between the last `rts` and the end
APART = """int g(int);
int fn(int *p, int a, int b) {
  int i, s = 0; i = a; goto t;
l: return s + b;
t: s += g(i++) * b; if (s > a) goto l; p[i] = s; goto t;
}
"""


def ends(name: str, source: str, more: bytes = b"") -> tuple[set[str], set[str]]:
    """What the checker and the linter say of `fn`, with `more` behind its code."""
    unit = compiled(name, source, ["-optimize=0"]).unit()
    section = next(section for section in unit.sections if section.executable)
    longer = replace(section, data=section.data + more, size=section.size + len(more))
    unit = replace(unit, sections=tuple(longer if s is section else s for s in unit.sections))
    tu, symbols = ShTu(TEXT_VA, TEXT_VA + longer.size, (ShFunction("fn", TEXT_VA),)), {"g": TEXT_VA + 0x1000}
    linked = link(unit, {section.name: TEXT_VA}, symbols).sections[section.name].data
    report = verify_sh_tu(unit, parse_flat_image(linked, FlatSpec(TEXT_VA)), tu, symbols)
    return set(report.codes), {finding.code for finding in lint_object(unit, tu)}


@pytest.mark.parametrize("name", SHC)
@pytest.mark.parametrize("source", [FOUND, SAVED, LARGE, LARGE.replace("100", "9000"), APART])
def test_the_unused_end_of_a_function_is_accepted(name, source):
    assert ends(name, source) == (set(), set())


@pytest.mark.parametrize("name", SHC)
def test_a_function_behind_that_end_is_found(name):
    assert ends(name, FOUND, bytes.fromhex("000B0009")) == ({UNMAPPED}, {UNMAPPED})


LEAF = "D004 2008 8B01 000B 0009 AFF9 0009 {} 000B 0009 12345678"
FRAMED = "7FF8 D006 2008 8B02 7F08 000B 0009 AFF7 0009 {} 000B 0009 0009 12345678"
SIZED = "D105 3F18 E007 D104 3F1C 000B 0009 {} 000B 0009 00008CA4"


@pytest.mark.parametrize(
    ("code", "is_end"),
    [
        *((LEAF.format(load), False) for load in ("D001", "DF01", "C701")),
        *((FRAMED.format(f"{load} 7F08"), False) for load in ("D002", "DF02", "C702")),
        (SIZED.format("D002 D101 3F1C"), False), (SIZED.format("D102 D101 3F1C"), False),
        (SIZED.format("D102 3F1C 0009").replace("0009 000B 0009 0000", "000B 0009 0009 0000"), True),
    ],
)  # fmt: skip
def test_a_function_that_loads_a_constant_is_no_end(code, is_end):
    """It has a constant of the function in front of it, but not as a number for r15."""
    code_map = build_sh_code_map(words(code), TEXT_VA, ">", [TEXT_VA])
    [(first, stop)] = code_map.unreached()
    assert code_map.is_dead_end(TEXT_VA, first, stop) == is_end


# Compilers that take too long

PARENT = """import subprocess, sys
child = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(120)"], shell=False)
print(child.pid, flush=True)
child.wait()
"""


def test_a_timeout_ends_the_stages_too(tmp_path):
    stage = Stage(Sh2Compiler("slow", "gnu_sh", ()), tmp_path, timeout_s=5.0)
    (tmp_path / "t").mkdir()
    with pytest.raises(CompilerUnavailable, match="no result"):
        stage._run([sys.executable, "-I", "-c", PARENT])
    child = int((tmp_path / "t" / "log.txt").read_text())
    deadline = time.monotonic() + 5
    while (is_there := psutil.pid_exists(child)) and time.monotonic() < deadline:
        time.sleep(0.1)
    if is_there:
        subprocess.run(["taskkill", "/F", "/PID", str(child)], capture_output=True, shell=False)
    assert not is_there
