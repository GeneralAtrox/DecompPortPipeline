"""Switches in loops of `gcc -O2`, which random programs showed to be read too short or too long."""
from __future__ import annotations

import pytest

from arch.sh_code import sweep
from compilers.sh2_drivers import compile_once, find_compiler
from matching.sh_pool import build_sh_code_map

GNU = "gnu_sh_2.9_990407"

# The loop is entered at its comparison, which is behind it and a jump
ENTERED_BELOW = """int f(int a, int *b) { int c = 0; if (a > 6) return -1; b[7] = a; again: while (a <= 18) {
switch (a) { case 0: a = 7; goto again; case 1: a = b[2]; break; case 2: a += 5; break; case 3:
a = 9; goto again; case 4: if (a <= 9) goto again; break; case 5: goto out; case 6: return a +
7; case 7: a = b[2] & 7; goto again; case 8: a = b[1]; break; case 9: b++; a &= 5; break;
default: return 5; } b++; } out: return a * c + b[4]; }
"""
# The compiler puts its comparison in the delay slot of the jump back, too
COMPARED_IN_A_SLOT = """int f(int a, int *b) { int c = 0; if (a > 4) return -1; b[7] = a; again: for (c = 0; c < b[0];
c++) { if (a > 4) return -1; do { switch (a) { case 0: b++; a &= 7; break; case 1: b++; a &= 9;
break; case 2: a += 4; break; case 3: a = b[6] & 7; goto again; case 4: b[3] = a; break; case
5: if (a <= 5) goto again; break; case 6: b[7] = a; break; case 7: a = b[2] & 7; goto again;
case 8: a = 5; goto again; case 9: goto out; case 10: return a + 5; case 11: a = 5; goto again;
case 12: return a + 3; case 13: a = 2; goto again; case 14: b[1] = a; break; case 15: a = b[5];
break; case 16: b++; a &= 5; break; default: break; } b++; } while (a < 7); } out: return a * c
+ b[4]; }
"""
# `mul.l` in the delay slot behind the comparison reads `a` and writes none of r0 to r15
MULTIPLIED = """int h(int);
int f(unsigned a, int *b) { int c = 0; if (a > 6) return -1; b[7] = a; again: switch (a) { case
0: a = 6; goto again; case 1: goto out; case 2: a = 6; goto again; case 3: b++; a &= 8; break;
case 4: a = b[4] & 7; goto again; case 5: a = b[9]; break; case 6: a += 6; break; case 7: b++;
a &= 3; break; case 8: a = b[5] & 7; goto again; case 9: goto out; case 10: b[1] = a; break;
case 11: c = h(9); break; case 12: a += 7; break; case 13: a = b[5]; break; default: break; }
out: return a * c + b[4]; }
"""


@pytest.mark.parametrize(("source", "size"), [(ENTERED_BELOW, 10), (COMPARED_IN_A_SLOT, 17), (MULTIPLIED, 14)])
def test_a_switch_in_a_loop_has_its_size(source, size):
    compiler, reason = find_compiler(GNU)
    if compiler is None:
        pytest.skip(reason)
    unit = compile_once(compiler, source, ["-O2"]).unit()
    code = next(section.data for section in unit.sections if section.executable)
    reaches = build_sh_code_map(code, 0, ">", [0]).reaches.values()
    tables = [table for reach in reaches for table in reach.tables]
    assert [[len(t.targets) for t in some] for some in (sweep(code, 0, ">").tables, tables)] == [[size], [size]]
