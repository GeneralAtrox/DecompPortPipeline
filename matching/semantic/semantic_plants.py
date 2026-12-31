"""Independent instruction fixtures and published-width division constants."""
from __future__ import annotations

from struct import pack
from typing import NamedTuple


class Magic(NamedTuple):
    divisor: int
    signed: bool
    multiplier: int
    shift: int
    add_x: bool = False


MAGIC = (
    Magic(3, True, 0x55555556, 0),
    Magic(5, True, 0x66666667, 1),
    Magic(6, True, 0x2AAAAAAB, 0),
    Magic(7, True, 0x92492493, 2, True),
    Magic(9, True, 0x38E38E39, 1),
    Magic(10, True, 0x66666667, 2),
    Magic(100, True, 0x51EB851F, 5),
    Magic(3, False, 0xAAAAAAAB, 1),
    Magic(5, False, 0xCCCCCCCD, 2),
    Magic(6, False, 0xAAAAAAAB, 2),
    Magic(7, False, 0x24924925, 2, True),
    Magic(9, False, 0x38E38E39, 1),
    Magic(10, False, 0xCCCCCCCD, 3),
    Magic(100, False, 0x51EB851F, 5),
)


def words(*ops: int) -> bytes:
    return pack(f"<{len(ops)}H", *ops)


# rts consumes the result AFTER its slot. A register transfer captures its
# destination BEFORE its slot, but passes arguments AFTER it.
RETURN_DELAY = words(0x6043, 0x000B, 0x7001)
RETURN_NOP = words(0x6043, 0x000B, 0x0009)
CALL_DELAY = words(0xD102, 0x410B, 0xE405, 0x000B, 0x0009, 0, 0x1234, 0x8C00)
CALL_OVERWRITE = words(0xD102, 0x410B, 0xE105, 0x000B, 0x0009, 0, 0x1234, 0x8C00)
JUMP_OVERWRITE = words(0xD101, 0x412B, 0xE105, 0, 0x1234, 0x8C00)
CALL_SECOND = words(0xB010, 0xE502, 11, 9)
CALL_PREDECESSOR = words(0xA000, 0xE502, 0xB010, 9, 11, 9)
CALL_TWICE = words(0xE405, 0xB010, 0xE502, 0xB012, 0xE401, 11, 9)
CALL_FLOAT = words(0xB010, 9, 0xF19D, 11, 0xF010)
MIXED_SPILL = words(0x7FFC, 0x2F42, 0xF0F8, 11, 0x7F04)
# Save r8, allocate a distinct word with sub r3,r15, then restore r8.
SAVE_SUB = words(0x6843, 0x2F86, 0xE304, 0x3F38, 0x2F52, 0x3F3C, 0x68F6, 11, 0x6083)
OVERLAP = words(0x5042, 11, 0x8144)
INT_FLOAT = words(0x5142, 0xE008, 0xF447, 11, 0x6013)
POINTER_OPS = (
    words(0x2452, 0x6043, 0xC803, 11, 0x0029),  # tst #3 on the pointer via r0
    words(0x6042, 11, 0x304C),                  # add r4,r0
    words(0x2452, 11, 0x6043),                  # return r4
    words(0x2452, 0x3457, 11, 0x0029),          # cmp/gt r5,r4
)
# cmp/pl r4 ; bt/s yes ; clrt ; return 0 ; yes: return 1
FLAG_DELAY = words(0x4415, 0x8D02, 0x0008, 0x000B, 0xE000, 0x000B, 0xE001)
# fldi0 fr3 ; fcmp/gt fr3,fr4 ; bf done ; mov #16,r0 ; fmov.s fr4,@(r0,r4)
FLOAT_STORE = words(0xF38D, 0xF435, 0x8B01, 0xE010, 0xF447, 0x000B, 0x0009)
FLOAT_ADD = words(0xE010, 0xF046, 0x000B, 0xF040)
LOOP = words(0x4415, 0x8F04, 0xE500, 0x354C, 0x74FF, 0x4415, 0x89FB, 0x000B, 0x6053)
# Guarded decrement with one normal exit and an early return from the body.
# cmp/pl r4 ; bf done ; cmp/pl r5 ; bf fail ; bra head ; add #-1,r4
MULTI_EXIT = words(0x4415, 0x8B03, 0x4515, 0x8B03, 0xAFFA, 0x74FF, 11, 0x6043, 11, 0xE0FF)
# Load through r2 before advancing. Make both the loaded word and the new
# pointer observable by storing the word via the updated address.
POST_LOADS = tuple(words(0x6243, 0x6024 + i, 11, 0x2200 + i) for i in range(3))
PRE_STORES = tuple(words(0x6243, 0x6053, 0x2204 + i, 11, 0x6023) for i in range(3))
ADD_CARRY = words(0x6043, 0x0018, 0x305E, 0x0129, 11, 0x301C)
SINCOS = words(0x445A, 0xF0FD, 11, 0xF010)
SAVE_PR = words(0x022A, 0x422A, 11, 0x6043)
CALL_SAVED_PR = (
    words(0x4F22, 0xB006, 9, 0x4F26, 11, 9),
    words(0x082A, 0xB006, 9, 0x482A, 11, 9),
)
BAD_PR = (
    words(0x2F46, 0x4F26, 11, 9),                         # pop an argument into PR
    words(0x2F86, 0xB006, 0x082A, 0x482A, 0x68F6, 11, 9),  # capture the call's link
    words(0x410B, 0x082A, 0x482A, 11, 9),                 # same in a JSR slot
    words(0x2F86, 0x082A, 0x482A, 0xB004, 0x68F6, 11, 9),  # clobber after restore
    words(0x4F22, 0xB006, 9, 11, 0x4F26),                 # restore after RTS latched PR
    words(0x082A, 0x2448, 0x8901, 0xB006, 9, 11, 9),       # clobber on one incoming edge
    words(0x082A, 0x2448, 0x8903, 0xB006, 9, 11, 9, 11, 9),  # one bad RTS of two
    # Write PR inside BSR/JSR delay slot (hijacks call return link).
    words(0x2F86, 0x082A, 0xB006, 0x482A, 0x482A, 0x68F6, 11, 0xE063),
    words(0x2F86, 0x082A, 0xD103, 0x410B, 0x482A, 0x482A, 0x68F6, 11, 0xE063, 9, 0x1234, 0x8C00),
    words(0x4F22, 0xB00D, 0x4F26, 0xD101, 0x412B, 9, 0x1234, 0x8C00),
    # External tail-call JMP with clobbered PR after explicit PR traffic.
    words(0x4F22, 0xB00D, 9, 0x7F04, 0xD101, 0x412B, 9, 9, 0x1234, 0x8C00),
    words(0x2F86, 0x082A, 0x482A, 0xB00B, 0x68F6, 0xD101, 0x412B, 9, 0x1234, 0x8C00),
    words(0x2F86, 0x082A, 0xB014, 9, 0x2008, 0x8903, 0x68F6, 0xD103, 0x412B, 9,
          0x482A, 0x68F6, 11, 0xE000, 0x1234, 0x8C00),
)
UNKNOWN = words(0xFFFF, 0x000B, 0x0009)
# dmulu.l / sts mach / shlr2 and dmuls.l / sts mach / shad / sub
UNSIGNED_DIV = words(0xD102, 0x3415, 0x000A, 0x000B, 0x4009, 9, 0xCCCD, 0xCCCC)
SIGNED_DIV = words(0xD103, 0x341D, 0x000A, 0xE2E1, 0x442C, 0x000B, 0x3048, 9, 0x5556, 0x5555)
ZWORD = """float measure(uint64_t arg1, int x) {
    float v1 = *(float*)((char*)arg1 + 0x10);
    int eax = (int)((((int64_t)x * 0x55555556LL) >> 32) - (x >> 31));
    return v1 + (float)eax;
}"""

# Fresh source for the local single-precision SHC positive controls.
SHC_CASES = {
    "increment": "int foo(int x) { return x + 1; }",
    "difference": "int foo(int a,int b) { if(a>b) return a+b; return a-b; }",
    "accumulate": "int foo(int n) { int s=0; while(n>0){ s+=n; --n; } return s; }",
    "offset": "struct S{int a[4];float x;}; float foo(struct S *p,float x){return p->x+x;}",
    "positive": "struct S{int a[4];float x;}; void foo(struct S *p,float x){if(x>0.0f)p->x=x;}",
    "multiply_add": "float foo(float x,float y){return x*y+1.0f;}",
    "conditional_sum": "int foo(int a,int b){if (a>b) a+=b;return a+3;}",
}
