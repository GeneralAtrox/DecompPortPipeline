"""The header that the C of a Mega Drive routine includes. It has the names that PortPipeline's
`gen_native.h` has, so that a routine moves between the two as it is.
"""
from __future__ import annotations

HEADER = r"""#pragma once
typedef unsigned char u8;
typedef signed char s8;
typedef unsigned short u16;
typedef signed short s16;
typedef unsigned int u32;
typedef signed int s32;
typedef unsigned long long u64;
typedef signed long long s64;

typedef struct {
    u32 d[8], a[8], pc, other_sp, cyc;
    u16 sr;
    u8 ipl, stopped;
} M68k;

extern M68k m68k;
extern u8 rom[], ram[];

u32 gen_load(u32 a, int size);
void gen_store(u32 a, int size, u32 value);
u32 gen_device_rd(u32 a, int size);
void gen_device_wr(u32 a, int size, u32 value);
void gen_native_charge(u32 clocks);
void gen_observe(u32 pc);
void gen_call(u32 target);
"""
