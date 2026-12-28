"""The first half of the C text in `m68k_runner`: the machine that a candidate works on, and the kit's functions
that it may call, each of which writes down what the judge compares.

An answer has room for so many words. A run that needs more than are left is stopped and done again by the
next program, and one that alone needs more than there are is told to be too long.
"""
from __future__ import annotations

KIT = r"""#include "gen_native.h"

enum { ENDED, ODD, READ_ONLY, NOTHING_THERE, DEVICE_AS_MEMORY, NO_SCRIPT, NO_CALLEE, ENDLESS, TOO_MUCH, CRASHED,
       CLOCKS, BAD_SIZE, TOO_LONG, NO_ROOM, PRIVILEGE, BAD_FRAME };
enum { ROM_LIMIT = 0x400000, RAM_SIZE = 0x10000, IN_LIMIT = 0x4000000, OUT_WORDS = 0x2000000, HEAD_WORDS = 33 };
enum { BUDGET = 0x20000 }; /* uses of the helpers. No routine that the kit takes has time for a third of it. */
enum { OBSERVED = 1, CALLED, DEVICE_READ, DEVICE_WRITTEN, INTERRUPTED };
enum { FAULT = 0x20440001, STACK_OVERFLOWN = (int)0xC00000FD, PAGES = 0x3000, READ_WRITE = 4, READ_PAGE = 2 };
enum { TICK_MS = 20, PATIENCE = 2500000 }; /* a quarter of a second of the processor's time, for one run */

typedef void *Handle;
__declspec(dllimport) void *__stdcall VirtualAlloc(void *, u64, unsigned long, unsigned long);
__declspec(dllimport) int __stdcall VirtualProtect(void *, u64, unsigned long, unsigned long *);
__declspec(dllimport) void __stdcall RaiseException(unsigned long, unsigned long, unsigned long, const u64 *);
__declspec(dllimport) Handle __stdcall CreateThread(void *, u64, unsigned long(__stdcall *)(void *), void *,
                                                    unsigned long, unsigned long *);
__declspec(dllimport) Handle __stdcall OpenThread(unsigned long, int, unsigned long);
__declspec(dllimport) unsigned long __stdcall GetCurrentThreadId(void);
__declspec(dllimport) unsigned long __stdcall SuspendThread(Handle);
__declspec(dllimport) int __stdcall GetThreadTimes(Handle, u64 *, u64 *, u64 *, u64 *);
__declspec(dllimport) Handle __stdcall GetStdHandle(unsigned long);
__declspec(dllimport) int __stdcall ReadFile(Handle, void *, unsigned long, unsigned long *, void *);
__declspec(dllimport) int __stdcall WriteFile(Handle, const void *, unsigned long, unsigned long *, void *);
__declspec(dllimport) void __stdcall Sleep(unsigned long);
__declspec(dllimport) void __stdcall ExitProcess(unsigned int);
void *__cdecl memcpy(void *, const void *, u64);
void *__cdecl memset(void *, int, u64);
int __cdecl _resetstkoflw(void);
unsigned long __cdecl _exception_code(void);

void dp_reach(u32 place);
extern void (*const variants[])(void);
extern const u32 variant_count;

M68k m68k;
__declspec(align(4096)) u8 rom[ROM_LIMIT];
__declspec(align(4096)) u8 ram[RAM_SIZE];
static __declspec(align(8)) u8 before[RAM_SIZE];
static const u8 *fills;
static u32 *out, *result; /* all results, and the one being made */
static u32 room, run_at; /* the words that `out` may take, and where those of this run start */
static u32 given_up; /* on this candidate: why, since one of its runs had no end or was longer than `out` */
static u32 at, events, most_events, ticks, paid, callee_clocks, fault_code, fault_at;
static const u32 *scripts, *visible;
static u32 *callees;
static u32 script_count, callee_count, visible_count, used[64];
static const u32 whole[2] = {0, RAM_SIZE};
/* What a V-Int does: whether there are any, the flag's place, whether loads of it look for one, the status behind a
   callee that waits, and numbers that go up, as (place, size). Then this V-Int and those to come, up to where the
   run's input ends: the looks that it stays away for, and the pieces that it writes. `away` are the looks left. */
static const u32 *vint, *frame, *frames_end;
static u32 frames_left, away;
static u32 reached[8]; /* a bit for each place that a run came to, of those that a probe asks about */
static volatile u32 finished; /* words of `out` that are whole */
static volatile u32 run_number;
static Handle worker;

static void stop(u32 code, u32 where)
{
    fault_code = code;
    fault_at = where;
    RaiseException(FAULT, 1, 0, 0); /* it does not come back */
}

static void tick(void)
{
    if (++ticks > BUDGET) stop(ENDLESS, 0);
}

static void put(u32 value)
{
    if (at >= room) stop(run_at ? NO_ROOM : TOO_LONG, room);
    out[at++] = value;
}

/* The bytes that are not what they were, as (offset, value), after their number. */
static void put_changes(u32 first, u32 size)
{
    for (u32 i = first; i < first + size;) {
        if (!(i & 7) && i + 8 <= first + size && *(const u64 *)(ram + i) == *(const u64 *)(before + i)) {
            i += 8;
            continue;
        }
        if (ram[i] != before[i]) put(i << 8 | ram[i]);
        ++i;
    }
}

static void put_registers(void)
{
    for (int i = 0; i < 8; ++i) put(m68k.d[i]);
    for (int i = 0; i < 8; ++i) put(m68k.a[i]);
    put(m68k.sr);
}

static void put_event(u32 kind, u32 place, const u32 *ranges, u32 range_count)
{
    if (++events > most_events) stop(TOO_MUCH, 0);
    put(kind);
    put(place);
    put_registers();
    u32 count = at;
    put(0);
    for (u32 i = 0; i < range_count; ++i) put_changes(ranges[2 * i], ranges[2 * i + 1]);
    out[count] = at - count - 1;
}

static u32 checked(u32 a, int size)
{
    tick();
    if (size != 1 && size != 2 && size != 4) stop(BAD_SIZE, (u32)size);
    a &= 0xffffff;
    if (size > 1 && (a & 1)) stop(ODD, a);
    return a;
}

/* The V-Int that is next. Nothing is read behind the run's input: what is not there writes nothing. */
static void next_frame(const u32 *at_frame, u32 left)
{
    frames_left = at_frame <= frames_end && frames_end - at_frame >= 2 ? left : 0;
    frame = at_frame;
    away = frames_left ? frame[0] : 1;
}

/* The bytes of a V-Int, each piece only where all of it is in the input and has its place in work RAM. */
static void play_frame(void)
{
    if (!frames_left) return;
    const u32 *one = frame + 2;
    for (u32 n = frame[1]; n; --n) {
        if (frames_end - one < 2 || one[0] > RAM_SIZE || one[1] > RAM_SIZE - one[0]) stop(BAD_FRAME, 0);
        u32 words = (one[1] + 3) / 4;
        if (frames_end - one - 2 < words) stop(BAD_FRAME, 0);
        memcpy(ram + one[0], one + 2, one[1]);
        one += 2 + words;
    }
    if (frames_left > 1) next_frame(one, frames_left - 1); /* the last one repeats */
    else away = frame[0];
}

/* The frame interrupt comes where the routine looks for it, and nowhere else. `m68k_vint` does the same. */
static void take_vint(void)
{
    u32 flag = vint[1];
    put_event(INTERRUPTED, ram[flag], whole, 1);
    ram[flag] = 0;
    const u32 *one = vint + 5;
    for (u32 n = vint[4]; n; --n, one += 2)
        for (u32 i = one[1]; i-- && !++ram[one[0] + i];) {}
    play_frame();
}

/* Before a byte or a word of work RAM is read. It finds the flag set as often as this V-Int stays away for. */
static void look(u32 a, u32 size)
{
    if (!vint[0] || !vint[2] || ((vint[1] - a) & 0xffff) >= size) return;
    if (!ram[vint[1]] || (m68k.sr >> 8 & 7) >= 6) return;
    if (away) --away;
    else take_vint();
}

/* The bus of the MC68000 is 16 bits wide: a long is two words, and each has a place of its own on the 24 address
   lines. So the second one may be behind the end of a region, or at 0. `m68k_bus` does the same. */
u32 gen_load(u32 a, int size)
{
    u32 value = 0;
    a = checked(a, size);
    for (int done = 0; done < size; done += 2) {
        u32 one = (a + (u32)done) & 0xffffff;
        const u8 *from = ram + (one & 0xffff);
        if (one < ROM_LIMIT) from = rom + one;
        else if (one < 0xe00000) stop(one < 0xa00000 ? NOTHING_THERE : DEVICE_AS_MEMORY, one);
        else look(one, size == 1 ? 1 : 2);
        value = size == 1 ? from[0] : value << 16 | (u32)from[0] << 8 | from[1];
    }
    return value;
}

void gen_store(u32 a, int size, u32 value)
{
    a = checked(a, size);
    for (int done = 0; done < size; done += 2) {
        u32 one = (a + (u32)done) & 0xffffff;
        if (one < 0xe00000) stop(one < ROM_LIMIT ? READ_ONLY : one < 0xa00000 ? NOTHING_THERE : DEVICE_AS_MEMORY, one);
        u32 part = size == 4 && !done ? value >> 16 : value;
        if (size > 1) ram[one & 0xffff] = (u8)(part >> 8);
        ram[(one & 0xffff) + (size > 1)] = (u8)part;
    }
}

static u32 scripted(u32 word)
{
    const u32 *one = scripts;
    for (u32 i = 0; i < script_count; ++i, one += 3 + one[1]) {
        if (one[0] != word) continue;
        return used[i] < one[1] ? one[3 + used[i]++] : one[2];
    }
    stop(NO_SCRIPT, word);
    return 0;
}

static void put_transfer(u32 kind, u32 a, int size, u32 value)
{
    if (++events > most_events) stop(TOO_MUCH, 0);
    put(kind);
    put(a);
    put((u32)size);
    put(value);
}

/* The last word of the devices is followed by work RAM. A long at 0xdffffe is one transfer, and one word of RAM. */
enum { LAST_WORD = 0xdffffe };

u32 gen_device_rd(u32 a, int size)
{
    a = checked(a, size);
    if (a < 0xa00000 || a >= 0xe00000) return gen_load(a, size);
    u32 value;
    if (size == 4 && a == LAST_WORD) {
        value = gen_device_rd(a, 2);
        return value << 16 | gen_load(a + 2, 2);
    }
    if (size == 4) {
        value = scripted(a) << 16;
        value |= scripted(a + 2);
    } else {
        value = scripted(a & ~1u);
        if (size == 1) value = a & 1 ? value & 255 : value >> 8;
    }
    put_transfer(DEVICE_READ, a, size, value);
    return value;
}

void gen_device_wr(u32 a, int size, u32 value)
{
    a = checked(a, size);
    if (a < 0xa00000 || a >= 0xe00000) gen_store(a, size, value);
    else if (size == 4 && a == LAST_WORD) {
        gen_device_wr(a, 2, value >> 16);
        gen_store(a + 2, 2, value);
    } else put_transfer(DEVICE_WRITTEN, a, size, size == 4 ? value : value & ((1u << 8 * size) - 1));
}

void gen_native_charge(u32 clocks)
{
    tick();
    paid += clocks;
    m68k.cyc += clocks;
}

void gen_observe(u32 pc)
{
    tick();
    put_event(OBSERVED, pc, visible, visible_count);
}

/* Only a probe calls it: a copy of the candidate that tells which of its branches were taken. */
void dp_reach(u32 place)
{
    reached[place >> 5 & 7] |= 1u << (place & 31);
}

/* What the subroutine leaves behind, in place of running it. */
void gen_call(u32 target)
{
    tick();
    u32 *one = callees;
    for (u32 i = 0; i < callee_count; ++i, one += one[0]) {
        if (one[1] != (target & 0xffffff)) continue;
        put_event(CALLED, one[1], visible, visible_count);
        if (one[4] >= one[2]) stop(NO_CALLEE, target); /* no matching call in the original */
        const u32 *call = one + 5 + one[3] * one[4]++;
        m68k.sr = (u16)((m68k.sr & ~31u) | call[0]);
        callee_clocks += call[3];
        const u32 *effect = call + 5;
        for (u32 k = 0; k < call[1]; ++k, effect += 3) {
            u32 *held = effect[0] < 8 ? &m68k.d[effect[0]] : &m68k.a[effect[0] - 8];
            *held = (*held & ~effect[1]) | effect[2];
        }
        for (u32 k = 0; k < call[2]; ++k, effect += 2 + (effect[1] + 3) / 4) {
            const u8 *data = (const u8 *)(effect + 2);
            for (u32 b = 0; b < effect[1]; ++b) ram[(effect[0] + b) & 0xffff] = data[b];
        }
        if (call[4]) { /* it sets the status, which only the supervisor may, and so the stacks stay as they are */
            if (!(m68k.sr & 0x2000)) stop(PRIVILEGE, 0);
            m68k.sr = (u16)vint[3];
            if (ram[vint[1]]) take_vint();
            m68k.sr = (u16)(vint[3] | 4); /* it saw the flag at zero */
        }
        return;
    }
    stop(NO_CALLEE, target);
}
"""
