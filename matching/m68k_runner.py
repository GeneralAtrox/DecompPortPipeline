"""The C text of the program that runs candidates. The header that they include is in `m68k_header`.

The program holds no code of any game. It gets a cartridge as data on its standard input, with the
machine that each run starts with, and answers with what every run did.

A candidate is compiled code of this machine. What could stop the program is therefore caught: an
access that the console does not have, one that Windows refuses, and a loop without an end.
"""
from __future__ import annotations

# Codes for how a run ended; `m68k_harness` has their texts.
RUNNER = r"""#include "gen_native.h"

enum { ENDED, ODD, READ_ONLY, NOTHING_THERE, DEVICE_AS_MEMORY, NO_SCRIPT, NO_CALLEE, ENDLESS, TOO_MUCH, CRASHED,
       CLOCKS, BAD_SIZE };
enum { ROM_LIMIT = 0x400000, RAM_SIZE = 0x10000, IN_LIMIT = 0x4000000, OUT_WORDS = 0x2000000, HEAD_WORDS = 33 };
enum { BUDGET = 0x20000 }; /* uses of the helpers. No routine that the kit takes has time for a third of it. */
enum { OBSERVED = 1, CALLED, DEVICE_READ, DEVICE_WRITTEN };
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
static int given_up; /* on this candidate, since one of its runs had no end */
static u32 at, events, most_events, ticks, paid, callee_clocks, fault_code, fault_at;
static const u32 *scripts, *callees, *visible;
static u32 script_count, callee_count, visible_count, used[64];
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
    if (at >= OUT_WORDS) stop(TOO_MUCH, 0);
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

static void put_event(u32 kind, u32 place)
{
    if (++events > most_events) stop(TOO_MUCH, 0);
    put(kind);
    put(place);
    put_registers();
    u32 count = at;
    put(0);
    for (u32 i = 0; i < visible_count; ++i) put_changes(visible[2 * i], visible[2 * i + 1]);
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
    put_event(OBSERVED, pc);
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
    const u32 *one = callees;
    for (u32 i = 0; i < callee_count; ++i, one += one[0]) {
        if (one[1] != (target & 0xffffff)) continue;
        put_event(CALLED, one[1]);
        callee_clocks += one[2];
        const u32 *effect = one + 5;
        for (u32 k = 0; k < one[3]; ++k, effect += 3) {
            u32 *held = effect[0] < 8 ? &m68k.d[effect[0]] : &m68k.a[effect[0] - 8];
            *held = (*held & ~effect[1]) | effect[2];
        }
        for (u32 k = 0; k < one[4]; ++k, effect += 2 + (effect[1] + 3) / 4) {
            const u8 *data = (const u8 *)(effect + 2);
            for (u32 b = 0; b < effect[1]; ++b) ram[(effect[0] + b) & 0xffff] = data[b];
        }
        return;
    }
    stop(NO_CALLEE, target);
}

/* length, entry, fill, sr, other_sp, 16 registers, then counted lists: pieces of RAM, scripts, callees */
static const u32 *prepare(const u32 *in)
{
    memcpy(ram, fills + in[2] * RAM_SIZE, RAM_SIZE);
    memset(&m68k, 0, sizeof m68k);
    m68k.pc = in[1];
    m68k.sr = (u16)in[3];
    m68k.other_sp = in[4];
    memcpy(m68k.d, in + 5, 64);
    const u32 *next = in + 21;
    for (u32 n = *next++; n; --n, next += 2 + (next[1] + 3) / 4) memcpy(ram + next[0], next + 2, next[1]);
    script_count = *next++;
    scripts = next;
    for (u32 i = 0; i < script_count; ++i) next += 3 + next[1];
    callee_count = *next++;
    callees = next;
    memcpy(before, ram, RAM_SIZE);
    memset(used, 0, sizeof used);
    memset(reached, 0, sizeof reached);
    events = ticks = paid = callee_clocks = fault_code = fault_at = 0;
    return in + in[0];
}

/* length, code, place, pc, other_sp, clocks, callees' clocks, events, 16 registers, sr, reached,
   the events, changed bytes */
static void run(void (*candidate)(void), u32 entry)
{
    u32 start = at;
    for (int i = 0; i < HEAD_WORDS; ++i) put(0);
    __try {
        if (given_up) stop(ENDLESS, 0);
        candidate();
        if (m68k.cyc != paid) stop(CLOCKS, 0);
        if (m68k.pc == entry) {
            m68k.pc = gen_load(m68k.a[7], 4);
            m68k.a[7] += 4;
        }
        put_changes(0, RAM_SIZE);
    } __except (1) {
        unsigned long code = _exception_code();
        if (code != FAULT) {
            fault_code = CRASHED;
            fault_at = code;
            if (code == (unsigned long)STACK_OVERFLOWN) _resetstkoflw();
        }
        given_up = fault_code == ENDLESS;
        at = start + HEAD_WORDS;
        events = 0;
    }
    result = out + start;
    u32 end = at;
    at = start + 1;
    put(fault_code);
    put(fault_at);
    put(m68k.pc);
    put(m68k.other_sp);
    put(paid);
    put(callee_clocks);
    put(events);
    put_registers();
    for (int i = 0; i < 8; ++i) put(reached[i]);
    at = end;
    result[0] = at - start;
    finished = at;
}

static void answer(unsigned int code)
{
    Handle to = GetStdHandle((unsigned long)-11);
    const u8 *from = (const u8 *)out;
    for (u64 left = (u64)finished * 4; left;) {
        unsigned long done = 0;
        if (!WriteFile(to, from, left > 0x100000 ? 0x100000 : (unsigned long)left, &done, 0) || !done) ExitProcess(4);
        from += done;
        left -= done;
    }
    ExitProcess(code);
}

/* Ends the program when one run takes too long. What came before it is still answered. */
static unsigned long __stdcall watch(void *unused)
{
    u64 made, gone, kernel, user, since = 0;
    u32 seen = 0;
    for (;; Sleep(TICK_MS)) {
        if (!GetThreadTimes(worker, &made, &gone, &kernel, &user)) continue;
        if (seen != run_number) {
            seen = run_number;
            since = user;
        } else if (user - since > PATIENCE) {
            SuspendThread(worker);
            answer(3);
        }
    }
    (void)unused;
}

/* size of ROM, runs, events that a run may have, first variant, visible ranges, then those, the runs, the junk
   for RAM and the ROM */
int main(void)
{
    u8 *in = VirtualAlloc(0, IN_LIMIT, PAGES, READ_WRITE);
    Handle from = GetStdHandle((unsigned long)-10);
    unsigned long old, got = 0;
    u32 size = 0;
    out = VirtualAlloc(0, (u64)OUT_WORDS * 4, PAGES, READ_WRITE);
    if (!in || !out) return 2;
    while (size < IN_LIMIT && ReadFile(from, in + size, IN_LIMIT - size, &got, 0) && got) size += got;
    const u32 *head = (const u32 *)in;
    if (size < 24 || size != head[5]) return 2;
    u32 runs = head[1];
    most_events = head[2];
    visible_count = head[4];
    visible = head + 6;
    const u32 *first = visible + 2 * visible_count;
    fills = in + size - head[0] - 2 * RAM_SIZE;
    memset(rom, 0xff, ROM_LIMIT);
    memcpy(rom, in + size - head[0], head[0]);
    if (!VirtualProtect(rom, ROM_LIMIT, READ_PAGE, &old)) return 2;
    worker = OpenThread(0x0042, 0, GetCurrentThreadId()); /* to suspend it and to ask for its times */
    if (!worker || !CreateThread(0, 0, watch, 0, 0, &old)) return 2;
    for (u32 v = head[3]; v < variant_count; ++v) {
        const u32 *next = first;
        given_up = 0;
        for (u32 i = 0; i < runs; ++i) {
            u32 entry = next[1];
            next = prepare(next);
            ++run_number;
            run(variants[v], entry);
        }
    }
    answer(0);
}
"""
