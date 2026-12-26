"""The C text of the program that runs candidates. The header that they include is in `m68k_header`, and
the kit's functions that they call are in `m68k_runner_kit`.

The program holds no code of any game. It gets a cartridge as data on its standard input, with the
machine that each run starts with, and answers with what every run did. Its answer has a fixed size: once
that is full the program ends between two runs, and the next one goes on from there.

A candidate is compiled code of this machine. What could stop the program is therefore caught: an
access that the console does not have, one that Windows refuses, and a loop without an end.
"""
from __future__ import annotations

from matching.m68k_runner_kit import KIT

HUNG, FULL = 3, 5  # the program's exit codes: one run took too long, and there was no room for the next run
MOST_WORDS = 0x2000000  # in one answer, and so for one run
HEAD_WORDS = 33  # of each run, before its events
# Codes for how a run ended are in `KIT`; `m68k_answers` has their texts.
_PROGRAM = r"""
enum { HUNG = 3, FULL = 5 };

/* length, entry, fill, sr, other_sp, 16 registers, then counted lists: pieces of RAM, scripts, callees. Then `vint`, and
   the counted V-Ints, each with its looks and its counted pieces of RAM */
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
    for (u32 i = 0; i < callee_count; ++i) next += next[0];
    vint = next;
    frames_end = in + in[0];
    if (vint[0]) next_frame(vint + 6 + 2 * vint[4], vint[5 + 2 * vint[4]]);
    memcpy(before, ram, RAM_SIZE);
    memset(used, 0, sizeof used);
    memset(reached, 0, sizeof reached);
    events = ticks = paid = callee_clocks = fault_code = fault_at = 0;
    return in + in[0];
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

/* length, code, place, pc, other_sp, clocks, callees' clocks, events, 16 registers, sr, reached,
   the events, changed bytes */
static void run(void (*candidate)(void), u32 entry)
{
    u32 start = run_at = at;
    if (room - at < HEAD_WORDS) answer(FULL);
    for (int i = 0; i < HEAD_WORDS; ++i) put(0);
    __try {
        if (given_up) stop(given_up, given_up == TOO_LONG ? room : 0);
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
        if (fault_code == NO_ROOM) answer(FULL); /* the next program starts with this run */
        given_up = fault_code == ENDLESS || fault_code == TOO_LONG ? fault_code : 0;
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
            answer(HUNG);
        }
    }
    (void)unused;
}

/* size of ROM, runs, events that a run may have, first variant, visible ranges, size of all this, first run, why that
   variant was given up, room for the answer in words, then the ranges, the runs, the junk for RAM and the ROM */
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
    if (size < 36 || size != head[5] || head[8] < HEAD_WORDS || head[8] > OUT_WORDS) return 2;
    u32 runs = head[1];
    most_events = head[2];
    visible_count = head[4];
    visible = head + 9;
    u32 skipped = head[6];
    given_up = head[7];
    room = head[8];
    const u32 *first = visible + 2 * visible_count;
    fills = in + size - head[0] - 2 * RAM_SIZE;
    memset(rom, 0xff, ROM_LIMIT);
    memcpy(rom, in + size - head[0], head[0]);
    if (!VirtualProtect(rom, ROM_LIMIT, READ_PAGE, &old)) return 2;
    worker = OpenThread(0x0042, 0, GetCurrentThreadId()); /* to suspend it and to ask for its times */
    if (!worker || !CreateThread(0, 0, watch, 0, 0, &old)) return 2;
    for (u32 v = head[3]; v < variant_count; ++v) {
        const u32 *next = first;
        for (u32 i = 0; i < runs; ++i) {
            if (skipped) {
                --skipped;
                next += next[0];
                continue;
            }
            u32 entry = next[1];
            next = prepare(next);
            ++run_number;
            run(variants[v], entry);
        }
        given_up = 0;
    }
    answer(0);
}
"""
RUNNER = KIT + _PROGRAM
