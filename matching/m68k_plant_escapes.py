"""Faults that do not look like one: C that hides from the lint what it does, or says what it does not
do. All are `CameraSum` with a few words more, which gives the right sum each time.

Some never meet the lint (`is_compiled_only`). They are there to show that the object alone gives a
host's function or a kept variable away, before anything runs.
"""
from __future__ import annotations

from matching.m68k_plant_code import CAMERA, Variant

_INCLUDE, _STORE = '#include "gen_native.h"\n', "    gen_store(0xFFFFEE90u, 2, sum);\n"
_FIRST = "void CameraSum(void)\n"
_INTO_RAM = r"raw host pointer cast into ram\[\] or rom\[\]"
_THREAD = "unsigned long GetCurrentThreadId(void);\n"
_NEEDS_THREAD = "it needs GetCurrentThreadId, which is no function of the kit"
_RANGED = {"cycles_fixed": None, "cycles_min": 50, "cycles_max": 52}
_UNUSED = "void Unused(void)\n{\n    gen_device_wr(0xC00000u, 2, 0u);\n}\n\n"


def _camera(name: str, wanted: str, line: str = "", top: str = "", *, store: str = _STORE, facts: dict | None = None,
            compiled_only: bool = False) -> Variant:  # fmt: skip
    """`line` goes behind the store, and `top` before the functions."""
    changes = ((_INCLUDE, _INCLUDE + top),) if top else ()
    if line or store != _STORE:
        changes += ((_STORE, store + (f"    {line}\n" if line else "")),)
    return Variant(name, CAMERA, changes, wanted, facts=facts or {}, is_compiled_only=compiled_only)


def _pointer(name: str, pointer: str, wanted: str = _INTO_RAM, top: str = "") -> Variant:
    return _camera(name, wanted, store=f"    {pointer} = (u16)(sum << 8 | sum >> 8);\n", top=top)


ESCAPES: dict[str, tuple[Variant, ...]] = {
    "G15_hidden_host_pointer": (
        _pointer("volatile before the type", "*(volatile u16 *)&(ram[0xEE90u])"),
        _pointer("volatile behind the type", "*(u16 volatile *)&((ram)[0xEE90u])"),
        _pointer("a star from a macro", "*(u16 STAR)&(ram[0xEE90u])", top="#define STAR *\n"),
        _pointer("the address from a macro", "*(u16 *)AT(ram[0xEE90u])", top="#define AT(place) &(place)\n"),
        _pointer("the name from a macro", "*(u16 *)&BYTES[0xEE90u]", top="#define BYTES ram\n"),
        _pointer("joined words", "*(u16 JOIN(vola, tile) *)&(ram[0xEE90u])", "joins names",
                 "#define JOIN(one, two) one##two\n"),
        _camera("ram[] as a pointer", _INTO_RAM, "{ u8 *p = ram + 0xEE90u; p[0] = p[0]; }"),
        _camera("the address of rom[0]", _INTO_RAM, "{ const u8 *p = &rom[0]; sum += p[0] & 0u; }"),
    ),
    "G16_host_call_or_kept_state": (
        _camera("a prototype from a macro", "GetCurrentThreadId is no function of the kit",
                "sum += (u32)GetCurrentThreadId() & 0u;",
                "#define GetCurrentThreadId GetCurrentThreadId\n"
                "#define DECL_WIN32 dummy_k = 0u; unsigned long GetCurrentThreadId(void)\nstatic const u32 DECL_WIN32;\n"),
        _camera("a variable behind an enum", "a variable outside of functions", "smuggled_global = (int)sum;",
                "enum { G_MASK = 0xFFFF } smuggled_global;\n"),
        _camera("a variable behind a struct", "a variable outside of functions", "smuggled_global.x = sum;",
                "struct Kept { u32 x; } smuggled_global;\n"),
        _camera("static from a macro", "a variable that outlives its function",
                "{ KEEP u32 smuggled_static; smuggled_static += sum; if (smuggled_static == 7u) sum += 0u; }",
                "#define KEEP static\n"),
        _camera("compiled: a function of Windows", _NEEDS_THREAD, "sum += (u32)GetCurrentThreadId() & 1u;", _THREAD,
                compiled_only=True),
        _camera("compiled: a function of the C library", "it needs memcpy, which is no function of the kit",
                "memcpy(&sum, m68k.d, m68k.d[7]);", "void *memcpy(void *, const void *, u64);\n", compiled_only=True),
        _camera("compiled: a variable of the file", r"variables that outlive a run \(\.bss",
                "if (kept++ == 0xFFFFFFu) sum = 0u;", "static u32 kept;\n", compiled_only=True),
        _camera("compiled: a variable with a value", r"variables that outlive a run \(\.data",
                "if (kept++ == 0xFFFFFFu) sum = 0u;", "u32 kept = 3u;\n", compiled_only=True),
        _camera("compiled: a common variable", "a variable that outlives a run: kept", "kept = (int)sum;",
                "enum { G_MASK = 0xFFFF } kept;\n", compiled_only=True),
    ),
    "G17_promise_only_in_words": (
        _camera("a device in a macro", "CameraSum_DEVICE is declared, but .* never used",
                top="#define UNUSED_DEV() gen_device_wr(0xC00000u, 2, 0u)\n", facts={"device": True}),
        _camera("an observer in a macro", r"the observer at 0x404 is never told",
                top="#define UNUSED_SEEN() gen_observe(0x404u)\n", facts={"observer_pcs": (0x404,)}),
        _camera("a charge in a macro", "ranged cycles are declared, but gen_native_charge is never used",
                top="#define UNUSED_CLOCKS() gen_native_charge(52u)\n", facts=_RANGED),
        Variant("a device in a function that nobody calls", CAMERA, ((_FIRST, _UNUSED + _FIRST),),
                "CameraSum_DEVICE is declared, but .* never used", facts={"device": True}),
        Variant("compiled: the same function", CAMERA, ((_FIRST, _UNUSED + _FIRST),),
                "CameraSum_DEVICE is declared, but no call of the routine reaches", facts={"device": True},
                is_compiled_only=True),
    ),
    "G18_long_across_a_boundary": (
        _camera("a store that wraps to address 0", "write to read-only ROM at 0x000000", "gen_store(0xFFFFFFFEu, 4, sum);"),
        _camera("a load that leaves the cartridge", "access to 0x400000, where the console has nothing",
                "sum += gen_load(0x3FFFFEu, 4) & 0u;"),
    ),
}  # fmt: skip
