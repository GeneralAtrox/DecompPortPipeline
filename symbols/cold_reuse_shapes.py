"""One more program like that of `cold_batch_shapes`, for a register that has an import first and another
callee later on: `mov edi, [slot]; call edi; ...; mov edi, [eax]; call edi`.

What a callee that is not known takes off is told by the code behind it, up to where the function ends. What
is called there depends on what the register has by then: it can be written before a branch, by a copy of
another register, by `xchg`, or only in part.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe
from symbols.cold_shapes import START
from symbols.cold_slot_shapes import build_twice

_IMPORT = """
        mov edi, dword ptr [_imp__ImpJoin]
        push 1
        push dword ptr [esp + 24]
        call edi
        add esp, 8"""
_FIELD = "mov eax, dword ptr [esp + 16]\n mov {}, dword ptr [eax]"  # h->cb, that is `__stdcall`
_TWO = "push 1\n push 2\n call {}"  # 8 bytes for it
_XCHG_EAX_EDI = "_emit 0x87\n _emit 0xF8\n"  # the assembler would name the other one first
_XCHG_ESI_EDI = "_emit 0x87\n _emit 0xFE\n"
_SKIP = """cmp dword ptr [esp + 24], 0
        je skip
        push 3
        call SinkInt
        add esp, 4
    skip:"""  # a branch, with the same behind it on both ways


def _caller(name: str, behind: str, before: str = _IMPORT, cleaned: int = 12) -> str:
    """`Take(LateUnknown(x), z, 7)`, between what `before` and `behind` do. With `cleaned` 0 the clean-up for
    `Take` is left to the code behind it."""
    clean_up = f"add esp, {cleaned}" if cleaned else ""
    return f"""
void __cdecl Take{name}(uint32_t, uint32_t, uint32_t) {{}}
__declspec(naked) void __cdecl Pass{name}(Handler* h, uint32_t x, uint32_t z) {{
    __asm {{
        push ebx
        push esi
        push edi
        {before}
        push 7
        push dword ptr [esp + 28]
        push dword ptr [esp + 28]
        call dword ptr [LateUnknown]
        push eax
        call Take{name}
        {clean_up}
        {behind}
        pop edi
        pop esi
        pop ebx
        ret
    }}
}}
"""


_LATE = "push 1\n push 2\n call esi\n add esp, 20"  # with the 12 bytes of `Take`
_CALLERS = {
    # The register has another callee by then
    "Copy": (_FIELD.format("edi") + "\n mov esi, edi\n" + _TWO.format("esi"),),
    "Swap": (_FIELD.format("ebx") + "\n mov eax, ebx\n" + _XCHG_EAX_EDI + _TWO.format("edi"),),
    "SwapFar": (_FIELD.format("ebx") + "\n mov eax, ebx\n" + _XCHG_EAX_EDI + _SKIP + "\n" + _TWO.format("edi"),),
    "SwapKept": (_FIELD.format("esi") + "\n" + _XCHG_ESI_EDI + _TWO.format("edi"),),
    "Part": ("xor di, di\n" + _TWO.format("edi"),),
    "PartFar": ("xor di, di\n" + _SKIP + "\n" + _TWO.format("edi"),),
    "PartByte": (
        "mov bl, 0\n" + _TWO.format("ebx"), _IMPORT.replace("edi", "ebx"),
    ),
    "Far": (_FIELD.format("edi") + "\n" + _SKIP + "\n" + _TWO.format("edi"),),
    "Before": (  # it has another one from before the callee that is asked for
        _TWO.format("edi"), _IMPORT + "\n mov eax, dword ptr [esp + 16]\n mov eax, dword ptr [eax]\n" + _XCHG_EAX_EDI,
    ),
    # It has the import only by then
    "Late": ("mov esi, dword ptr [_imp__ImpJoin]\n" + _SKIP + "\n" + _LATE, "", 0),
    "LateCopy": ("mov ebx, dword ptr [_imp__ImpJoin]\n mov esi, ebx\n" + _SKIP + "\n" + _LATE, "", 0),
    "LateSwap": ("mov ebx, dword ptr [_imp__ImpJoin]\n xchg esi, ebx\n" + _SKIP + "\n" + _LATE, "", 0),
    # It has it all along
    "Same": (_SKIP + "\n push 1\n push 2\n call edi\n add esp, 8",),
    "SameCopy": ("mov esi, edi\n" + _SKIP + "\n push 1\n push 2\n call esi\n add esp, 8",),
    "Compared": ("cmp edi, eax\n test edi, edi\n" + _SKIP + "\n push 1\n push 2\n call edi\n add esp, 8",),
}  # fmt: skip

REUSE_SOURCE = START + """
void __cdecl SinkInt(uint32_t x) { ticks ^= x; }
uint32_t __cdecl JoinFar(uint32_t x, uint32_t y) { return ticks - x * y; }
uint32_t __stdcall NumFar(uint32_t x) { return ticks * x; }
uint32_t __stdcall SumFar(uint32_t x, uint32_t y) { return ticks * x + y; }
extern "C" { extern void* _imp__ImpJoin; void* _imp__ImpJoin = 0; }
extern "C" __declspec(dllimport) uint32_t __cdecl ImpJoin(uint32_t, uint32_t);
typedef uint32_t (__stdcall *Num)(uint32_t);
typedef uint32_t (__stdcall *Sum)(uint32_t, uint32_t);
struct Handler { Sum cb; };
Num LateUnknown;
void __cdecl PassOther(uint32_t x, uint32_t z) { ticks += ImpJoin(x, 5); ticks += ImpJoin(z, 6); }

// As the compiler does it: the register of the import gets `h->cb` before the branch
void __cdecl TakeReuse(uint32_t, uint32_t, uint32_t) {}
void __cdecl PassReuse(Handler* h, uint32_t x, uint32_t z) {
    ticks += ImpJoin(x, 1); ticks += ImpJoin(x, 2);
    TakeReuse(LateUnknown(x), z, 7);
    Sum fn = h->cb;
    if (z) { ticks += fn(x, 1); ticks += fn(x, 2); }
    SinkInt(z);
}
void __cdecl TakeSides(uint32_t, uint32_t, uint32_t) {}  // on one side only, the other one has the import
void __cdecl PassSides(Handler* h, uint32_t x, uint32_t z) {
    ticks += ImpJoin(x, 1); ticks += ImpJoin(x, 2);
    TakeSides(LateUnknown(x), z, 7);
    if (z) { Sum fn = h->cb; ticks += fn(x, 1); ticks += fn(x, 2); } else { ticks += ImpJoin(x, 3); }
    SinkInt(z);
}
""" + "".join(_caller(name, *how) for name, how in _CALLERS.items()) + """
extern "C" void __cdecl Start() {
    _imp__ImpJoin = (void*)JoinFar;
    LateUnknown = NumFar;
    Handler h; h.cb = SumFar;
    PassOther(1, 2); PassReuse(&h, 1, 2); PassSides(&h, 1, 2);
""" + "".join(f"    Pass{name}(&h, 1, 2);\n" for name in _CALLERS) + "}\n"


def build_reuses(folder: Path, is_small: bool) -> Probe:
    """With `/O2`, or with `/O1` where nothing lies on a boundary."""
    return build_twice(folder, is_small, "REUSE", REUSE_SOURCE)
