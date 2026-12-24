"""One more program like that of `cold_check_shapes`, for objects that are compared with another one behind
the check for NULL, and for callees that one clean-up is behind for several calls.

`if (one && one == active) one->Run()` ends with a comparison too, but there is an object on both ways.
A `__cdecl` import that is called twice is called through a register, `mov esi, [slot]; call esi`, and what
several such calls have left is taken off at once. That does not make a `__stdcall` one next to them alike.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe
from symbols.cold_shapes import START
from symbols.cold_slot_shapes import build_twice

BATCH_SOURCE = START + """
void __cdecl SinkInt(uint32_t x) { ticks ^= x; }
void __cdecl FreeNow() { ticks++; }

// Objects that are compared with another one: on both ways `ecx` has what it had
class VirtChild { public: VirtChild(); virtual void Go(uint32_t by); uint32_t a; };
VirtChild::VirtChild() { a = ticks; }
void VirtChild::Go(uint32_t by) { ticks ^= by; }
VirtChild* g_vc;
VirtChild* g_vc_active;
void __cdecl CallVirtSame() { if (g_vc != 0 && g_vc == g_vc_active) g_vc->Go(3); }

class PlainChild { public: PlainChild(); void Act(); float speed; uint32_t count; };
PlainChild::PlainChild() { count = 0; }
void PlainChild::Act() { speed = speed + 1.5f; count++; }
PlainChild* g_pc_active;
PlainChild* g_pc_other;

class OuterGuarded {
public:
    OuterGuarded(PlainChild* c, VirtChild* v);
    virtual void StepPlain();
    virtual void StepVirt();
    virtual void StepLate();
    virtual void StepElse();
    virtual void StepOther();
    virtual void StepCount();
    PlainChild* plain_child;
    VirtChild* virt_child;
    PlainChild* late_child;
    PlainChild* else_child;
    PlainChild* other_child;
    uint32_t count;
};
OuterGuarded::OuterGuarded(PlainChild* c, VirtChild* v) {
    plain_child = c; virt_child = v; late_child = c; else_child = c; other_child = c; count = 1;
}
void OuterGuarded::StepPlain() { if (plain_child != 0 && plain_child == g_pc_active) plain_child->Act(); }
void OuterGuarded::StepVirt() { if (virt_child != 0 && virt_child == g_vc_active) virt_child->Go(5); }
void OuterGuarded::StepLate() { if (late_child == g_pc_active && late_child != 0) late_child->Act(); }
void OuterGuarded::StepElse() { if (else_child && else_child == g_pc_active) else_child->Act(); else FreeNow(); }
void OuterGuarded::StepOther() { if (other_child != 0 && other_child != g_pc_other) other_child->Act(); }
void OuterGuarded::StepCount() { if (count != 0 && count == ticks) FreeNow(); }

// A number that is checked in `ecx` before a call through a field, where nothing else uses it
class Hooked {
public:
    Hooked();
    virtual void Fire();
    virtual void Stop();
    void (__stdcall *hook)(uint32_t);
    uint32_t armed;
    uint32_t last;
};
void __stdcall HookFar(uint32_t x) { ticks += x; }
Hooked::Hooked() { hook = HookFar; armed = 1; last = 0; }
__declspec(naked) void Hooked::Fire() {
    __asm {
        push esi
        mov esi, ecx
        mov ecx, dword ptr [esi + 8]
        test ecx, ecx
        je done
        push 3
        call dword ptr [esi + 4]
    done:
        pop esi
        ret
    }
}
void Hooked::Stop() { last = 0; }

// Callees that are not known: imports, and pointers that get their value in Start
uint32_t __cdecl JoinFar(uint32_t x, uint32_t y) { return ticks - x * y; }
uint32_t __cdecl OneFar(uint32_t x) { return ticks + x; }
uint32_t __stdcall NotifyFar() { return ticks; }
uint32_t __stdcall NumFar(uint32_t x) { return ticks * x; }
uint32_t __stdcall SumFar(uint32_t x, uint32_t y) { return ticks * x + y; }
typedef uint32_t (__cdecl *Join)(uint32_t, uint32_t);
typedef uint32_t (__cdecl *One)(uint32_t);
typedef uint32_t (__stdcall *Num)(uint32_t);
typedef uint32_t (__stdcall *Sum)(uint32_t, uint32_t);
extern "C" { extern void* _imp__ImpJoin; void* _imp__ImpJoin = 0; extern void* _imp__ImpMany; void* _imp__ImpMany = 0; }
extern "C" __declspec(dllimport) uint32_t __cdecl ImpJoin(uint32_t, uint32_t);
extern "C" __declspec(dllimport) uint32_t __cdecl ImpMany(uint32_t, uint32_t);
Join LateJoin, LateKnown, LateNext;
One LateLeft, LateRight, LateSides, LateSame;
Num LateNum, LateMixed, LateAfter, LateTwice, LateSmall, LateKeep, LateEqual, LatePair, LateCopy, LateOther;
Sum LateSum;
uint32_t (__stdcall *LateNotify)();

void __cdecl TakeImport(uint32_t) {}
void __cdecl PassImport(uint32_t x, uint32_t z) { ticks += ImpJoin(x, 5); if (z) TakeImport(ImpJoin(x, z)); }
void __cdecl TakeMany(uint32_t) {}
void __cdecl PassMany(uint32_t x, uint32_t z) {
    ticks += ImpMany(x, 1); ticks += ImpMany(x, 2); ticks += ImpMany(z, 3); if (z) TakeMany(ImpMany(x, z));
}
void __cdecl TakeBatch(uint32_t) {}
void __cdecl PassBatch(uint32_t x, uint32_t z) {
    ticks += LateJoin(x, 1); ticks += LateJoin(x, 2); if (z) TakeBatch(LateJoin(x, z));
}
void __cdecl TakeKnown(uint32_t) {}  // the last call of these is to a function
void __cdecl PassKnown(uint32_t x, uint32_t z) {
    ticks += LateKnown(x, 1); SinkInt(x); if (z) TakeKnown(LateKnown(x, z));
}
void __cdecl TakeTurns(uint32_t) {}  // two pointers in turn
void __cdecl PassTurns(uint32_t x, uint32_t z) {
    ticks += LateLeft(x); ticks += LateRight(z); ticks += LateLeft(z); ticks += LateRight(x);
    if (z) TakeTurns(LateRight(x)); if (x) TakeTurns(LateLeft(x));
}
void __cdecl TakeSides(uint32_t) {}  // cleaned up on both sides of a branch
void __cdecl PassSides(uint32_t x, uint32_t z) {
    ticks += LateSides(x); SinkInt(z);
    if (z) { ticks += LateSides(x); SinkInt(x); } else { SinkInt(5); ticks += LateSides(z); }
    if (x) TakeSides(LateSides(z));
}

// `__stdcall` ones next to a clean-up that is for others
void __cdecl TakeAfter(uint32_t, uint32_t) {}  // behind a known function
void __cdecl PassAfter(uint32_t x, uint32_t z) { SinkInt(x); ticks += LateAfter(z); if (z) TakeAfter(LateAfter(x), z); }
void __cdecl TakeMixed(uint32_t, uint32_t) {}  // behind a pointer that leaves more
void __cdecl PassMixed(uint32_t x, uint32_t z) {
    ticks += LateNext(x, 1); ticks += LateMixed(x); if (z) TakeMixed(LateMixed(x), z);
}
void __cdecl TakeNext(uint32_t) {}
void __cdecl PassNext(uint32_t x, uint32_t z) { if (z) TakeNext(LateNext(x, z)); }
void __cdecl TakeEqual(uint32_t, uint32_t) {}  // or as much: another caller tells which of them
void __cdecl PassEqual(uint32_t x, uint32_t z) {
    ticks += LateSame(x); ticks += LateEqual(z); if (z) TakeEqual(LateEqual(x), z);
}
void __cdecl PassSame(uint32_t x) { ticks += LateSame(x); }
void __cdecl TakeWide(uint32_t) {}
void __cdecl PassWide(uint32_t x, uint32_t z) {
    SinkInt(x); SinkInt(z); ticks += LateSum(x, z); if (z) TakeWide(LateSum(z, x));
}
void __cdecl TakeTwice(uint32_t, uint32_t) {}  // in a register
void __cdecl PassTwice(uint32_t x, uint32_t z) {
    Num twice = LateTwice;
    ticks += twice(x); ticks += twice(z); if (z) TakeTwice(twice(x), z); SinkInt(z);
}
void __cdecl TakePairs(uint32_t, uint32_t) {}  // in one that has it from before the first call on
void __cdecl PassPairs(uint32_t x, uint32_t z) {
    Num pair = LatePair;
    ticks += pair(z); TakePairs(pair(x), pair(x)); SinkInt(z); SinkInt(z);
}
void __cdecl TakeCopied(uint32_t, uint32_t) {}  // next to another one, and again behind the clean-up
void __cdecl PassCopied(uint32_t x, uint32_t z) {
    Num copy = LateCopy;
    TakeCopied(copy(x), LateOther(3)); ticks += copy(3);
}

// `push 5; pop esi` passes nothing, and `esi` is no register that is kept from then on
void __cdecl TakeSmall(uint32_t, uint32_t) {}
__declspec(naked) void __cdecl PassSmall(uint32_t x, uint32_t z) {
    __asm {
        push esi
        push dword ptr [esp + 12]
        push dword ptr [esp + 12]
        call dword ptr [LateSmall]
        push eax
        call TakeSmall
        push 5
        pop esi
        push 7
        call dword ptr [LateKeep]
        add esp, 8
        mov eax, esi
        pop esi
        ret
    }
}

extern "C" void __cdecl Start() {
    _imp__ImpJoin = _imp__ImpMany = (void*)JoinFar;
    LateJoin = LateKnown = LateNext = JoinFar;
    LateLeft = LateRight = LateSides = LateSame = OneFar;
    LateNum = LateMixed = LateAfter = LateTwice = LateSmall = LateKeep = LateEqual = NumFar;
    LatePair = LateCopy = LateOther = NumFar; LateSum = SumFar; LateNotify = NotifyFar;
    g_vc = new VirtChild; g_vc_active = g_vc; CallVirtSame();
    PlainChild* pc = new PlainChild; g_pc_active = pc; g_pc_other = pc;
    OuterGuarded* og = new OuterGuarded(pc, g_vc);
    og->StepPlain(); og->StepVirt(); og->StepLate(); og->StepElse(); og->StepOther(); og->StepCount();
    og->OuterGuarded::StepPlain(); og->OuterGuarded::StepVirt(); og->OuterGuarded::StepLate();
    og->OuterGuarded::StepElse(); og->OuterGuarded::StepOther(); og->OuterGuarded::StepCount();
    Hooked* h = new Hooked; h->Fire(); h->Stop(); h->Hooked::Fire(); h->Hooked::Stop();
    PassImport(1, 2); PassMany(1, 2); PassBatch(1, 2); PassKnown(1, 2); PassTurns(1, 2); PassSides(1, 2);
    PassAfter(1, 2); PassMixed(1, 2); PassNext(1, 2); PassEqual(1, 2); PassSame(3); PassWide(1, 2);
    PassTwice(1, 2); PassPairs(1, 2); PassCopied(1, 2); PassSmall(1, 2);
}
"""


def build_batches(folder: Path, is_small: bool) -> Probe:
    """With `/O2`, or with `/O1` where nothing lies on a boundary."""
    return build_twice(folder, is_small, "BATCH", BATCH_SOURCE)
