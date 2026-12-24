"""One more program like that of `cold_branch_shapes`, for objects that are checked for NULL before a method
is called, and for several callees in one block that are not known.

`if (one) one->Run()` leaves the object in `ecx` from the check on, as `if (count) Free()` does with a number.
Callees are not known behind a pointer that gets its value while the program runs, or behind a function that
only jumps to one. And how the one virtual function of a class gets its object can show at a factory with an
argument, or at a global that gets the object right before the call.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe
from symbols.cold_shapes import START
from symbols.cold_slot_shapes import build_twice

CHECK_SOURCE = START + """
class Handle { public: Handle(); Handle(const Handle& f); uint32_t a; };
Handle::Handle() { a = ticks; }
Handle::Handle(const Handle& f) { a = f.a + 1; }
class LoosePair { public: LoosePair(); LoosePair(const LoosePair& f); uint32_t a, b; };
LoosePair::LoosePair() { a = ticks; }
LoosePair::LoosePair(const LoosePair& f) { a = f.a; }
struct Box { uint32_t x, y; };
void __cdecl SinkInt(uint32_t x) { ticks ^= x; }

// Methods that need `ecx` for `this`, or for the room of a Handle: their callers tell
class CheckedParam { public: CheckedParam(); void Use(); void UseWith(uint32_t); uint32_t a, b; };
void __cdecl TakeCP(Handle, CheckedParam*) {}
CheckedParam::CheckedParam() { a = ticks; }
void CheckedParam::Use() { TakeCP(Handle(), this); }
void CheckedParam::UseWith(uint32_t) { TakeCP(Handle(), this); }
void __cdecl CallParam(CheckedParam* ptr) { if (ptr != 0) ptr->Use(); ticks++; }
void __cdecl CallParamWith(CheckedParam* ptr, uint32_t v) { if (ptr != 0) ptr->UseWith(v); ticks++; }

class CheckedMade { public: CheckedMade(); void Use(); uint32_t a, b; };
void __cdecl TakeCM(Handle, CheckedMade*) {}
CheckedMade::CheckedMade() { a = ticks; }
void CheckedMade::Use() { TakeCM(Handle(), this); }
CheckedMade* __cdecl MakeCM() { return new CheckedMade; }
CheckedMade* g_made;
void __cdecl CallMade() { if (g_made != 0) g_made->Use(); ticks++; }

class CheckedCopy { public: CheckedCopy(); void Use(); void Ignore(uint32_t); uint32_t a, b; };
void __cdecl TakeCC(Handle, CheckedCopy*) {}
CheckedCopy::CheckedCopy() { a = ticks; }
void CheckedCopy::Use() { TakeCC(Handle(), this); }
void CheckedCopy::Ignore(uint32_t v) { ticks ^= v; }
CheckedCopy* g_copy;
CheckedCopy* g_copy_last;
void __cdecl CallCopy() { g_copy_last = g_copy; if (g_copy != 0) g_copy->Use(); ticks++; }
void __cdecl CallIgnore(uint32_t* from) { uint32_t v = *from; if (g_copy != 0) g_copy->Ignore(v); ticks++; }

class InnerChild { public: InnerChild(); void Act(); float speed; uint32_t count; };
InnerChild::InnerChild() { count = 0; }
void InnerChild::Act() { speed = speed + 1.5f; count++; }
class OuterParent {
public:
    OuterParent(InnerChild* c);
    virtual void Step();
    virtual void Reset();
    InnerChild* child;
    uint32_t flags;
};
OuterParent::OuterParent(InnerChild* c) { child = c; flags = 1; }
void OuterParent::Step() { if (child != 0) child->Act(); }
void OuterParent::Reset() { flags = 0; }

// Free functions called behind the same code, with a number in `ecx`, or where there is no object
void __cdecl TakeFlag(Handle, uint32_t) {}
void __cdecl FreeFlagged() { TakeFlag(Handle(), 1); }
uint32_t g_flag;
uint32_t g_flag_last;
void __cdecl CallFlagged(uint32_t* from) { g_flag_last = *from; if (g_flag) FreeFlagged(); ticks++; }
void __stdcall FreeStd(uint32_t v) { ticks ^= v + 1; }
void __cdecl CallStd(uint32_t* from, uint32_t flag) { uint32_t v = *from; ticks = v; if (flag) FreeStd(v); ticks++; }
void __stdcall FreeNone(uint32_t v) { ticks ^= v + 2; }
void __cdecl CallNone(uint32_t* from) { uint32_t v = *from; ticks = v; if (g_copy == 0) FreeNone(v); ticks++; }

// Callees that are not known: pointers that get their value in Start, and jumps to one
uint32_t __stdcall NotifyVal() { return ticks; }
uint32_t __stdcall NumFar(uint32_t x) { return ticks * x; }
uint32_t __stdcall SumFar(uint32_t x, uint32_t y) { return ticks * x + y; }
void __stdcall NotifyFar() { ticks++; }
uint32_t __cdecl JoinFar(uint32_t x, uint32_t y) { return ticks - x * y; }
uint32_t (__stdcall *EarlyNotifyVal)() = NotifyVal;
uint32_t (__stdcall *EarlyNumFar)(uint32_t) = NumFar;
void (__stdcall *EarlyNotifyFar)() = NotifyFar;
uint32_t (__stdcall *LateNotifyVal)();
uint32_t (__stdcall *LateNumFar)(uint32_t);
uint32_t (__stdcall *LateSumFar)(uint32_t, uint32_t);
void (__stdcall *LateNotifyFar)();
uint32_t (__cdecl *LateJoinFar)(uint32_t, uint32_t);
__declspec(naked) uint32_t __stdcall JumpNum(uint32_t x) { __asm jmp dword ptr [LateNumFar] }
void __cdecl AfterJump(uint32_t x) { ticks -= x; }
__declspec(naked) uint32_t __stdcall JumpVal() { __asm jmp dword ptr [LateNotifyVal] }
void __cdecl AfterVal(uint32_t x, uint32_t y) { ticks -= x * y; }

void __cdecl TakeTwoEarly(uint32_t, uint32_t) {}
void __cdecl PassTwoEarly(uint32_t x, uint32_t z) { TakeTwoEarly(EarlyNotifyVal(), z); SinkInt(1); EarlyNumFar(x); }
void __cdecl TakeTwoLate(uint32_t, uint32_t) {}
void __cdecl PassTwoLate(uint32_t x, uint32_t z) { TakeTwoLate(LateNotifyVal(), z); SinkInt(1); LateNumFar(x); }
void __cdecl TakeTwoJump(uint32_t, uint32_t) {}
void __cdecl PassTwoJump(uint32_t x, uint32_t z) { TakeTwoJump(JumpVal(), z); SinkInt(1); JumpNum(x); }

void __cdecl TakeThreeEarly(uint32_t, uint32_t, uint32_t) {}
void __cdecl PassThreeEarly(uint32_t x, uint32_t z) {
    TakeThreeEarly(EarlyNumFar(x), EarlyNotifyVal(), z); if (x) EarlyNotifyFar();
}
void __cdecl TakeThreeLate(uint32_t, uint32_t, uint32_t) {}
void __cdecl PassThreeLate(uint32_t x, uint32_t z) {
    TakeThreeLate(LateNumFar(x), LateNotifyVal(), z); if (x) LateNotifyFar();
}
void __cdecl TakeThreeJump(uint32_t, uint32_t, uint32_t) {}
void __cdecl PassThreeJump(uint32_t x, uint32_t z) {
    TakeThreeJump(JumpNum(x), JumpVal(), z); if (x) LateNotifyFar();
}
void __cdecl TakeMixed(uint32_t, uint32_t, uint32_t, uint32_t) {}
void __cdecl PassMixed(uint32_t x, uint32_t z) {
    TakeMixed(LateSumFar(x, z), LateNumFar(z), LateNotifyVal(), x); LateNumFar(z); SinkInt(x);
}

// One that its callers clean up behind has its arguments, also where that is done later for both
void __cdecl TakeJoin(uint32_t) {}
void __cdecl PassJoin(uint32_t x, uint32_t z) { ticks += LateJoinFar(x, 5); if (z) TakeJoin(LateJoinFar(x, z)); }
void __cdecl PassJoin2(uint32_t x) { ticks += LateJoinFar(3, x); }
void __cdecl TakeAround(uint32_t, uint32_t) {}
void __cdecl PassAround(uint32_t x, uint32_t z) { TakeAround(LateSumFar(LateJoinFar(x, z), 3), z); }

// A register that is kept behind such a callee is no argument, and one that gets a small number is not back
class Reader { public: virtual void Read(void* to, uint32_t size); virtual void Skip(uint32_t by); uint32_t at; };
void Reader::Read(void* to, uint32_t size) { *(uint32_t*)to = size + at; }
void Reader::Skip(uint32_t by) { at += by; }
void __cdecl TakeCount(uint32_t, uint32_t) {}
void __cdecl PassCount(Reader* from, uint32_t kind) {
    uint32_t n, a = 1, b = 2;
    if (kind < 15) from->Read(&a, 4);
    from->Read(&n, 4);
    for (uint32_t i = 0; i < n; i++) { from->Read(&b, 4); ticks += b * i + n; }
    TakeCount(a, n);
}
// As the compiler has it with `/O1`, with the clean-up behind the branch
void __cdecl TakeBehind(uint32_t, uint32_t) {}
__declspec(naked) void __cdecl PassBehind(uint32_t x, uint32_t z) {
    __asm {
        push esi
        mov esi, dword ptr [esp + 8]
        push dword ptr [esp + 12]
        push esi
        call dword ptr [LateNumFar]
        push eax
        call TakeBehind
        test esi, esi
        je done
        add esp, 8
        push 5
        pop esi
    again:
        push esi
        call SinkInt
        pop ecx
        dec esi
        jne again
        pop esi
        ret
    done:
        add esp, 8
        push 6
        pop esi
        push esi
        call SinkInt
        pop ecx
        pop esi
        ret
    }
}
void __cdecl TakeSmall(uint32_t, uint32_t) {}
void __cdecl PassSmall(uint32_t x, uint32_t z) {
    TakeSmall(LateNumFar(x), z);
    if (z) { uint32_t i = 5; do { SinkInt(i * x); } while (--i); }
    SinkInt(z);
}

// Lone virtual functions: the object comes from a factory with an argument, or is stored right before
uint32_t __cdecl MakeArg(uint32_t x) { return ticks * x + 1; }
class SoloComArg { public: SoloComArg(uint32_t k); virtual uint32_t __stdcall Notify(uint32_t by); uint32_t a; };
SoloComArg::SoloComArg(uint32_t k) { a = k; }
void __cdecl TakeSCA(LoosePair) {}
uint32_t SoloComArg::Notify(uint32_t) { TakeSCA(LoosePair()); return 1; }
SoloComArg* __cdecl MakeSoloComArg(uint32_t kind) { return new SoloComArg(kind); }

class SoloSilentArg { public: SoloSilentArg(uint32_t k); virtual void Go(uint32_t x); uint32_t a; };
SoloSilentArg::SoloSilentArg(uint32_t k) { a = k; }
void SoloSilentArg::Go(uint32_t x) { ticks ^= x; }
SoloSilentArg* __cdecl MakeSoloSilentArg(uint32_t kind) { return new SoloSilentArg(kind); }

class SoloComKept { public: SoloComKept(); virtual uint32_t __stdcall Notify(uint32_t by); uint32_t a; };
SoloComKept::SoloComKept() { a = ticks; }
void __cdecl TakeSCK(LoosePair) {}
uint32_t SoloComKept::Notify(uint32_t) { TakeSCK(LoosePair()); return 1; }
SoloComKept* g_com_kept;

class SoloSilentKept { public: SoloSilentKept(); virtual void Go(uint32_t x); uint32_t a; };
SoloSilentKept::SoloSilentKept() { a = ticks; }
void SoloSilentKept::Go(uint32_t x) { ticks ^= x; }
SoloSilentKept* g_silent_kept;

class SoloComInline {
public:
    SoloComInline() { a = ticks; }
    virtual uint32_t __stdcall Notify(uint32_t by);
    uint32_t a;
};
void __cdecl TakeSCI(LoosePair) {}
uint32_t SoloComInline::Notify(uint32_t) { TakeSCI(LoosePair()); return 1; }

class SoloSilentLocal { public: SoloSilentLocal() { a = ticks; } virtual void Go(uint32_t x); uint32_t a; };
void SoloSilentLocal::Go(uint32_t x) { ticks ^= x; }
void __cdecl KeepLocal(SoloSilentLocal* it) { arena[1] = (uint8_t)it->a; }
void __cdecl PassLocal(uint32_t x) {
    SoloSilentLocal it; KeepLocal(&it);
    SoloSilentLocal* p = &it; p->Go(x); KeepLocal(p);
}

// What looks like one: a table with a callee that gets another object than the one that has the table
struct Ops { void (__stdcall *run)(Box*, uint32_t); };
struct Device { const Ops* ops; uint32_t state; };
void __stdcall RunBox(Box* it, uint32_t by) { it->x += by; }
extern const Ops box_ops = { RunBox };
Device* g_device;
Box* g_box;
void __cdecl OpenDevice() { Device* one = new Device; one->ops = &box_ops; one->state = 1; g_device = one; }
void __cdecl RunDevice(uint32_t by) { g_device->ops->run(g_box, by); }

extern "C" void __cdecl Start() {
    LateNotifyVal = NotifyVal; LateNumFar = NumFar; LateSumFar = SumFar;
    LateNotifyFar = NotifyFar; LateJoinFar = JoinFar;
    CheckedParam* cp = new CheckedParam; CallParam(cp); CallParamWith(cp, 3);
    g_made = MakeCM(); CallMade();
    CallNone(&ticks);
    g_copy = new CheckedCopy; CallCopy(); CallIgnore(&ticks);
    OuterParent* op = new OuterParent(new InnerChild);
    op->Step(); op->Reset(); op->OuterParent::Step(); op->OuterParent::Reset();
    g_flag = ticks & 2; CallFlagged(&ticks); CallStd(&ticks, ticks & 1);
    PassTwoEarly(1, 2); PassTwoLate(1, 2); PassTwoJump(1, 2); AfterJump(3); AfterVal(3, 4);
    PassThreeEarly(1, 2); PassThreeLate(1, 2); PassThreeJump(1, 2); PassMixed(1, 2);
    PassJoin(1, 2); PassJoin2(3); PassAround(1, 2); PassSmall(1, 2);
    PassBehind(1, 2);
    Reader* reader = new Reader; reader->Skip(2); PassCount(reader, 3);
    ticks += MakeSoloComArg(4)->Notify(5);
    MakeSoloSilentArg(4)->Go(3);
    g_com_kept = new SoloComKept; ticks += g_com_kept->Notify(MakeArg(2));
    g_silent_kept = new SoloSilentKept; g_silent_kept->Go(MakeArg(2));
    SoloComInline* inlined = new SoloComInline; ticks += inlined->Notify(MakeArg(4));
    PassLocal(7);
    g_box = new Box; OpenDevice(); RunDevice(3);
}
"""


def build_checks(folder: Path, is_small: bool) -> Probe:
    """With `/O2`, or with `/O1` where nothing lies on a boundary."""
    return build_twice(folder, is_small, "CHECK", CHECK_SOURCE)
