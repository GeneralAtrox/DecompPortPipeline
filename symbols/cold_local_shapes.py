"""Two more programs like those of `cold_entry_shapes`, for calls and locals that are only partly seen.

Visual C++ 6 takes off the argument of an inner call and leaves the outer one's next to it, while the outer
call is cleaned up much later, or by its callee. A local that is filled on some ways only has what
`push ecx` left on the others. And a free function can be called with an object in `ecx` by chance, by the
code that calls a method.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe, build_probe
from symbols.cold_shapes import START
from symbols.cold_slot_shapes import build_twice

LOCAL_SOURCE = START + """
class Handle { public: Handle(); Handle(const Handle& f); uint32_t a; };
Handle::Handle() { a = ticks; }
Handle::Handle(const Handle& f) { a = f.a + 1; }
class LoosePair { public: LoosePair(); LoosePair(const LoosePair& f); uint32_t a, b; };
LoosePair::LoosePair() { a = ticks; }
LoosePair::LoosePair(const LoosePair& f) { a = f.a; }
struct Two { uint32_t a, b; };
void __stdcall NotifyFar() { ticks++; }
void (__stdcall *ExtNotifyFar)() = NotifyFar;
void __cdecl Fill(uint32_t* to) { *to = ticks; }
void __cdecl FillTwo(Two* to) { to->a = ticks; to->b = 2; }
void __cdecl SinkInt(uint32_t x) { ticks ^= x; }

// An inner call that is cleaned up by itself. The outer one is not, or its callee does it.
void __cdecl After(uint32_t x) { ticks += x; }
uint32_t __cdecl NumDeferred(uint32_t a) { return ticks + a; }
void __cdecl TakeKnownZDeferred(double, uint32_t, uint32_t) {}
void __cdecl PassKnownZDeferred(uint32_t x, uint32_t z) {
    TakeKnownZDeferred(blended * 3.0, NumDeferred(x), z); After(x);
}
uint32_t __cdecl NumIgDeferred(uint32_t) { return ticks; }
void __cdecl TakeIgZDeferred(double, uint32_t, uint32_t) {}
void __cdecl PassIgZDeferred(uint32_t x, uint32_t z) {
    TakeIgZDeferred(blended * 3.0, NumIgDeferred(x), z); After(x);
}
void __stdcall StdTake(double, uint32_t, uint32_t) {}
uint32_t __cdecl NumOnlyStd(uint32_t a) { return ticks ^ a; }
void __cdecl PassOnlyStd(uint32_t x, uint32_t z) { StdTake(blended * 3.0, NumOnlyStd(x), z); }
uint32_t __cdecl NumIgOnlyStd(uint32_t) { return ticks; }
void __cdecl PassIgOnlyStd(uint32_t x, uint32_t z) { StdTake(blended * 3.0, NumIgOnlyStd(x), z); }
void __stdcall StdTakeTwo(double, uint32_t, uint32_t, uint32_t) {}
uint32_t __cdecl NumWithTwo(uint32_t a) { return ticks * a; }
void __cdecl PassStdTwo(uint32_t x, uint32_t z) { StdTakeTwo(blended * 3.0, NumWithTwo(x), z, x); }
uint32_t __cdecl NumInnerA(uint32_t a) { return ticks - a; }
uint32_t __cdecl NumInnerB(uint32_t a, uint32_t b) { return ticks * a + b; }
void __cdecl TakeInnerTwo(double, uint32_t, uint32_t, uint32_t) {}
void __cdecl PassInnerTwo(uint32_t x, uint32_t z) {
    TakeInnerTwo(blended * 3.0, NumInnerA(x), NumInnerB(x, z), z); After(z);
}
uint32_t __cdecl NumBeforeTwo(uint32_t a, uint32_t b) { return ticks * a - b; }
void __cdecl TakeTail(double, uint32_t) {}
void __cdecl PassTail(uint32_t x, uint32_t z) { NumBeforeTwo(x, z); TakeTail(blended * 3.0, z); After(x); }
uint32_t __cdecl NumFarOuter(uint32_t a) { return ticks + a * 3; }
void (__stdcall *ExtStdTake)(double, uint32_t, uint32_t) = StdTake;
void __cdecl PassFarOuter(uint32_t x, uint32_t z) { ExtStdTake(blended * 3.0, NumFarOuter(x), z); }
uint32_t __stdcall StdHalf(double, uint32_t) { return ticks; }
uint32_t __cdecl NumHalf(uint32_t a) { return ticks + a * 5; }
void __cdecl TakeHalf(uint32_t, uint32_t) {}
void __cdecl PassHalf(uint32_t x, uint32_t z) { TakeHalf(StdHalf(blended * 3.0, NumHalf(x)), z); After(x); }
uint32_t (__stdcall *ExtStdHalf)(double, uint32_t) = StdHalf;
uint32_t __cdecl NumFarHalf(uint32_t a) { return ticks + a * 7; }
void __cdecl TakeFarHalf(uint32_t, uint32_t) {}
void __cdecl PassFarHalf(uint32_t x, uint32_t z) {
    TakeFarHalf(ExtStdHalf(blended * 3.0, NumFarHalf(x)), z); After(x);
}
float __cdecl FloatIg(uint32_t) { return blended; }
void __cdecl TakeFloatIg(double, uint32_t) {}
void __cdecl PassFloatIg(uint32_t x, uint32_t z) { TakeFloatIg(FloatIg(x) * 3.0, z); After(x); }

// Locals that have a value on some ways only
uint32_t __cdecl CorrelatedZero() {
    uint32_t one, flag = ticks & 1; if (flag) Fill(&one); ExtNotifyFar(); if (flag) SinkInt(one); return flag;
}
void __cdecl CorrelatedLocal(uint32_t flag) {
    uint32_t one; if (flag) Fill(&one); ExtNotifyFar(); if (flag) SinkInt(one);
}
void __cdecl CorrelatedTwo(uint32_t flag) {
    Two p; if (flag) FillTwo(&p); ExtNotifyFar(); if (flag) SinkInt(p.b);
}
void __cdecl CorrelatedSum(uint32_t flag) {
    Two p; if (flag) FillTwo(&p); ExtNotifyFar(); if (flag) SinkInt(p.a + p.b);
}
void __cdecl CorrelatedLoop(uint32_t n) {
    uint32_t one; for (uint32_t i = 0; i < n; i++) { if (i) SinkInt(one); Fill(&one); }
}
void __cdecl FillPointer(Two** to) { *to = (Two*)arena; }
void __cdecl CorrelatedPointer(uint32_t flag) {
    Two* p; if (flag) FillPointer(&p); ExtNotifyFar(); if (flag) SinkInt(p->b);
}

// An object below a local, taken off before a pointer's callee is called
void __cdecl TakeLooseLocalFar(LoosePair) {}
void __cdecl PassLooseLocalFar(uint32_t x) {
    uint32_t one; TakeLooseLocalFar(LoosePair()); Fill(&one); ExtNotifyFar(); ticks ^= x + one;
}
void __cdecl TakeLooseBranch(LoosePair) {}
void __cdecl PassLooseBranch(uint32_t x) { TakeLooseBranch(LoosePair()); if (x) ExtNotifyFar(); }

// Free functions, called with an object in `ecx` by chance
class Meter {
public:
    Meter();
    void UseLoose();
    void UseMaybe();
    void Outer();
    void Middle();
    void Inner();
    uint32_t a, b;
};
Meter* meter;
void __cdecl TakeHelperLoose(LoosePair) {}
void __cdecl FreeHelperLoose() { TakeHelperLoose(LoosePair()); }
uint32_t __cdecl FreeHelperMaybe() { uint32_t one; if (ticks > 3) Fill(&one); ExtNotifyFar(); return one; }
uint32_t __cdecl FreeMaybeAfterPtr() { uint32_t one; if (ticks > 5) Fill(&one); ExtNotifyFar(); return one; }
void __cdecl TakeLooseAfterPtr(LoosePair) {}
void __cdecl FreeLooseAfterPtr() { TakeLooseAfterPtr(LoosePair()); }
void __cdecl FirstLoose() { FreeHelperLoose(); ticks++; }  // `ecx` is as this one got it, too
void __cdecl FirstMaybe() { FreeHelperMaybe(); ticks++; }
struct Box { uint32_t x, y; };
Box* g_box;
void __cdecl CallAfterPtr(uint32_t v, uint32_t w) { g_box->x = v; g_box->y = w; FreeMaybeAfterPtr(); ticks++; }
void __cdecl CallLooseAfterPtr(uint32_t v, uint32_t w) { g_box->x = v; g_box->y = w; FreeLooseAfterPtr(); ticks++; }
Meter::Meter() { a = ticks; b = 1; }
void Meter::UseLoose() { FreeHelperLoose(); a++; }
void Meter::UseMaybe() { FreeHelperMaybe(); a++; }
void __cdecl TakeInner(Handle, Meter*) {}
void Meter::Inner() { TakeInner(Handle(), this); }
void Meter::Middle() { Inner(); }  // uses its object only to pass it on
void Meter::Outer() { Inner(); a++; }

// Methods that nobody calls but through the vtable
class SoloActor { public: SoloActor(); virtual void Act(); uint32_t a; };
void __cdecl TakeSolo(Handle, SoloActor*) {}
SoloActor::SoloActor() { a = ticks; }
void SoloActor::Act() { TakeSolo(Handle(), this); }
SoloActor* g_solo;
class SoloArg { public: SoloArg(); virtual void Go(uint32_t x); uint32_t a; };
void __cdecl TakeSoloArg(Handle, SoloArg*) {}
SoloArg::SoloArg() { a = ticks; }
void SoloArg::Go(uint32_t) { TakeSoloArg(Handle(), this); }
SoloArg* g_arg;
class Relay { public: Relay(); virtual void Pass(); virtual void Twice(); void Hidden(); uint32_t a; };
void __cdecl TakeHidden(Handle, Relay*) {}
Relay::Relay() { a = ticks; }
void Relay::Hidden() { TakeHidden(Handle(), this); }
void Relay::Pass() { Hidden(); }
void Relay::Twice() { a *= 2; }
Relay* g_relay;

extern "C" void __cdecl Start() {
    PassKnownZDeferred(1, 2); PassIgZDeferred(1, 2); PassOnlyStd(1, 2); PassIgOnlyStd(1, 2); PassStdTwo(1, 2);
    PassInnerTwo(1, 2); PassTail(1, 2); PassFarOuter(1, 2); PassHalf(1, 2); PassFarHalf(1, 2);
    PassFloatIg(1, 2);
    ticks += CorrelatedZero(); CorrelatedLocal(1); CorrelatedTwo(1); CorrelatedSum(1);
    CorrelatedLoop(4); CorrelatedPointer(1);
    PassLooseLocalFar(1); PassLooseBranch(1);
    g_box = new Box;
    CallAfterPtr(1, 2); CallLooseAfterPtr(1, 2);
    FirstLoose(); FirstMaybe();
    meter = new Meter;
    meter->UseLoose(); meter->UseMaybe(); meter->Outer(); meter->Middle();
    g_solo = new SoloActor; g_solo->Act();
    g_arg = new SoloArg; g_arg->Go(3);
    g_relay = new Relay; g_relay->Pass(); g_relay->Twice();
}
"""

# Not optimised, as `cold_entry_shapes.COM_SOURCE`: the only virtual method just calls another one.
WRAPPER_SOURCE = START + """
class Relayer {
public:
    Relayer();
    virtual uint32_t __stdcall Notice(uint32_t by);
    uint32_t Count(uint32_t by);
    void Reset();
    uint32_t seen;
};
Relayer::Relayer() { seen = 1; }
uint32_t Relayer::Notice(uint32_t by) { return Count(by); }
uint32_t Relayer::Count(uint32_t by) { seen += by; return seen; }
void Relayer::Reset() { seen = 0; }
extern "C" void __cdecl Start() {
    Relayer* one = new Relayer;
    ticks = one->Notice(4);
    one->Reset();
}
"""


def build_locals(parent: Path, is_small: bool) -> Probe:
    return build_twice(parent, is_small, "LOCALS", LOCAL_SOURCE)


def build_wrapper(parent: Path) -> Probe:
    return build_probe(parent, False, "COM_WRAPPER", source=WRAPPER_SOURCE, options=("/Od",))
