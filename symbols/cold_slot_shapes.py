"""Three more programs like those of `cold_call_shapes`, for arguments that are not simply pushed.

Visual C++ 6 stores a `float` or `double` argument with `fstp` in a place that it made with `push ecx`
or `sub esp`, or in one that an earlier call has left on the stack. `SLOT_SOURCE` has each of these,
and close to them the locals that look the same. `COPY_SOURCE` has more calls inside the arguments of
others, and a `struct` that is copied to be one, also where a function begins. `ROOM_SOURCE` has calls
that ignore several arguments inside others, objects that a constructor makes where they are passed, and
callees behind a pointer that take a `struct` off before a branch or another such call. These two are
built both for speed and for size, as the code for them differs most.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe, build_probe
from symbols.cold_shapes import START

SLOT_SOURCE = START + """
uint32_t __cdecl GetTick() { return ticks; }
float __cdecl FloatFn(uint32_t a) { return blended * (float)(int)a; }
void __cdecl OuterFloat(float by, uint32_t when) { blended += by; ticks += when; }
void __cdecl Nest(uint32_t a) { OuterFloat(FloatFn(a), GetTick()); }  // over the argument of `FloatFn`
float __cdecl FloatIgnore(uint32_t) { return blended; }
void __cdecl OuterIgnore(float, uint32_t) {}
void __cdecl NestIgnore(uint32_t a) { OuterIgnore(FloatIgnore(a), GetTick()); }
double __cdecl Half() { return blended * 0.5; }
double __cdecl Twice() { return blended * 2.0; }
void __cdecl Print(uint32_t kind, double, double) { ticks += kind; }
void __cdecl PrintBoth() { Print(7, Half(), Twice()); }  // one result waits while `Half` runs

void __cdecl Keep(uint32_t what) { ticks ^= what; }
void __cdecl Sink(float what) { blended += what; }
void __stdcall TakeFloat(float what) { blended -= what; }
void (__stdcall *ExtTakeFloat)(float) = TakeFloat;  // called as an import is, through a slot

class Meter2 {
public:
    Meter2();
    virtual void Send();
    virtual void Show();
    uint32_t a, b;
    float gain;
};
void __cdecl RelayMixed(Meter2* m, float extra) {  // moves `extra` as an integer
    Keep(m->a);
    ExtTakeFloat(blended * 2.0f);  // over the argument of `Keep`, and it takes that off
    Sink(extra);
}
Meter2::Meter2() { a = ticks; b = ticks; }
void Meter2::Send() { RelayMixed(this, gain); }
void Meter2::Show() { Keep(a); Keep(b); }

void __cdecl LogStub(uint32_t) {}
void __cdecl LogFloat(float) {}
void __cdecl MixFloat(uint32_t x) { LogStub(x); LogFloat(blended * 2.0f); }

void __cdecl WideIgnore(double) {}
void __cdecl WideAfter(double) {}
void __cdecl SendWide() { WideIgnore(blended * 3.0); }
void __cdecl MixWide(uint32_t x) { Keep(x); WideAfter(blended * 5.0); }  // half of it lies over `x`
void __cdecl Skip(uint32_t, uint32_t) {}
void __cdecl WidePair(double, double) {}
void __cdecl SkipWide(uint32_t x) { Skip(x, 2); WidePair(blended * 3.0, blended * 5.0); }  // one over both
struct Vec { float x, y, z; };
void __cdecl TakeVec(Vec by) { blended += by.x * by.y * by.z; }
void __cdecl SendVec(float by) {
    Vec one;
    one.x = by * 2.5f;
    one.y = by;
    one.z = blended;
    TakeVec(one);
}

void __cdecl SendScaled(uint32_t x) { Sink(blended * 0.5f); Keep(x); }
class Part {  // gets the object on the stack, as COM has it
public:
    Part();
    virtual uint32_t __stdcall Weigh(uint32_t by);
    virtual uint32_t __stdcall Count();
    uint32_t count;
};
Part::Part() { count = 1; }
uint32_t Part::Weigh(uint32_t by) { Sink(blended * 0.25f); return by; }
uint32_t Part::Count() { return count; }

class Scale {  // the same with an object that is used: it is kept over the calls, or is an argument
public:
    Scale();
    virtual uint32_t Weigh(uint32_t by);
    virtual uint32_t Give(uint32_t by);
    uint32_t count;
};
void __cdecl Show(Scale* one) { ticks += one->count; }
Scale::Scale() { count = 1; }
uint32_t Scale::Weigh(uint32_t by) { Sink(blended * 0.25f); return count + by; }
uint32_t Scale::Give(uint32_t by) { Show(this); return by; }

void __cdecl Fill(uint32_t* place) { *place = ticks; }
void __cdecl Fetch(double* place) { blended = (float)*place; }
void __cdecl FetchLocal() {
    double one = blended * 3.5;
    Fetch(&one);
}
float __cdecl Spill() {  // keeps a `float` over a call that takes none
    float one = blended * 3.5f;
    GetTick();
    return one + blended;
}
uint32_t __cdecl Locals(uint32_t by) {  // two stores to locals, neither is an argument
    uint32_t one[2];
    one[0] = by;
    one[1] = ticks;
    Fill(one);
    return one[0] + one[1];
}

Meter2* meter;
Part* part;
Scale* scale;
extern "C" void __cdecl Start() {
    Nest(3);
    NestIgnore(3);
    PrintBoth();
    meter = new Meter2;
    meter->Send();
    meter->Show();
    MixFloat(4);
    SendWide();
    MixWide(5);
    SkipWide(5);
    SendVec(2.0f);
    SendScaled(6);
    part = new Part;
    ticks += part->Weigh(7) + part->Count();
    scale = new Scale;
    ticks += scale->Weigh(8) + scale->Give(9);
    ticks += Locals(1);
    FetchLocal();
    blended = Spill();
}
"""

COPY_SOURCE = START + """
uint32_t __cdecl ZeroA() { return ticks; }
uint32_t __cdecl ZeroB() { return ticks + 1; }
uint32_t __cdecl ZeroC() { return ticks + 2; }
uint32_t __cdecl ZeroD() { return ticks + 3; }
float __cdecl FloatInner(uint32_t a) { return blended * (float)(int)a; }
float __cdecl FloatIgnore(uint32_t) { return blended; }
void __cdecl OuterThree(float f, uint32_t b, uint32_t c) { blended += f; ticks += b * c; }
void __cdecl OuterThreeIg(float f, uint32_t b, uint32_t) { blended += f; ticks ^= b; }
void __cdecl OuterFourIg(float, uint32_t, uint32_t, uint32_t) {}
void __cdecl NestThree(uint32_t a, uint32_t z) { OuterThree(FloatInner(a), ZeroA(), z); }
void __cdecl NestThreeIg(uint32_t a, uint32_t z) { OuterThreeIg(FloatIgnore(a), ZeroB(), z); }
void __cdecl NestFourIg(uint32_t a, uint32_t z) { OuterFourIg(FloatIgnore(a), ZeroB(), ZeroC(), z); }
uint32_t __cdecl WholeIgnore(uint32_t) { return ticks; }
void __cdecl OuterWhole(uint32_t, uint32_t, uint32_t) {}
void __cdecl NestWhole(uint32_t a, uint32_t z) { OuterWhole(WholeIgnore(a), ZeroD(), z); }
void __cdecl Before(uint32_t) {}
void __cdecl OuterTwo(float, uint32_t) {}
void __cdecl BeforeNest(uint32_t a, uint32_t z) { Before(a); OuterTwo(FloatIgnore(a), z); }  // apart

struct Tiny { uint8_t r, g, b; };
struct Vec { float x, y, z; };
struct Big { uint32_t all[8]; };
struct Huge { uint32_t all[20]; };
Tiny a_tiny;
Vec one_vec, other_vec;
Big a_big;
Huge a_huge;
void __cdecl TakeTiny(Tiny) {}
void __cdecl PassTiny() { TakeTiny(a_tiny); }
void __cdecl TakeBigPrologue(Big) {}
void __cdecl PassBigOnce() { TakeBigPrologue(a_big); }
void __cdecl TakeHuge(Huge) {}
void __cdecl PassHuge() { TakeHuge(a_huge); }
void __cdecl TakeVecStub(Vec) {}
void __cdecl TakeVecIg(Vec) { ticks++; }
void __cdecl PassVecTwice() { TakeVecStub(one_vec); TakeVecIg(other_vec); }  // in the same room
void __cdecl Skip8(uint32_t a, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t) {
    ticks += a;
}
void __cdecl TakeBigReuse(Big) {}
void __cdecl SkipThenBig(uint32_t x) { Skip8(x, 1, 2, 3, 4, 5, 6, 7); TakeBigReuse(a_big); }
void __cdecl WideIgnore(double) {}
void __cdecl SendZeroWide() { WideIgnore(0.0); }
void __stdcall TakeFar(Big) {}
void (__stdcall *ExtTakeFar)(Big) = TakeFar;  // called as an import is, through a slot
uint32_t __cdecl PassFar(uint32_t a, uint32_t b) { ExtTakeFar(a_big); return a * b; }

uint32_t __cdecl Idle() { return ticks; }  // called with nothing but locals on the stack
void __cdecl Fill(Big* place) { ticks += place->all[3]; }
uint32_t __cdecl KeepSeven() {
    volatile uint32_t one = 7;
    Idle();
    return ticks;
}
uint32_t __cdecl KeepTwo() {
    volatile uint32_t one[2];
    one[0] = 7;
    one[1] = 8;
    Idle();
    return ticks;
}
double __cdecl KeepWide() {
    double one = blended * 2.0;
    Idle();
    return one + blended;
}
void __cdecl KeepBig() {
    Big one = a_big;
    Fill(&one);
}

extern "C" void __cdecl Start() {
    NestThree(1, 2);
    NestThreeIg(3, 4);
    NestFourIg(5, 6);
    NestWhole(7, 8);
    BeforeNest(9, 10);
    PassTiny();
    PassBigOnce();
    PassHuge();
    PassVecTwice();
    SkipThenBig(5);
    SendZeroWide();
    ticks += PassFar(1, 2) + KeepSeven() + KeepTwo();
    blended += (float)KeepWide();
    KeepBig();
}
"""


ROOM_SOURCE = START + """
float __cdecl FloatFromTwoIg(uint32_t a, uint32_t) { return blended * (float)(int)a; }
float __cdecl FloatFromTwoStub(uint32_t, uint32_t) { return blended; }
double __cdecl WideFromThreeStub(uint32_t, uint32_t, uint32_t) { return blended * 5.0; }
uint32_t __cdecl WholeFromTwoStub(uint32_t, uint32_t) { return ticks; }
float __cdecl DeepStub(uint32_t, uint32_t) { return blended * 3.0f; }
float __cdecl MiddleStub(float, uint32_t) { return blended * 7.0f; }
void __cdecl OuterOneFloat(float) {}
void __cdecl OuterTwoFloat(float, uint32_t) {}
void __cdecl OuterWide(double, uint32_t) {}
void __cdecl OuterWhole(uint32_t, uint32_t) {}
void __cdecl OuterDeep(float) { ticks++; }
void __cdecl CallNested1(uint32_t a, uint32_t b) { OuterOneFloat(FloatFromTwoIg(a, b)); }
void __cdecl CallNested2(uint32_t a, uint32_t b, uint32_t z) { OuterTwoFloat(FloatFromTwoStub(a, b), z); }
void __cdecl CallWide(uint32_t a, uint32_t b, uint32_t z) { OuterWide(WideFromThreeStub(a, b, a), z); }
void __cdecl CallWhole(uint32_t a, uint32_t b, uint32_t z) { OuterWhole(WholeFromTwoStub(a, b), z); }
void __cdecl CallDeep(uint32_t a, uint32_t b, uint32_t c) { OuterDeep(MiddleStub(DeepStub(a, b), c)); }
void __cdecl BeforeA(uint32_t) {}
void __cdecl BeforeB(uint32_t, uint32_t) {}
void __cdecl AfterBoth(float) {}
void __cdecl InLine(uint32_t a) { BeforeA(a); BeforeB(a, 2); AfterBoth(blended * 2.0f); }  // none inside

class NonTriv {
public:
    NonTriv(const NonTriv& from);
    uint32_t a, b, c;
};
NonTriv::NonTriv(const NonTriv& from) { a = from.a; b = from.b; c = from.c + 1; }
class Handle {
public:
    Handle(const Handle& from);
    uint32_t a;
};
Handle::Handle(const Handle& from) { a = from.a + 1; }
static uint32_t object_room[3];
#define A_NT (*(NonTriv*)object_room)
#define A_HANDLE (*(Handle*)object_room)
void __cdecl TakeNonTrivStub(NonTriv) {}
void __cdecl TakeNonTrivIg(NonTriv) { ticks++; }
void __cdecl TakeHandle(Handle) {}
void __cdecl PassNonTrivStub() { TakeNonTrivStub(A_NT); }
void __cdecl PassNonTrivIg() { TakeNonTrivIg(A_NT); }
void __cdecl PassHandle() { TakeHandle(A_HANDLE); }  // in room that `push ecx` makes
uint32_t __cdecl Idle() { return ticks; }
void __cdecl FillNonTriv(NonTriv* one) { ticks += one->a; }
void __cdecl KeepLocalNonTriv() { NonTriv one(A_NT); Idle(); }
void __cdecl KeepLocalFill() { NonTriv one(A_NT); FillNonTriv(&one); Idle(); }

struct Big { uint32_t all[8]; };
Big a_big;
uint32_t __stdcall CheckFar(Big) { return ticks; }
uint32_t __stdcall CheckMore(uint32_t, Big) { return ticks; }
void __stdcall NotifyFar() { ticks++; }
uint32_t (__stdcall *ExtCheckFar)(Big) = CheckFar;  // called as imports are, through a slot
uint32_t (__stdcall *ExtCheckMore)(uint32_t, Big) = CheckMore;
void (__stdcall *ExtNotifyFar)() = NotifyFar;
void __cdecl Sink(float what) { blended += what; }
class Gauge2 {
public:
    Gauge2();
    virtual void Send();
    virtual void Show();
    uint32_t a;
    float gain;
};
uint32_t __cdecl PassFarBranch(Gauge2* g, float extra) {
    if (ExtCheckFar(a_big)) { Sink(extra); return g->a; }
    return 0;
}
uint32_t __cdecl PassFarTwice(uint32_t a, uint32_t b) { ExtCheckFar(a_big); ExtNotifyFar(); return a * b; }
uint32_t __cdecl PassFarMore(uint32_t a, uint32_t b) {
    if (ExtCheckMore(a, a_big)) { Idle(); return a; }
    return b;
}
uint32_t __cdecl PassFarLoop(uint32_t a, uint32_t b) {
    while (ExtCheckFar(a_big)) ticks += a;
    return b;
}
uint32_t __cdecl KeepBigFar(uint32_t a, uint32_t b) {
    volatile Big one;
    *(Big*)&one = a_big;
    ExtNotifyFar();
    if (a) { Idle(); return b; }
    return a * b + one.all[2];
}
double __cdecl KeepWideFar(uint32_t a, uint32_t b) {
    double one = blended * 2.0;
    ExtNotifyFar();
    if (a) { Idle(); return one; }
    return one + b;
}
Gauge2::Gauge2() { a = ticks; gain = blended; }
void Gauge2::Send() { PassFarBranch(this, gain); }
void Gauge2::Show() { ticks += a; }

Gauge2* gauge;
extern "C" void __cdecl Start() {
    CallNested1(1, 2);
    CallNested2(1, 2, 3);
    CallWide(1, 2, 3);
    CallWhole(1, 2, 3);
    CallDeep(1, 2, 3);
    InLine(4);
    PassNonTrivStub();
    PassNonTrivIg();
    PassHandle();
    KeepLocalNonTriv();
    KeepLocalFill();
    ticks += PassFarTwice(1, 2) + PassFarMore(1, 2) + PassFarLoop(1, 2) + KeepBigFar(1, 2);
    blended += (float)KeepWideFar(1, 2);
    gauge = new Gauge2;
    gauge->Send();
    gauge->Show();
}
"""


def build_slots(parent: Path) -> Probe:
    return build_probe(parent, False, "SLOTS", source=SLOT_SOURCE)


def build_copies(parent: Path, is_small: bool) -> Probe:
    return _build_twice(parent, is_small, "COPIES", COPY_SOURCE)


def build_rooms(parent: Path, is_small: bool) -> Probe:
    return _build_twice(parent, is_small, "ROOMS", ROOM_SOURCE)


def _build_twice(parent: Path, is_small: bool, name: str, source: str) -> Probe:
    size, options = "SMALL" if is_small else "FAST", ("/O1" if is_small else "/O2", "/Ob1")
    return build_probe(parent, False, size, name, source=source, options=options)
