"""One more program like those of `cold_object_shapes`, for a `push ecx` that says little by itself.

Visual C++ 6 makes room with it for four or eight bytes: of a local, or of an object that is passed. The
same code can pass `this` on, next to a smaller object. The callers tell which it is, a `lea` too.
Between such pushes are callees behind a pointer, of which nobody knows what they take off, and what they
return is an argument next to a `double`, a `struct` or an object, for which `sub esp` makes the room.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe, build_probe
from symbols.cold_shapes import START
from symbols.cold_slot_shapes import build_twice

ENTRY_SOURCE = START + """
struct Vec { uint32_t a, b, c; };
Vec g_vec;
class Pair2 { public: Pair2(uint32_t x, uint32_t y); Pair2(const Pair2& f); uint32_t a, b; };
Pair2::Pair2(uint32_t x, uint32_t y) { a = x; b = y + ticks; }
Pair2::Pair2(const Pair2& f) { a = f.a; b = f.b + 1; }
class NonTriv { public: NonTriv(); NonTriv(const NonTriv& f); uint32_t a, b, c; };
NonTriv::NonTriv() { a = ticks; b = 2; c = 3; }
NonTriv::NonTriv(const NonTriv& f) { a = f.a; b = f.b; c = f.c + 1; }
class Handle { public: Handle(); Handle(const Handle& f); uint32_t a; };
Handle::Handle() { a = ticks; }
Handle::Handle(const Handle& f) { a = f.a + 1; }
class LoosePair { public: LoosePair(); LoosePair(const LoosePair& f); uint32_t a, b; };
LoosePair::LoosePair() { a = ticks; }
LoosePair::LoosePair(const LoosePair& f) { a = f.a; }

Pair2 __cdecl MakePair(uint32_t a) { return Pair2(a, 3); }
NonTriv __cdecl MakeNT() { return NonTriv(); }
Handle __cdecl MakeHandle() { return Handle(); }
LoosePair __cdecl MakeLoosePair() { return LoosePair(); }
uint32_t __stdcall NumFar(uint32_t a) { return ticks * a; }
uint32_t (__stdcall *ExtNumFar)(uint32_t) = NumFar;
void __stdcall NotifyFar() { ticks++; }
void (__stdcall *ExtNotifyFar)() = NotifyFar;
void __cdecl Fill(uint32_t* to) { *to = ticks; }

// What a pointer's callee returns, below an argument and above new room.
void __cdecl TakeMadeFromFarInt(Pair2, uint32_t) {}
void __cdecl PassMadeFromFarInt(uint32_t x, uint32_t y) { TakeMadeFromFarInt(MakePair(ExtNumFar(x)), y); }
void __cdecl TakeMadeFromFarFloat(Pair2, float) {}
void __cdecl PassMadeFromFarFloat(uint32_t x) {
    TakeMadeFromFarFloat(MakePair(ExtNumFar(x)), blended * 2.0f);
}
void __cdecl TakeMakeNTFarZ(NonTriv, uint32_t, uint32_t) {}
void __cdecl PassMakeNTFarZ(uint32_t x, uint32_t z) { TakeMakeNTFarZ(MakeNT(), ExtNumFar(x), z); }
void __cdecl TakeDoubleFarZ(double, uint32_t, uint32_t) {}
void __cdecl PassDoubleFarZ(uint32_t x, uint32_t z) { TakeDoubleFarZ(blended * 3.0, ExtNumFar(x), z); }
void __cdecl TakeVecFarZ(Vec, uint32_t, uint32_t) {}
void __cdecl PassVecFarZ(uint32_t x, uint32_t z) { TakeVecFarZ(g_vec, ExtNumFar(x), z); }

// Objects of eight bytes that are not seen whole.
void __cdecl TakeLoosePair(LoosePair) {}
void __cdecl FreePassLoosePair() { TakeLoosePair(LoosePair()); }
void __cdecl TakeMadeLoosePair(LoosePair) {}
void __cdecl FreePassMadeLoosePair() { TakeMadeLoosePair(MakeLoosePair()); }
#define NAKED __declspec(naked) void __cdecl
NAKED FarCtor8() { __asm { mov eax, ecx } __asm { mov dword ptr [ecx], 1 } __asm { ret } }
void (__cdecl *ExtCtor8)() = FarCtor8;
void __cdecl TakeFar8(uint32_t, uint32_t) {}
NAKED PassFar8() {
    __asm { push ecx } __asm { push ecx } __asm { mov ecx, esp } __asm { call ExtCtor8 }
    __asm { call TakeFar8 } __asm { pop ecx } __asm { pop ecx } __asm { ret }
}

// Locals that get a value behind a pointer's callee.
uint32_t __cdecl LocalHandleAfterFar() { ExtNotifyFar(); Handle one = MakeHandle(); return one.a; }
uint32_t __cdecl LocalOneFilledAfterFar() { uint32_t one; ExtNotifyFar(); Fill(&one); return one; }
uint32_t __cdecl LocalsTwoFilledAfterFar(uint32_t a) {
    uint32_t one, two; ExtNotifyFar(); Fill(&one); Fill(&two); return one + two + a;
}

struct Two { uint32_t a, b; };
void __cdecl FillPair(Two* to) { to->a = ticks; to->b = 2; }
uint32_t __cdecl LocalPairAfterFar() { Two p; ExtNotifyFar(); FillPair(&p); return p.a + p.b; }
uint32_t __cdecl LocalPairSecond() { Two p; ExtNotifyFar(); FillPair(&p); return p.b; }
uint32_t __cdecl LocalPairAfterFarArg(uint32_t x) {
    Two p; ExtNotifyFar(); FillPair(&p); return p.a * p.b + x;
}
uint32_t __cdecl LocalPairTwice(uint32_t x) {
    Two p; ExtNotifyFar(); FillPair(&p); ExtNotifyFar(); return p.b * x;
}
uint32_t __cdecl LocalPairBranch(uint32_t x) {
    Two p;
    ExtNotifyFar();
    if (x) FillPair(&p); else p.a = p.b = 0;
    return p.b * x;
}
uint32_t __cdecl LocalMadePairAfterFar(uint32_t x) { ExtNotifyFar(); Pair2 p = MakePair(x); return p.b; }
void __stdcall FillFar(uint32_t* to) { *to = ticks; }
void (__stdcall *ExtFillFar)(uint32_t*) = FillFar;
uint32_t __cdecl LocalFilledFar() { uint32_t one; ExtNotifyFar(); ExtFillFar(&one); return one; }
void __stdcall FillPairFar(Two* to) { to->a = ticks; to->b = 3; }
void (__stdcall *ExtFillPairFar)(Two*) = FillPairFar;
uint32_t __cdecl LocalPairFilledFar(uint32_t x) {
    Two p; ExtNotifyFar(); ExtFillPairFar(&p); return p.a * p.b + x;
}

// Methods that keep `this`, some of them in a slot from `push ecx`
class Meter {
public:
    Meter();
    uint32_t Run(uint32_t x);
    uint32_t Own();
    uint32_t Loc();
    uint32_t Pair(uint32_t x);
    void PassIt();
    void PassLoose();
    void PassLooseB();
    void Kept(uint32_t x);
    uint32_t Heavy(uint32_t x, uint32_t y);
    void Give();
    void Gives();
    void Alone();
    uint32_t a, b, c, d;
};
Meter::Meter() { a = ticks; b = c = d = 1; }
uint32_t Meter::Run(uint32_t x) { ExtNotifyFar(); a += x; return b; }
uint32_t Meter::Own() { uint32_t one; ExtNotifyFar(); Fill(&one); return one + a; }
uint32_t Meter::Loc() { Two p; ExtNotifyFar(); FillPair(&p); return p.b + a; }
uint32_t Meter::Pair(uint32_t x) { Two p; FillPair(&p); ExtNotifyFar(); return p.b + a * x; }
void __cdecl TakeMeter(LoosePair, Meter*) {}
void __cdecl TakeMeterB(Meter*, LoosePair) {}
void Meter::PassIt() { TakeMeter(LoosePair(), this); }
void Meter::PassLoose() { TakeLoosePair(LoosePair()); a++; }
void Meter::PassLooseB() { TakeMeterB(this, MakeLoosePair()); }
uint32_t Meter::Heavy(uint32_t x, uint32_t y) {
    uint32_t i, j, k, s = 0, one;
    for (i = 0; i < a; i++) {
        Fill(&one);
        for (j = 0; j < b; j++) for (k = 0; k < c; k++) ExtNumFar(s += x * i + y * j + k * d + one);
        a--;
    }
    return s;
}
void Meter::Kept(uint32_t x) {
    uint32_t i, j, k;
    for (i = x; i; i--) for (j = b; j; j--) for (k = c; k; k--) { ExtNumFar(i * j + k + d + x); a += i ^ j; }
}
void __cdecl TakeGiven(Handle, Meter*) {}
void Meter::Give() { TakeGiven(Handle(), this); }  // by the code of `FreePassLoosePair`
void Meter::Gives() { Give(); a++; }  // the only caller, that leaves `ecx` as it is
void __cdecl TakeAlone(Handle, Meter*) {}
void Meter::Alone() { TakeAlone(Handle(), this); }  // called once, behind `new`
NAKED ReadKept() {  // called with an object in `ecx`, that waits on the stack
    __asm { push ecx } __asm { call ExtNotifyFar } __asm { mov eax, [esp] } __asm { mov eax, [eax + 4] }
    __asm { mov ticks, eax } __asm { pop ecx } __asm { ret }
}

// Objects of three dwords, of which one is seen, or none
class LooseTri { public: LooseTri(); LooseTri(const LooseTri& f); uint32_t a, b, c; };
LooseTri::LooseTri() { a = ticks; }
LooseTri::LooseTri(const LooseTri& f) { a = f.a; }
class LastPair { public: LastPair(); LastPair(const LastPair& f); uint32_t a, b; };
LastPair::LastPair() { b = ticks; }
LastPair::LastPair(const LastPair& f) { b = f.b; }
class NoPair { public: NoPair(); NoPair(const NoPair& f); uint32_t a, b; };
NoPair::NoPair() { ticks++; }
NoPair::NoPair(const NoPair& f) { ticks--; }
NoPair __cdecl MakeNoPair() { return NoPair(); }
void __cdecl TakeTri(LooseTri) {}
void __cdecl PassTri() { TakeTri(LooseTri()); }
void __cdecl TakeLast(LastPair) {}
void __cdecl PassLast() { TakeLast(LastPair()); }
void __cdecl TakeNo(NoPair) {}
void __cdecl PassNo() { TakeNo(NoPair()); }
void __cdecl TakeMadeNo(NoPair) {}
void __cdecl PassMadeNo() { TakeMadeNo(MakeNoPair()); }
void __cdecl TakeLooseNum(LoosePair, uint32_t) {}
void __cdecl PassLooseNum(uint32_t x) { TakeLooseNum(LoosePair(), x); }
void __cdecl TakeLooseTwo(LoosePair, LoosePair) {}
void __cdecl PassLooseTwo() { TakeLooseTwo(LoosePair(), LoosePair()); }
void __cdecl TakeLooseThen(LoosePair) {}
void __cdecl PassLooseThen(uint32_t x) { TakeLooseThen(LoosePair()); Fill(&x); ticks ^= x; }
void __cdecl TakeLooseMid(LoosePair) {}
void __cdecl PassLooseMid() { ticks ^= 7; TakeLooseMid(LoosePair()); }
NAKED FarMake8() { __asm { mov eax, [esp + 4] } __asm { mov dword ptr [eax], 1 } __asm { ret } }
void (__cdecl *ExtMake8)() = FarMake8;
void __cdecl TakeFarMade8(uint32_t, uint32_t) {}
NAKED PassFarMade8() {
    __asm { push ecx } __asm { push ecx } __asm { push esp } __asm { call ExtMake8 } __asm { pop ecx }
    __asm { call TakeFarMade8 } __asm { pop ecx } __asm { pop ecx } __asm { ret }
}

// More callees behind a pointer inside arguments
void __cdecl TakeFarTwo(double, uint32_t, uint32_t) {}
void __cdecl PassFarTwo(uint32_t x, uint32_t z) { TakeFarTwo(blended * 3.0, ExtNumFar(x), ExtNumFar(z)); }
void __cdecl TakeFarDeep(double, uint32_t, double, uint32_t) {}
void __cdecl PassFarDeep(uint32_t x, uint32_t z) {
    TakeFarDeep(blended * 3.0, ExtNumFar(x), blended * 5.0, z);
}
uint32_t __cdecl NumFarC(uint32_t a) { return ticks ^ a; }
uint32_t (__cdecl *ExtNumFarC)(uint32_t) = NumFarC;
void __cdecl TakeFarC(double, uint32_t, uint32_t) {}
void __cdecl PassFarC(uint32_t x, uint32_t z) { TakeFarC(blended * 3.0, ExtNumFarC(x), z); }
void __cdecl WideOne(double) {}
void __cdecl PassFarWide(uint32_t x) { ExtNumFar(x); WideOne(blended * 3.0); }
uint32_t __stdcall NumTwo(uint32_t a, uint32_t b) { return a * b * ticks; }
uint32_t (__stdcall *ExtNumTwo)(uint32_t, uint32_t) = NumTwo;
void __cdecl WideTwo(double, uint32_t) {}
void __cdecl PassFarTwoWide(uint32_t x, uint32_t z) { WideTwo(blended * 3.0, ExtNumTwo(x, z)); }
void __cdecl WideFour(Vec, uint32_t) {}
void __cdecl PassFarVec(uint32_t x, uint32_t z) { WideFour(g_vec, ExtNumTwo(x, z)); }
uint32_t __cdecl NumK(uint32_t a) { return ticks + a; }
uint32_t __cdecl NumIg(uint32_t) { return ticks; }
void __cdecl TakeKnownZ(double, uint32_t, uint32_t) {}
void __cdecl PassKnownZ(uint32_t x, uint32_t z) { TakeKnownZ(blended * 3.0, NumK(x), z); }
void __cdecl TakeIgZ(double, uint32_t, uint32_t) {}
void __cdecl PassIgZ(uint32_t x, uint32_t z) { TakeIgZ(blended * 3.0, NumIg(x), z); }
void __cdecl TakeLooseLocal(LoosePair) {}
void __cdecl PassLooseLocal(uint32_t x) {
    uint32_t one; TakeLooseLocal(LoosePair()); Fill(&one); ticks ^= x + one;
}
void __cdecl TakeHandleLocal(Handle) {}
void __cdecl PassHandleLocal(uint32_t x) {
    uint32_t one; TakeHandleLocal(Handle()); Fill(&one); if (x) ticks ^= x + one;
}
uint32_t __cdecl MaybeSet(uint32_t x) { uint32_t one; if (x > 3) Fill(&one); ExtNotifyFar(); return one; }

// Results that are copied as a whole
struct Big { uint32_t a[9]; };
Big g_big;
Vec __cdecl MakeVec() { return g_vec; }
Big __cdecl MakeBig() { return g_big; }
struct Five { uint32_t a[5]; };
Five g_five;
Five __cdecl MakeFive() { return g_five; }
void __cdecl TakeBig(Big) {}
void __cdecl PassBig() { TakeBig(MakeBig()); }
void __cdecl TakeVec(Vec) {}
void __cdecl PassVec() { TakeVec(MakeVec()); }
void __cdecl TakeFive(Five) {}
void __cdecl PassFive() { TakeFive(MakeFive()); }
void __cdecl TakeLooseNew(LoosePair) {}
void __cdecl PassLooseNew() { TakeLooseNew(LoosePair()); }  // called behind `new`, that leaves `ecx` as it is
Meter* meter;
Meter* other;

extern "C" void __cdecl Start() {
    PassMadeFromFarInt(1, 2); PassMadeFromFarFloat(1); PassMakeNTFarZ(1, 2);
    PassDoubleFarZ(1, 2); PassVecFarZ(1, 2);
    FreePassLoosePair(); FreePassMadeLoosePair(); PassFar8();
    ticks += LocalHandleAfterFar() + LocalOneFilledAfterFar() + LocalsTwoFilledAfterFar(1);

    ticks += LocalPairAfterFar() + LocalPairSecond() + LocalPairAfterFarArg(1) + LocalPairTwice(2);
    ticks += LocalPairBranch(3);
    ticks += LocalMadePairAfterFar(1) + LocalFilledFar() + LocalPairFilledFar(1);
    meter = new Meter;
    PassLooseNew();
    ticks += meter->Run(1) + meter->Own() + meter->Loc() + meter->Pair(3) + meter->Heavy(1, 2);
    meter->PassIt(); meter->PassLoose(); meter->PassLooseB(); meter->Kept(4);
    meter->Gives();
    PassLooseNew();
    other = new Meter;
    other->Alone();
    __asm { mov ecx, meter } __asm { call ReadKept }
    PassTri(); PassLast(); PassNo(); PassMadeNo(); PassFarMade8();
    PassLooseNum(1); PassLooseTwo(); PassLooseThen(1); PassLooseMid();
    PassFarTwo(1, 2); PassFarDeep(1, 2); PassFarC(1, 2); PassFarWide(1); PassFarTwoWide(1, 2); PassFarVec(1, 2);
    PassKnownZ(1, 2); PassIgZ(1, 2); PassLooseLocal(1); PassHandleLocal(1); ticks += MaybeSet(1);
    PassBig(); PassVec(); PassFive();
}
"""

# Not optimised: a method stores `ecx` first, needed or not. The only one that is virtual has its object on
# the stack, so no use of `ecx` tells that the table is one.
COM_SOURCE = START + """
class Watcher {
public:
    Watcher();
    virtual uint32_t __stdcall Notice(uint32_t by);
    uint32_t Count(uint32_t by);
    void Reset();
    uint32_t seen, last;
};
Watcher::Watcher() { seen = 1; last = 0; }
uint32_t Watcher::Notice(uint32_t by) { last = by; return seen; }
uint32_t Watcher::Count(uint32_t by) { seen += by; return seen; }
void Watcher::Reset() { seen = 0; }
extern "C" void __cdecl Start() {
    Watcher* one = new Watcher;
    ticks = one->Notice(4) + one->Count(5);
    one->Reset();
}
"""


def build_entries(parent: Path, is_small: bool) -> Probe:
    return build_twice(parent, is_small, "ENTRIES", ENTRY_SOURCE)


def build_com_alone(parent: Path) -> Probe:
    return build_probe(parent, False, "COM_ALONE", source=COM_SOURCE, options=("/Od",))
