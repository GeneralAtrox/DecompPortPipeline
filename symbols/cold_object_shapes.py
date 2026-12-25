"""One more program like those of `cold_slot_shapes`, for objects that a constructor makes where they are
passed: in new room, in what an earlier call left, or partly in both.

Only the constructor writes to such a place, so its caller shows nothing but `mov ecx, esp`. Next to them
are the locals that look the same, constructors behind a pointer as imports are, and callees behind a
pointer that take a `double` off after a local or in a loop.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe
from symbols.cold_shapes import START
from symbols.cold_slot_shapes import build_twice

OBJECT_SOURCE = START + """
class NonTriv {
public:
    NonTriv();
    NonTriv(const NonTriv& from);
    uint32_t a, b, c;
};
NonTriv::NonTriv() { a = ticks; b = 2; c = 3; }
NonTriv::NonTriv(const NonTriv& from) { a = from.a; b = from.b; c = from.c + 1; }
class Handle {
public:
    Handle();
    Handle(const Handle& from);
    uint32_t a;
};
Handle::Handle() { a = ticks; }
Handle::Handle(const Handle& from) { a = from.a + 1; }
static uint32_t object_room[3];
#define A_NT (*(NonTriv*)object_room)
#define A_HANDLE (*(Handle*)object_room)
uint32_t __cdecl Idle() { return ticks; }
void __cdecl Keep(uint32_t what) { ticks ^= what; }
void __cdecl Skip3(uint32_t a, uint32_t, uint32_t) { ticks += a; }
void __cdecl TakeDefaultNonTriv(NonTriv) {}
void __cdecl PassDefaultNonTriv() { TakeDefaultNonTriv(NonTriv()); }
void __cdecl TakeHandleDefault(Handle) {}
void __cdecl PassHandleDefault() { TakeHandleDefault(Handle()); }
void __cdecl KeepLocalDefault() { NonTriv one; Idle(); }
void __cdecl KeepLocalHandle() { Handle one; Idle(); }
void __cdecl TakeHandleMid(Handle) {}
void __cdecl PassHandleMid() { ticks ^= 7; TakeHandleMid(A_HANDLE); }
void __cdecl TakeHandleMidDef(Handle) {}
void __cdecl PassHandleMidDef() { ticks ^= 7; TakeHandleMidDef(Handle()); }
void __cdecl TakeNonTrivMidDef(NonTriv) {}
void __cdecl PassNonTrivMidDef() { ticks ^= 7; TakeNonTrivMidDef(NonTriv()); }
void __cdecl TakeNonTrivStub1(NonTriv) {}
void __cdecl TakeNonTrivIg2(NonTriv) { ticks++; }
void __cdecl PassTwice() { TakeNonTrivStub1(A_NT); TakeNonTrivIg2(A_NT); }
void __cdecl TakeNonTrivReuse(NonTriv) {}
void __cdecl PassReuse(uint32_t x) { Skip3(x, 1, 2); TakeNonTrivReuse(A_NT); }
void __cdecl TakeNonTrivPartial(NonTriv) {}
void __cdecl PassPartial(uint32_t x) { Keep(x); TakeNonTrivPartial(A_NT); }
void __cdecl TakeHandleReuse(Handle) {}
void __cdecl PassHandleReuse(uint32_t x) { Keep(x); TakeHandleReuse(A_HANDLE); }
void __cdecl TakeHandleReuseDef(Handle) {}
void __cdecl PassHandleReuseDef(uint32_t x) { Keep(x); TakeHandleReuseDef(Handle()); }
void __cdecl TakeNonTrivReuseDef(NonTriv) {}
void __cdecl PassReuseDef(uint32_t x) { Skip3(x, 1, 2); TakeNonTrivReuseDef(NonTriv()); }
void __cdecl TakeNonTrivPartDef(NonTriv) {}
void __cdecl PassPartDef(uint32_t x) { Keep(x); TakeNonTrivPartDef(NonTriv()); }
void __cdecl TakeLate(NonTriv, uint32_t) {}
void __cdecl PassLate(uint32_t x) { Keep(x); TakeLate(A_NT, x); }
void __cdecl Skip4(uint32_t a, uint32_t, uint32_t, uint32_t) { ticks += a; }
void __cdecl TakeHandleOver(Handle) {}
void __cdecl PassHandleOver(uint32_t x) { Skip4(x, 1, 2, 3); TakeHandleOver(A_HANDLE); }
void __cdecl Skip4b(uint32_t, uint32_t, uint32_t, uint32_t) {}
void __cdecl TakeNonTrivOver(NonTriv) {}
void __cdecl PassNonTrivOver(uint32_t x) { Skip4b(x, 1, 2, 3); TakeNonTrivOver(A_NT); }

void __cdecl KeepIg(uint32_t) {}
void __cdecl TakeNonTrivPartStub(NonTriv) {}
void __cdecl PassPartStub(uint32_t x) { KeepIg(x); TakeNonTrivPartStub(A_NT); }
class Loose {  // its constructor sets one field only
public:
    Loose();
    Loose(const Loose& from);
    uint32_t a, b, c;
};
Loose::Loose() { a = ticks; }
Loose::Loose(const Loose& from) { a = from.a; }
void __cdecl Skip3b(uint32_t a, uint32_t, uint32_t) { ticks += a; }
void __cdecl TakeLoose(Loose) {}
void __cdecl AfterLoose(uint32_t x) { ticks -= x; }
void __cdecl PassLoose(uint32_t x) { Skip3b(x, 1, 2); TakeLoose(Loose()); AfterLoose(x); }
class Pair {
public:
    Pair();
    Pair(const Pair& from);
    uint32_t a, b;
};
Pair::Pair() { a = ticks; b = 2; }
Pair::Pair(const Pair& from) { a = from.a; b = from.b + 1; }
#define A_PAIR (*(Pair*)object_room)
void __cdecl TakePairOpen(Pair) {}
void __cdecl PassPairOpen() { TakePairOpen(Pair()); }
void __cdecl TakePairMid(Pair) {}
void __cdecl PassPairMid() { ticks ^= 7; TakePairMid(Pair()); }
void __cdecl TakePairCopy(Pair) {}
void __cdecl PassPairCopy() { ticks ^= 7; TakePairCopy(A_PAIR); }
void __cdecl TakeTwoObj(Handle, NonTriv) {}
void __cdecl PassTwoObj(uint32_t x) { Skip4(x, 1, 2, 3); TakeTwoObj(Handle(), NonTriv()); }
uint32_t __cdecl NumK(uint32_t a) { return ticks + a; }
void __cdecl One(uint32_t a) { ticks += a; }
void __cdecl Two(uint32_t a) { ticks -= a; }
void __cdecl TakeAfterTwo(Handle) {}
void __cdecl PassAfterTwo(uint32_t a) { One(a); Two(a); TakeAfterTwo(Handle()); }
void __cdecl WideTake(double) {}
void __cdecl TakeThenWide(NonTriv) {}
void __cdecl PassThenWide(uint32_t x) { Skip3(x, 1, 2); TakeThenWide(A_NT); WideTake(blended * 3.0); }
void __cdecl TakeBranch(NonTriv) {}
void __cdecl PassBranch(uint32_t x) { Skip3(x, 1, 2); TakeBranch(A_NT); if (x) ticks++; Keep(x); }
class Mixed {  // made from what another call gives, next to a second object
public:
    Mixed(uint32_t x, uint32_t y);
    Mixed(const Mixed& from);
    uint32_t a, b, c;
};
Mixed::Mixed(uint32_t x, uint32_t y) { a = x; b = y; c = ticks; }
Mixed::Mixed(const Mixed& from) { a = from.a; b = from.b; c = from.c + 1; }
void __cdecl TakeMixed(Mixed, uint32_t) {}
void __cdecl PassMixed(uint32_t a, uint32_t z) { TakeMixed(Mixed(NumK(a), 4), z); }
void __cdecl TakeThree(Handle, uint32_t, Mixed) {}
void __cdecl PassThree(uint32_t x) { Keep(x); TakeThree(Handle(), x, Mixed(x, 4)); }
class User {  // passes itself next to a small object
public:
    User();
    void Go();
    void Then(uint32_t x);
    uint32_t a;
};
void __cdecl TakeUser(Handle, User*) {}
User::User() { a = ticks; }
void User::Go() { TakeUser(Handle(), this); }
void User::Then(uint32_t x) { Keep(x); TakeUser(Handle(), this); }
class Base { public: Base(); uint32_t a, b; };
class Derived : public Base { public: Derived(); Derived(const Derived& from); };
Base::Base() { a = ticks; b = 1; }
Derived::Derived() { ticks++; }
Derived::Derived(const Derived& from) { ticks--; }
void __cdecl TakeDerived(Derived) {}
void __cdecl PassDerived() { ticks ^= 7; TakeDerived(Derived()); }
uint32_t __stdcall CheckDouble(double) { return ticks; }
void __stdcall NotifyFar() { ticks++; }
uint32_t (__stdcall *ExtCheckDouble)(double) = CheckDouble;
void (__stdcall *ExtNotifyFar)() = NotifyFar;
double __cdecl KeepWideThenDoubleFar(uint32_t a, uint32_t b) {
    double one = blended * 2.0;
    ExtNotifyFar();
    ticks += a * b;
    ExtCheckDouble(blended * 3.0);
    return one;
}
uint32_t __cdecl PassZeroDoubleFarLoop(uint32_t a, uint32_t b) {
    while (ExtCheckDouble(0.0)) ticks += a;
    return b;
}
uint32_t __cdecl PassDoubleFarLoop(uint32_t a, uint32_t b) {
    while (ExtCheckDouble(blended * 3.0)) ticks += a;
    return b;
}
uint32_t __cdecl PassZeroDoubleFarTwice(uint32_t a, uint32_t b) {
    if (ExtCheckDouble(0.0)) { ExtCheckDouble(0.0); return a; }
    return b;
}
// Constructors behind a pointer, as those of a DLL are: nothing is known of them.
#define NAKED __declspec(naked) void __cdecl
NAKED FarCtor() { __asm { mov eax, ecx } __asm { mov dword ptr [ecx], 1 } __asm { ret } }
NAKED FarCopy() { __asm { mov eax, ecx } __asm { mov dword ptr [ecx], 1 } __asm { ret 4 } }
void (__cdecl *ExtCtor)() = FarCtor;
void (__cdecl *ExtCopy)() = FarCopy;
#define MAKE __asm { mov ecx, esp } __asm { call ExtCtor }
#define MAKE_COPY __asm { mov ecx, esp } __asm { push offset ticks } __asm { call ExtCopy }
void __cdecl TakeFar(uint32_t, uint32_t, uint32_t) {}
NAKED PassFar() { __asm { sub esp, 12 } MAKE __asm { call TakeFar } __asm { add esp, 12 } __asm { ret } }
void __cdecl TakeFarSmall(uint32_t) {}
NAKED PassFarSmall() { __asm { push ecx } MAKE __asm { call TakeFarSmall } __asm { pop ecx } __asm { ret } }
void __cdecl TakeFarMid(uint32_t) {}
NAKED PassFarMid() {
    __asm { inc ticks } __asm { push ecx } MAKE_COPY __asm { call TakeFarMid } __asm { pop ecx } __asm { ret }
}
void __cdecl TakeFarReuse(uint32_t, uint32_t, uint32_t) {}
NAKED PassFarReuse(uint32_t) {
    __asm { push 2 } __asm { push 1 } __asm { push dword ptr [esp + 12] } __asm { call Skip3 }
    MAKE __asm { call TakeFarReuse } __asm { add esp, 12 } __asm { ret }
}
void __cdecl TakeFarPartial(uint32_t, uint32_t, uint32_t) {}
NAKED PassFarPartial(uint32_t) {
    __asm { push dword ptr [esp + 4] } __asm { call KeepIg } __asm { push ecx } __asm { push ecx }
    MAKE_COPY __asm { call TakeFarPartial } __asm { add esp, 12 } __asm { ret }
}
void __cdecl Skip4c(uint32_t, uint32_t, uint32_t, uint32_t) {}
void __cdecl TakeFarOver(uint32_t, uint32_t, uint32_t) {}
NAKED PassFarOver(uint32_t) {
    __asm { push 3 } __asm { push 2 } __asm { push 1 } __asm { push dword ptr [esp + 16] } __asm { call Skip4c }
    __asm { pop ecx } MAKE __asm { call TakeFarOver } __asm { add esp, 12 } __asm { ret }
}

User* user;
extern "C" void __cdecl Start() {
    PassDefaultNonTriv(); PassHandleDefault(); KeepLocalDefault(); KeepLocalHandle();
    PassHandleMid(); PassHandleMidDef(); PassNonTrivMidDef();
    PassTwice(); PassReuse(1); PassPartial(1); PassHandleReuse(1);
    PassHandleReuseDef(1); PassReuseDef(1); PassPartDef(1); PassLate(1);
    PassHandleOver(1); PassNonTrivOver(1); PassPartStub(1); PassLoose(1);
    PassPairOpen(); PassPairMid(); PassPairCopy(); PassTwoObj(1);
    PassAfterTwo(1); PassThenWide(1); PassBranch(1); PassMixed(1, 2); PassThree(1); PassDerived();
    PassFar(); PassFarSmall(); PassFarMid(); PassFarReuse(1); PassFarPartial(1); PassFarOver(1);
    blended += (float)KeepWideThenDoubleFar(1, 2);
    ticks += PassZeroDoubleFarLoop(1, 2) + PassDoubleFarLoop(1, 2) + PassZeroDoubleFarTwice(1, 2);
    user = new User;
    user->Go();
    user->Then(1);
}
"""


# Objects whose place waits in a register for a call that gives the constructor its argument, objects that
# a callee returns where they are passed, and callees behind a pointer with other calls between them.
HELD_SOURCE = START + """
uint32_t __stdcall CheckDouble(double) { return ticks; }
void __stdcall NotifyFar() { ticks++; }
void __stdcall PairFar(uint32_t a, uint32_t b) { ticks += a * b; }
void __cdecl CountFar(uint32_t a, uint32_t b) { ticks += a * b; }
uint32_t __stdcall NumFar(uint32_t a) { return ticks * a; }
uint32_t (__stdcall *ExtCheckDouble)(double) = CheckDouble;
void (__stdcall *ExtNotifyFar)() = NotifyFar;
void (__stdcall *ExtPairFar)(uint32_t, uint32_t) = PairFar;
void (__cdecl *ExtCountFar)(uint32_t, uint32_t) = CountFar;
uint32_t (__stdcall *ExtNumFar)(uint32_t) = NumFar;
void __cdecl Keep(uint32_t a) { ticks ^= a; }
void __cdecl Skip2(uint32_t a, uint32_t b) { ticks += a ^ b; }
void __cdecl Skip3(uint32_t a, uint32_t, uint32_t) { ticks += a; }
void __stdcall Std2(uint32_t a, uint32_t b) { ticks += a ^ b; }
void __cdecl Sink(float what) { blended += what; }
uint32_t __cdecl NumK(uint32_t a) { return ticks + a; }
void __cdecl Fill(uint32_t* to) { *to = ticks; }
class Meter8 {
public:
    Meter8();
    virtual void Virt1();
    virtual void Virt2();
    void Send();
    uint32_t a;
    float gain;
};
Meter8::Meter8() { a = ticks; }
void Meter8::Virt1() { ticks += a; }
void Meter8::Virt2() { ticks ^= a; }
#define ZERO ExtCheckDouble(0.0)
void __cdecl FarRelay(Meter8* m, float extra) { ZERO; Skip2(m->a, 2); ExtNotifyFar(); Sink(extra); }
void Meter8::Send() { FarRelay(this, gain); }
#define FAR(name, body) uint32_t __cdecl name(uint32_t a, uint32_t b) { body return a + b; }
FAR(FarKnown, ZERO; Skip2(1, 2); ExtNotifyFar();)
FAR(FarOne, ZERO; Keep(1); ExtNotifyFar(); Skip2(1, 2); ExtNotifyFar();)
FAR(FarTakes, ZERO; Std2(1, 2); ExtNotifyFar();)
FAR(FarCleaned, ZERO; ExtCountFar(1, 2); ExtNotifyFar();)
FAR(FarLast, ZERO; ExtCountFar(1, 2);)
FAR(FarBetween, ZERO; Keep(a); ExtPairFar(1, 2); Keep(b); ExtNotifyFar();)
FAR(FarPair, ZERO; ExtPairFar(1, 2); ExtNotifyFar();)
FAR(FarTwice, ZERO; Skip2(1, 2); ZERO;)
#define LOCAL(name, body) double __cdecl name(uint32_t a, uint32_t b) { \\
    double one = blended * 2.0; ExtNotifyFar(); body return one; }
LOCAL(LocalKnown, Skip2(a, b); ExtCheckDouble(blended * 3.0);)
LOCAL(LocalMany, Skip2(a, b); ExtPairFar(1, 2); Keep(3); ExtNotifyFar();)
LOCAL(LocalPairs, ExtPairFar(1, a); ExtPairFar(1, b);)
LOCAL(LocalCleaned, ExtCountFar(1, a); ExtPairFar(1, b);)
LOCAL(LocalLast, ExtCountFar(a, b);)

class Mixed {
public:
    Mixed(uint32_t x, uint32_t y);
    Mixed(const Mixed& from);
    uint32_t a, b, c;
};
Mixed::Mixed(uint32_t x, uint32_t y) { a = x; b = y; c = ticks; }
Mixed::Mixed(const Mixed& from) { a = from.a; b = from.b; c = from.c + 1; }
class Pair2 {
public:
    Pair2(uint32_t x, uint32_t y);
    Pair2(const Pair2& from);
    uint32_t a, b;
};
Pair2::Pair2(uint32_t x, uint32_t y) { a = x; b = y + ticks; }
Pair2::Pair2(const Pair2& from) { a = from.a; b = from.b + 1; }
#define TAKES(name, what) void __cdecl Take##name what {} void __cdecl Pass##name(uint32_t x)
TAKES(MixedPart, (Mixed)) { Keep(x); TakeMixedPart(Mixed(NumK(x), 4)); }
TAKES(MixedMid, (Mixed)) { ticks ^= 7; TakeMixedMid(Mixed(NumK(x), 4)); }
TAKES(PairOpen, (Pair2)) { TakePairOpen(Pair2(NumK(x), 4)); }
TAKES(PairMid, (Pair2)) { ticks ^= 7; TakePairMid(Pair2(NumK(x), 4)); }
TAKES(PairReuse, (Pair2)) { Keep(x); TakePairReuse(Pair2(NumK(x), 4)); }
TAKES(PairBranch, (Pair2)) { if (x) TakePairBranch(Pair2(NumK(x), 4)); Keep(x); }
TAKES(PairNums, (Pair2, uint32_t)) { TakePairNums(Pair2(NumK(x), NumK(4)), x); }
TAKES(Pairs, (Pair2, Pair2)) { ticks ^= 7; TakePairs(Pair2(NumK(x), 1), Pair2(NumK(x), 4)); }
TAKES(PairFarOpen, (Pair2)) { TakePairFarOpen(Pair2(ExtNumFar(x), 4)); }
TAKES(PairFarMid, (Pair2)) { ticks ^= 7; TakePairFarMid(Pair2(ExtNumFar(x), 4)); }

class NonTriv { public: NonTriv(); NonTriv(const NonTriv& from); uint32_t a, b, c; };
NonTriv::NonTriv() { a = ticks; b = 2; c = 3; }
NonTriv::NonTriv(const NonTriv& from) { a = from.a; b = from.b; c = from.c + 1; }
class Handle { public: Handle(); Handle(const Handle& from); uint32_t a; };
Handle::Handle() { a = ticks; }
Handle::Handle(const Handle& from) { a = from.a + 1; }
NonTriv __cdecl MakeNT() { return NonTriv(); }
Handle __cdecl MakeHandle() { return Handle(); }
Pair2 __cdecl MakePair(uint32_t a) { return Pair2(a, 3); }
void __cdecl UseNT(const NonTriv& one) { ticks += one.a; }
TAKES(Made, (NonTriv)) { TakeMade(MakeNT()); }
TAKES(MadeSmall, (Handle)) { TakeMadeSmall(MakeHandle()); }
TAKES(MadeMid, (NonTriv)) { ticks ^= 7; TakeMadeMid(MakeNT()); }
TAKES(MadeSmallMid, (Handle)) { ticks ^= 7; TakeMadeSmallMid(MakeHandle()); }
TAKES(MadeOver, (NonTriv)) { Skip3(x, 1, 2); TakeMadeOver(MakeNT()); }
TAKES(MadePart, (NonTriv)) { Keep(x); TakeMadePart(MakeNT()); }
TAKES(MadeSmallOver, (Handle)) { Keep(x); TakeMadeSmallOver(MakeHandle()); }
TAKES(TwoMade, (Handle, NonTriv)) { ticks ^= 7; TakeTwoMade(MakeHandle(), MakeNT()); }
TAKES(MadePair, (Pair2, uint32_t)) { TakeMadePair(MakePair(x), x); }
TAKES(MadePairMid, (Pair2)) { ticks ^= 7; TakeMadePairMid(MakePair(x)); }
TAKES(HeldMade, (Pair2, Handle)) { ticks ^= 7; TakeHeldMade(Pair2(NumK(x), 1), MakeHandle()); }
TAKES(MadeFloat, (Handle, float)) { ticks ^= x; TakeMadeFloat(MakeHandle(), blended * 2.0f); }
void __cdecl LocalMade() { UseNT(MakeNT()); }
void __cdecl LocalMadeTwice() { NonTriv one = MakeNT(); Keep(1); UseNT(one); }
void __cdecl LocalHandle() { Handle one = MakeHandle(); Keep(one.a); }
void __cdecl LocalFilled() { uint32_t one; Fill(&one); Keep(one); }
void __cdecl LocalsFilled(uint32_t a) { uint32_t one, two; Fill(&one); Fill(&two); Keep(one + two + a); }

class Tiny {  // passes the address of its last byte on, and is no larger for that
public:
    Tiny();
    Tiny(const Tiny& from);
    uint8_t a, b, c, d;
};
void __cdecl Poke(uint8_t* to) { *to = (uint8_t)ticks; }
Tiny::Tiny() { a = b = c = 1; Poke(&d); }
Tiny::Tiny(const Tiny& from) { a = b = c = 2; Poke(&d); }
class User { public: User(); void Tin(); void Hand(); uint32_t a; };
void __cdecl TakeTin(Tiny, User*) {}
void __cdecl TakeHand(Handle, User*) {}
User::User() { a = ticks; }
void User::Tin() { TakeTin(Tiny(), this); }
void User::Hand() { TakeHand(MakeHandle(), this); }

Meter8* meter;
User* user;
extern "C" void __cdecl Start() {
    meter = new Meter8;
    meter->Send();
    meter->Meter8::Virt1();
    meter->Meter8::Virt2();
    ticks += FarKnown(1, 2) + FarOne(1, 2) + FarTakes(1, 2) + FarCleaned(1, 2) + FarLast(1, 2);
    ticks += FarBetween(1, 2) + FarPair(1, 2) + FarTwice(1, 2);
    blended += (float)(LocalKnown(1, 2) + LocalMany(1, 2) + LocalPairs(1, 2) + LocalCleaned(1, 2));
    blended += (float)LocalLast(1, 2);
    PassMixedPart(1); PassMixedMid(1); PassPairOpen(1); PassPairMid(1); PassPairReuse(1); PassPairBranch(1);
    PassPairNums(1); PassPairs(1); PassPairFarOpen(1); PassPairFarMid(1);
    PassMade(1); PassMadeSmall(1); PassMadeMid(1); PassMadeSmallMid(1); PassMadeOver(1); PassMadePart(1);
    PassMadeSmallOver(1); PassTwoMade(1); PassMadePair(1); PassMadePairMid(1); PassHeldMade(1); PassMadeFloat(1);
    LocalMade(); LocalMadeTwice(); LocalHandle(); LocalFilled(); LocalsFilled(1);
    user = new User;
    user->Tin();
    user->Hand();
}
"""


def build_objects_in_place(parent: Path, is_small: bool) -> Probe:
    return build_twice(parent, is_small, "OBJECTS", OBJECT_SOURCE)


def build_held_objects(parent: Path, is_small: bool) -> Probe:
    return build_twice(parent, is_small, "HELD", HELD_SOURCE)
