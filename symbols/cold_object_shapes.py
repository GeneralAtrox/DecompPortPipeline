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


def build_objects_in_place(parent: Path, is_small: bool) -> Probe:
    return build_twice(parent, is_small, "OBJECTS", OBJECT_SOURCE)
