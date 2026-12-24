"""One more program like that of `cold_local_shapes`, for what a branch hides from a look ahead.

A local of four bytes gets its room with `push ecx`, and its value with a plain `mov` on some ways only. A
pointer in `ecx` can be there to be compared, before a free function is called. What a callee behind a
pointer took off shows only where the function returns, behind a branch. And how the one virtual function
of a class gets its object can show at a factory's result, or at an object in the frame.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe
from symbols.cold_shapes import START
from symbols.cold_slot_shapes import build_twice

BRANCH_SOURCE = START + """
class Handle { public: Handle(); Handle(const Handle& f); uint32_t a; };
Handle::Handle() { a = ticks; }
Handle::Handle(const Handle& f) { a = f.a + 1; }
class LoosePair { public: LoosePair(); LoosePair(const LoosePair& f); uint32_t a, b; };
LoosePair::LoosePair() { a = ticks; }
LoosePair::LoosePair(const LoosePair& f) { a = f.a; }
struct Box { uint32_t x, y; };
class Tag {};
struct PtrPair { uint32_t tag; Box* ptr; };
Box* g_box;
Box* g_box2;
Box* g_box3;
Box* g_boxes[4];
void __stdcall NotifyFar() { ticks++; }
void (__stdcall *ExtNotifyFar)() = NotifyFar;
uint32_t __stdcall NumFar(uint32_t x) { return ticks * x; }
uint32_t (__stdcall *ExtNumFar)(uint32_t) = NumFar;
uint32_t __cdecl NumFarC(uint32_t x) { return ticks - x; }
uint32_t (__cdecl *ExtNumFarC)(uint32_t) = NumFarC;
void __cdecl Fill(uint32_t* to) { *to = ticks; }
void __cdecl FillPtrPair(PtrPair* to) { to->tag = ticks; to->ptr = g_box; }
void __cdecl SinkInt(uint32_t x) { ticks ^= x; }

// Locals that a plain store fills on one way only, or whose second half is a pointer
void __cdecl CorrelatedSpilled4(uint32_t flag) {
    uint32_t one, a = ticks, b = ticks * 3, c = ticks * 5, d = ticks * 7;
    if (flag) one = ticks + a;
    ExtNotifyFar();
    SinkInt(a); SinkInt(b); SinkInt(c); SinkInt(d);
    if (flag) SinkInt(one);
    SinkInt(a + b + c + d);
}
uint32_t __cdecl SpilledPointer(uint32_t flag) {
    Box* one; uint32_t a = ticks, b = ticks * 3, c = ticks * 5, d = ticks * 7;
    if (flag) one = (Box*)(arena + a);
    ExtNotifyFar();
    SinkInt(a); SinkInt(b); SinkInt(c); SinkInt(d);
    if (flag) SinkInt(one->y);
    return a + b + c + d;
}
void __cdecl CorrelatedPtrPair(uint32_t flag) {
    PtrPair p; if (flag) FillPtrPair(&p); ExtNotifyFar(); if (flag) SinkInt(p.ptr->x);
}
uint32_t __cdecl PtrPairZero() {
    PtrPair p; uint32_t flag = ticks & 1;
    if (flag) FillPtrPair(&p); ExtNotifyFar(); if (flag) SinkInt(p.ptr->x + p.tag); return flag;
}
class Keeper {  // has such locals, and uses its object
public:
    Keeper();
    uint32_t KeepBranch(uint32_t x);
    uint32_t KeepSpilled(uint32_t flag);
    uint32_t KeepWalk();
    uint32_t KeepPair(uint32_t flag);
    uint32_t a, b;
    Keeper* next;
};
Keeper::Keeper() { a = ticks; b = 2; next = 0; }
uint32_t Keeper::KeepBranch(uint32_t x) {
    uint32_t one; if (x) Fill(&one); ExtNotifyFar(); if (x) SinkInt(one); return b;
}
uint32_t Keeper::KeepSpilled(uint32_t flag) {
    uint32_t one, p = ticks, q = ticks * 3, r = ticks * 5, s = ticks * 7;
    if (flag) one = ticks + p;
    ExtNotifyFar();
    SinkInt(p); SinkInt(q); SinkInt(r); SinkInt(s);
    if (flag) SinkInt(one);
    return a + p + q + r + s;
}
uint32_t Keeper::KeepWalk() {
    uint32_t p = ticks, q = ticks * 3, r = ticks * 5, s = ticks * 7;
    for (Keeper* k = this; k; k = k->next) { ExtNotifyFar(); SinkInt(p); SinkInt(q); SinkInt(r); SinkInt(s); }
    return p + q + r + s;
}
uint32_t Keeper::KeepPair(uint32_t flag) {
    PtrPair p; if (flag) FillPtrPair(&p); ExtNotifyFar(); if (flag) SinkInt(p.ptr->x); return a;
}
Keeper* g_keep;

// Free functions behind a comparison, and methods behind a check for NULL
#pragma optimize("s", on)  // room for eight bytes is two times `push ecx`, as in a method that passes itself
void __cdecl TakeTriggered(LoosePair) {}
void __cdecl FreeReturnTriggered() { TakeTriggered(LoosePair()); }
void __cdecl TakeEither(LoosePair) {}
void __cdecl FreeEither() { TakeEither(LoosePair()); }
void __cdecl TakeIndexed(LoosePair) {}
void __cdecl FreeIndexed(uint32_t) { TakeIndexed(LoosePair()); }
void __cdecl TakePlain(LoosePair) {}
void __cdecl FreePlain() { TakePlain(LoosePair()); }
#pragma optimize("s", off)
#pragma optimize("t", on)  // the pointers are compared in `ecx`
uint32_t __cdecl CallTriggered(uint32_t v) {
    g_box->x = v; ticks += v; if (g_box != g_box2) FreeReturnTriggered(); return v;
}
uint32_t __cdecl CallEither(uint32_t v) {
    g_box->x = v; ticks += v; if (g_box == g_box2 || g_box == g_box3) FreeEither(); return v;
}
uint32_t __cdecl CallIndexed(uint32_t v) {
    g_box->x = v; ticks += v; if (g_box != g_boxes[v]) FreeIndexed(v); return v;
}
void __cdecl CallPlain(uint32_t v) { ticks += v; if (v > 3) FreePlain(); ticks++; }
#pragma optimize("", on)
void __cdecl TakeEmpty(Handle, Tag) {}
void __cdecl FreeEmpty() { TakeEmpty(Handle(), Tag()); }  // reads the local that it has room for
void __cdecl CallEmpty(uint32_t v) { ticks += v; if (v > 3) FreeEmpty(); ticks++; }
class Checked { public: Checked(); void Use(); void UseThen(); void UseWith(uint32_t); uint32_t a, b; };
void __cdecl TakeChecked(Handle, Checked*) {}
Checked::Checked() { a = ticks; }
void Checked::Use() { TakeChecked(Handle(), this); }
void Checked::UseThen() { TakeChecked(Handle(), this); ticks++; }
void Checked::UseWith(uint32_t) { TakeChecked(Handle(), this); }
Checked* g_checked;
void __cdecl CallUse(uint32_t v) { ticks += v; if (g_checked != 0) g_checked->Use(); ticks++; }
void __cdecl CallUseThen(uint32_t v) { ticks += v; if (g_checked != 0) g_checked->UseThen(); ticks++; }
void __cdecl CallUseWith(uint32_t v) { ticks += v; if (g_checked != 0) g_checked->UseWith(v); ticks++; }

// Calls through a pointer inside the arguments of one that is cleaned up right before a branch
uint32_t __stdcall StdOuterHalf(double, uint32_t) { return ticks; }
uint32_t __stdcall StdOuterTwo(uint32_t, uint32_t) { return ticks; }
void __stdcall StdOuterBr(uint32_t, uint32_t, Handle) {}
void __cdecl CallerOfStdOuterBr(uint32_t x, uint32_t z) {
    StdOuterBr(ExtNumFar(z + 1), ExtNumFar(x), Handle()); if (x) ExtNotifyFar();
}
void __stdcall StdOuterBr4(uint32_t, LoosePair, uint32_t, uint32_t) {}
void __cdecl CallerOfStdOuterBr4(uint32_t x, uint32_t z) {
    StdOuterBr4(ExtNumFar(z + 1), LoosePair(), 3, 3); if (x) ExtNotifyFar();
}
void __cdecl TakeOuterTwo(uint32_t, uint32_t) {}
void __cdecl PassOuterTwo(uint32_t x, uint32_t z) {
    TakeOuterTwo(StdOuterTwo(ExtNumFar(x), z), z); if (x) ExtNotifyFar(); ticks++;
}
void __cdecl TakeOuterHalf(uint32_t, uint32_t) {}
void __cdecl PassOuterHalf(uint32_t x, uint32_t z) {
    TakeOuterHalf(StdOuterHalf(blended * 3.0, ExtNumFar(x)), z); if (x) ExtNotifyFar(); ticks++;
}
void __cdecl TakeFarTwice(uint32_t, uint32_t) {}
void __cdecl PassFarTwice(uint32_t x, uint32_t z) {
    TakeFarTwice(StdOuterHalf(blended, ExtNumFar(ExtNumFar(x))), z); if (x) ExtNotifyFar();
}
void __cdecl TakeThree(uint32_t, uint32_t, uint32_t) {}
void __cdecl PassThree(uint32_t x, uint32_t z) {
    TakeThree(ExtNumFar(z + 1), ExtNumFar(x), StdOuterHalf(x * 0.5, ExtNumFar(z))); g_box->x = z;
}
void __cdecl TakeLoop(uint32_t, uint32_t) {}
void __cdecl PassLoop(uint32_t x, uint32_t z) { TakeLoop(NumFarC(x), x); while (x--) ExtNotifyFar(); }
void __cdecl TakeIntLooseNoLocal(uint32_t, LoosePair) {}
void __cdecl PassIntLooseNoLocal(uint32_t x) {
    TakeIntLooseNoLocal(ExtNumFar(x), LoosePair()); if (x) ExtNotifyFar();
}
void __cdecl TakeIntLooseC(uint32_t, LoosePair) {}
void __cdecl PassIntLooseC(uint32_t x) { TakeIntLooseC(ExtNumFarC(x), LoosePair()); if (x) ExtNotifyFar(); }
void __cdecl TakeIntHandle(uint32_t, Handle) {}
void __cdecl PassIntHandle(uint32_t x) { TakeIntHandle(ExtNumFar(x), Handle()); if (x) ExtNotifyFar(); }
void __cdecl TakeTwoLoose(uint32_t, uint32_t, LoosePair) {}
void __cdecl PassTwoLoose(uint32_t x) {
    TakeTwoLoose(ExtNumFar(x), ExtNumFar(x + 1), LoosePair()); if (x) ExtNotifyFar();
}
uint32_t __cdecl LocalFar(uint32_t x) {
    uint32_t one; ExtNumFar(x); if (x) Fill(&one); ExtNotifyFar(); if (x) SinkInt(one); return x;
}
uint32_t __cdecl LocalFarC(uint32_t x) {
    uint32_t one; ExtNumFarC(x); if (x) Fill(&one); ExtNotifyFar(); if (x) SinkInt(one); return x;
}

// One virtual function. How it is called tells that it gets its object on the stack, or in `ecx`
class SoloCom2 { public: SoloCom2(); virtual uint32_t __stdcall Notify(uint32_t by); uint32_t a; };
SoloCom2::SoloCom2() { a = ticks; }
void __cdecl TakeCom2(LoosePair) {}
uint32_t SoloCom2::Notify(uint32_t) { TakeCom2(LoosePair()); return 1; }
SoloCom2* g_com2;
class SoloComMade { public: SoloComMade(); virtual uint32_t __stdcall Notify(uint32_t by); uint32_t a; };
SoloComMade::SoloComMade() { a = ticks; }
void __cdecl TakeComMade(LoosePair) {}
uint32_t SoloComMade::Notify(uint32_t) { TakeComMade(LoosePair()); return 1; }
SoloComMade* __cdecl MakeSoloCom() { return new SoloComMade; }
SoloComMade* g_made;
class SoloComLocal { public: SoloComLocal(); virtual uint32_t __stdcall Notify(uint32_t by); uint32_t a; };
SoloComLocal::SoloComLocal() { a = ticks; }
void __cdecl TakeComLocal(LoosePair) {}
uint32_t SoloComLocal::Notify(uint32_t) { TakeComLocal(LoosePair()); return a; }
uint32_t __cdecl UseComLocal(SoloComLocal* one) { return one->Notify(3); }
class SoloFactory { public: SoloFactory(); virtual void Go(uint32_t x); uint32_t a; };
void __cdecl TakeFactory(Handle, SoloFactory*) {}
SoloFactory::SoloFactory() { a = ticks; }
void SoloFactory::Go(uint32_t) { TakeFactory(Handle(), this); }
SoloFactory* __cdecl MakeSoloFactory() { return new SoloFactory; }
class SoloWrites { public: SoloWrites(); virtual void Go(uint32_t* x); uint32_t a; };
void __cdecl TakeWrites(Handle, SoloWrites*) {}
SoloWrites::SoloWrites() { a = ticks; }
void SoloWrites::Go(uint32_t* x) { *x = 4; TakeWrites(Handle(), this); }
SoloWrites* __cdecl MakeSoloWrites() { return new SoloWrites; }
class SoloSilent { public: SoloSilent(); virtual void Go(uint32_t x); uint32_t a; };
SoloSilent::SoloSilent() { a = ticks; }
void SoloSilent::Go(uint32_t x) { ticks ^= x; }
SoloSilent* g_silent;
class NearCom { public: NearCom(); virtual uint32_t __stdcall Notify(uint32_t by); uint32_t a; };
NearCom::NearCom() { a = ticks; }  // its function is called directly too, so that it is found with /O1
void __cdecl TakeNearCom(LoosePair) {}
uint32_t NearCom::Notify(uint32_t) { TakeNearCom(LoosePair()); return 1; }
NearCom* __cdecl MakeNearCom() { return new NearCom; }
class NearFactory { public: NearFactory(); virtual void Go(uint32_t x); uint32_t a; };
NearFactory::NearFactory() { a = ticks; }
void __cdecl TakeNear(Handle, NearFactory*) {}
void NearFactory::Go(uint32_t) { TakeNear(Handle(), this); }
NearFactory* __cdecl MakeNearFactory() { return new NearFactory; }
struct Runs { uint32_t (__cdecl *run)(void*); };  // no class: what it points to cleans up nothing
struct Runner { const Runs* how; uint32_t a; };
uint32_t __cdecl RunIt(void* x) { return ticks + (uint32_t)x; }
extern const Runs run_table = { RunIt };
Runner* g_runner;

extern "C" void __cdecl Start() {
    g_box = new Box; g_box2 = new Box;
    CorrelatedSpilled4(1); ticks += SpilledPointer(1); CorrelatedPtrPair(1); ticks += PtrPairZero();
    g_keep = new Keeper;
    ticks += g_keep->KeepBranch(1) + g_keep->KeepSpilled(1) + g_keep->KeepWalk() + g_keep->KeepPair(1);
    ticks += CallTriggered(1); ticks += CallEither(1); ticks += CallIndexed(1); CallPlain(1); CallEmpty(1);
    g_checked = new Checked; CallUse(1); CallUseThen(1); CallUseWith(1);
    CallerOfStdOuterBr4(1, 2); CallerOfStdOuterBr(1, 2); PassOuterTwo(1, 2); PassOuterHalf(1, 2);
    PassFarTwice(1, 2); PassThree(1, 2); PassLoop(1, 2);
    PassIntLooseNoLocal(1); PassIntLooseC(1); PassIntHandle(1); PassTwoLoose(1);
    ticks += LocalFar(1); ticks += LocalFarC(1);
    g_com2 = new SoloCom2; ticks += g_com2->Notify(4);
    ticks += MakeSoloCom()->Notify(4); g_made = MakeSoloCom(); SinkInt(1); ticks += g_made->Notify(5);
    SoloComLocal local; ticks += UseComLocal(&local);
    MakeSoloFactory()->Go(3); uint32_t got; MakeSoloWrites()->Go(&got); ticks += got;
    g_silent = new SoloSilent; g_silent->Go(4);
    ticks += MakeNearCom()->Notify(4) + MakeNearCom()->NearCom::Notify(5);
    MakeNearFactory()->Go(3); MakeNearFactory()->NearFactory::Go(4);
    g_runner = new Runner; g_runner->how = &run_table; ticks += g_runner->how->run(g_runner);
}
"""


def build_branches(parent: Path, is_small: bool) -> Probe:
    return build_twice(parent, is_small, "BRANCHES", BRANCH_SOURCE)
