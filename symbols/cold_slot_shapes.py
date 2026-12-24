"""One more program like those of `cold_call_shapes`, for arguments that are not simply pushed.

Visual C++ 6 stores a `float` or `double` argument with `fstp` in a place that it made with `push ecx`
or `sub esp`, or in one that an earlier call has left on the stack. `SLOT_SOURCE` has each of these,
and close to them the locals that look the same.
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


def build_slots(parent: Path) -> Probe:
    return build_probe(parent, False, "SLOTS", source=SLOT_SOURCE)
