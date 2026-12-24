"""Two more programs with known classes, for the shapes that real games have and the first two lack.

`DEBUG_SOURCE` is built as debug builds are: not optimised, linked incrementally, with functions in
two code sections. `RELEASE_SOURCE` is optimised: destructors lose the store of their own vtable, and
one function takes floats from one caller and anything else from the others.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe, build_probe

_START = """
typedef unsigned char uint8_t;
typedef unsigned int uint32_t;

extern "C" int _fltused = 0;
uint32_t ticks;
float blended;
static char arena[0x4000];
static uint32_t arena_used;
void* __cdecl operator new(uint32_t size) {
    void* place = arena + arena_used;
    arena_used += size;
    return place;
}
inline void* __cdecl operator new(uint32_t, void* place) { return place; }
void __cdecl operator delete(void* place) { if (place) ticks++; }
"""

DEBUG_SOURCE = _START + """
class Door {
public:
    Door();
    virtual uint32_t __stdcall Open(uint32_t by);
    virtual uint32_t Knock(uint32_t times);
    uint32_t angle;
};
Door::Door() { angle = 3; }
uint32_t Door::Knock(uint32_t times) { return times + 1; }

void __cdecl Count(uint32_t by) { uint32_t twice = by * 2; ticks += twice; }
double __cdecl Half(uint32_t of) { return of * 0.5; }
void __cdecl Wide(double by) { blended = (float)by; }

#pragma code_seg(".far")
uint32_t __stdcall Door::Open(uint32_t by) { uint32_t old = angle; angle = by; return old; }
void __cdecl Away(uint32_t by) { ticks -= by; }
#pragma code_seg()

extern "C" void __cdecl Start() {
    Door* door = new Door;
    door->Open(4);
    ticks = door->Knock(5);
    Count(9);
    Wide(Half(ticks));
    Away(1);
}
"""

RELEASE_SOURCE = _START + """
struct IPart {
    virtual uint32_t __stdcall QueryInterface(uint32_t id, void** out) = 0;
    virtual uint32_t __stdcall AddRef() = 0;
    virtual uint32_t __stdcall Release() = 0;
    virtual uint32_t __stdcall Weigh(uint32_t by) = 0;
};
class Part : public IPart {
public:
    Part();
    virtual uint32_t __stdcall QueryInterface(uint32_t id, void** out);
    virtual uint32_t __stdcall AddRef();
    virtual uint32_t __stdcall Release();
    virtual uint32_t __stdcall Weigh(uint32_t by);
    uint32_t count;
};
Part::Part() { count = 1; }
uint32_t Part::QueryInterface(uint32_t id, void** out) { *out = this; count++; return id; }
uint32_t Part::AddRef() { return ++count; }
uint32_t Part::Release() { return --count; }
uint32_t Part::Weigh(uint32_t by) { return count * by; }

class Rules {  // its methods do not use the object, but they are no COM methods
public:
    Rules();
    virtual uint32_t Twice(uint32_t of);
    virtual uint32_t Sum(uint32_t a, uint32_t b);
    virtual uint32_t Most();
};
Rules::Rules() {}
uint32_t Rules::Twice(uint32_t of) { return of * 2; }
uint32_t Rules::Sum(uint32_t a, uint32_t b) { return a + b; }
uint32_t Rules::Most() { return 99; }

class Node {
public:
    Node();
    virtual ~Node() { ticks++; }
    virtual uint32_t Tag();
    uint32_t id;
};
Node::Node() { id = 1; }
uint32_t Node::Tag() { return id; }

class Sorter : public Node {  // never made itself: only its destructor shows it
public:
    virtual ~Sorter();
    virtual uint32_t Tag() = 0;
    uint32_t cells[6];
    uint32_t used;
};
Sorter::~Sorter() { cells[0] = 0; cells[5] = 0; used = 0; }

class Order : public Sorter {
public:
    Order();
    virtual ~Order();
    virtual uint32_t Tag();
    uint32_t last;
};
Order::Order() { last = 5; }
Order::~Order() { last = 0; }
uint32_t Order::Tag() { return last; }

class List : public Node {  // the store of its own table is dropped, too
public:
    List();
    virtual ~List();
    virtual uint32_t Tag();
    virtual void Reset();
    uint32_t more[4];
};
List::List() { more[3] = 2; }
List::~List() { more[3] = 0; more[1] = 0; }
uint32_t List::Tag() { return more[3]; }
void List::Reset() { new (this) List; }  // a constructor that a virtual function calls

void __cdecl Keep(uint32_t what) { ticks ^= what; }  // like `free`: it takes anything
typedef void (__cdecl *KeepFloat)(float);

class Gauge {
public:
    Gauge();
    virtual void Show();
    virtual void SetLevel(float to);
    uint32_t number;
    uint32_t serial;
    float level;
};
Gauge::Gauge() { number = ticks; serial = ticks; }
void Gauge::Show() { Keep(number); Keep(serial); }
void Gauge::SetLevel(float to) { level = to; }  // moved as an integer

static char kept[0x100];
Node* nodes[4];
extern "C" void __cdecl Start() {
    Part* part = new Part;
    IPart* face = part;
    ticks = face->Weigh(4);
    Rules* rules = new Rules;
    ticks = rules->Twice(ticks);
    nodes[0] = new (kept) Node;  // no size to be seen
    nodes[1] = new Order;
    nodes[2] = new List;
    Gauge* gauge = new Gauge;
    gauge->SetLevel(blended * 0.5f);
    gauge->Gauge::SetLevel(blended * 3.0f);
    gauge->Show();
    ((KeepFloat)Keep)(blended * 2.0f);
    delete nodes[1];
    delete nodes[2];
}
"""


def build_debug(parent: Path) -> Probe:
    return build_probe(parent, False, incremental=True, source=DEBUG_SOURCE, options=("/Od",))


def build_release(parent: Path) -> Probe:
    return build_probe(parent, False, source=RELEASE_SOURCE)
