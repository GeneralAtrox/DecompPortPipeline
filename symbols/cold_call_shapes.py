"""Six programs like those of `cold_shapes`, for what only the places that call a function can tell.

`OBJECT_SOURCE` has classes whose methods take their object in the one way and look as if they took it
in the other, and one that has both kinds. `BATCH_SOURCE` has calls that share one clean-up of the
stack, through a pointer and to a function that ignores its argument. `LINE_SOURCE` has three classes
in a line, where the optimiser drops the store of every vtable that would show the one in the middle.
`BRANCH_SOURCE` has a second base and a member, both constructed at the same offset of an object that
`new` made. `NEST_SOURCE` has calls among the arguments of other calls, `SECOND_SOURCE` a second base
that has a base itself, with its constructor inlined in one place and called in another.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe, build_probe
from symbols.cold_shapes import START

OBJECT_SOURCE = START + """
struct Item { uint32_t kind, a, b, c; };
class Visitor {  // no method uses the object, and all use an `Item` that would fit into it
public:
    Visitor();
    virtual uint32_t First(Item* of);
    virtual uint32_t Second(Item* of);
    virtual uint32_t Third(Item* of);
    virtual uint32_t Both(Item* of);
    virtual uint32_t Triple(Item* of);
    uint32_t seen[6];
};
Visitor::Visitor() { seen[0] = 1; seen[5] = 1; }
uint32_t Visitor::First(Item* of) { return of->a; }
uint32_t Visitor::Second(Item* of) { return of->b; }
uint32_t Visitor::Third(Item* of) { return of->c; }
uint32_t Visitor::Both(Item* of) { return of->a + of->b; }
uint32_t Visitor::Triple(Item* of) { return of->c * 3; }

class Disk2 {  // gets the object on the stack, and has two fields only
public:
    Disk2();
    virtual uint32_t __stdcall Open(uint32_t by);
    virtual uint32_t __stdcall Close();
    virtual uint32_t __stdcall Name();
    virtual uint32_t __stdcall Push(uint32_t a, uint32_t b);
    virtual uint32_t __stdcall Flags();
    uint32_t mode, open;
};
Disk2::Disk2() { mode = 0; }
uint32_t Disk2::Open(uint32_t by) { mode = by; return open; }
uint32_t Disk2::Close() { open = 0; return 1; }
uint32_t Disk2::Name() { return 7; }
uint32_t Disk2::Push(uint32_t a, uint32_t b) { mode = a + b; return open; }
uint32_t Disk2::Flags() { return 0; }

class Rules5 {  // uses neither its object nor what its arguments point to
public:
    Rules5();
    virtual uint32_t Twice(uint32_t of);
    virtual uint32_t Sum(uint32_t a, uint32_t b);
    virtual uint32_t Diff(uint32_t a, uint32_t b);
    virtual uint32_t Mul(uint32_t a, uint32_t b);
    virtual uint32_t Xor(uint32_t a, uint32_t b);
};
Rules5::Rules5() {}
uint32_t Rules5::Twice(uint32_t of) { return of * 2; }
uint32_t Rules5::Sum(uint32_t a, uint32_t b) { return a + b; }
uint32_t Rules5::Diff(uint32_t a, uint32_t b) { return a - b; }
uint32_t Rules5::Mul(uint32_t a, uint32_t b) { return a * b; }
uint32_t Rules5::Xor(uint32_t a, uint32_t b) { return a ^ b; }

class Mixed {  // two methods of each kind, one of them without a use for the object
public:
    Mixed();
    virtual uint32_t __stdcall Open(uint32_t by);
    virtual uint32_t Knock(uint32_t times);
    virtual uint32_t __stdcall Shut();
    virtual uint32_t Turn(uint32_t by);
    uint32_t angle, locked;
};
Mixed::Mixed() { angle = 1; }
uint32_t Mixed::Open(uint32_t by) { angle = by; return locked; }
uint32_t Mixed::Knock(uint32_t times) { return times * 3; }
uint32_t Mixed::Shut() { locked = 0; return 1; }
uint32_t Mixed::Turn(uint32_t by) { return angle += by; }

Item item;
Visitor* visitor;
Rules5* rules;
uint32_t __cdecl RunVisitor(Visitor* v, Item* it) { return v->First(it); }
uint32_t __cdecl RunRules(Rules5* r, uint32_t by) { return r->Sum(by, 3); }
extern "C" void __cdecl Start() {
    visitor = new Visitor;
    ticks = RunVisitor(visitor, &item);
    Disk2* d = new Disk2;
    ticks = d->Open(3);
    rules = new Rules5;
    ticks = RunRules(rules, ticks);
    Mixed* mixed = new Mixed;
    ticks = mixed->Open(1);
    ticks += mixed->Knock(2);
    ticks += mixed->Shut();
    ticks += mixed->Turn(3);
}
"""

BATCH_SOURCE = START + """
void __cdecl Keep(uint32_t what) { ticks ^= what; }
void (__cdecl *ExtKeep)(uint32_t) = Keep;  // called as an import is, through a slot
void __stdcall Take(uint32_t what) { ticks += what; }
void (__stdcall *ExtTake)(uint32_t) = Take;
void __cdecl Sink(float what) { blended += what; }
void __cdecl LogStub(uint32_t) {}
void __cdecl OnlyHere(uint32_t what) { ticks += what; }

void __cdecl StubThen(uint32_t a, uint32_t b) { LogStub(a); OnlyHere(b); }
void __cdecl RelayTaken(uint32_t a, float extra) {  // the same calls, but these clean up themselves
    ExtTake(a);
    ExtTake(a + 1);
    Sink(extra);
}

class Meter2 {
public:
    Meter2();
    virtual void Send();
    virtual void Log(uint32_t with);
    virtual void Show();
    uint32_t a, b, c;
    float gain, level;
};
void __cdecl Relay(Meter2* m, float extra) {  // moves the float as an integer
    ExtKeep(m->a);
    ExtKeep(m->b);
    Sink(extra);
}
Meter2::Meter2() { a = ticks; b = ticks; c = ticks; }
void Meter2::Send() { Relay(this, gain); }
void Meter2::Log(uint32_t with) { LogStub(a); Sink(level); OnlyHere(b); }
void Meter2::Show() { Keep(a); Keep(b); Keep(c); }

Meter2* meter;
extern "C" void __cdecl Start() {
    meter = new Meter2;
    meter->Send();
    meter->Log(4);
    meter->Show();
    StubThen(1, 2);
    RelayTaken(3, 2.5f);
}
"""

LINE_SOURCE = START + """
class Node {
public:
    Node();
    virtual ~Node() { ticks++; }  // inside `~List`, which so stores no vtable but this class's
    virtual uint32_t Tag();
    uint32_t id;
};
Node::Node() { id = 1; }
uint32_t Node::Tag() { return id; }
class List : public Node {
public:
    List();
    virtual ~List();
    virtual uint32_t Tag();
    uint32_t more[4];
};
List::List() { more[3] = 2; }
List::~List() { more[3] = 0; }
uint32_t List::Tag() { return more[3]; }
class Deep : public List {  // its destructor is `~List`, and `new Deep` has its constructor inside
public:
    Deep() { tail = 9; }
    virtual uint32_t Tag();
    uint32_t tail;
};
uint32_t Deep::Tag() { return tail; }

Node* nodes[4];
extern "C" void __cdecl Start() {
    nodes[0] = new Node;
    nodes[1] = new List;
    nodes[2] = new Deep;
    ticks = nodes[1]->Tag();
    delete nodes[1];
    delete nodes[2];
}
"""

BRANCH_SOURCE = START + """
class Left {
public:
    Left();
    virtual ~Left();
    virtual uint32_t Port();
    uint32_t left;
};
Left::Left() { left = 1; }
Left::~Left() { left = 0; }
uint32_t Left::Port() { return left; }
class Right {
public:
    Right();
    virtual ~Right();
    virtual uint32_t Bow();
    uint32_t right;
};
Right::Right() { right = 1; }
Right::~Right() { right = 0; }
uint32_t Right::Bow() { return right; }
class Both : public Left, public Right {
public:
    Both() { both = 3; }
    virtual ~Both();
    virtual uint32_t Bow();
    uint32_t both;
};
Both::~Both() { both = 0; }
uint32_t Both::Bow() { return both; }
class Kept : public Right {
public:
    Kept() { kept = 1; }
    virtual uint32_t Bow();
    uint32_t kept;
};
uint32_t Kept::Bow() { return kept; }
class Holder : public Left {  // a `Kept` lies where `Both` has its second base
public:
    Holder() { more = 1; }
    virtual uint32_t Port();
    Kept held;
    uint32_t more;
};
uint32_t Holder::Port() { return more; }

Left* lefts[2];
Right* right;
extern "C" void __cdecl Start() {
    lefts[0] = new Both;
    lefts[1] = new Holder;
    right = new Right;
    ticks = right->Bow() + lefts[1]->Port();
    delete right;
    delete lefts[0];
    delete lefts[1];
}
"""

NEST_SOURCE = START + """
uint32_t __cdecl GetTick() { return ticks; }
uint32_t __cdecl Combine(uint32_t a, uint32_t b) { return a * 31 + b; }
void __cdecl LogStub(uint32_t) {}
void __cdecl Wide(double by) { blended += (float)by; }

uint32_t __cdecl Sum(uint32_t x, uint32_t y) { return Combine(GetTick(), x + y); }
uint32_t __cdecl Fixed() { return Combine(GetTick(), 16); }
void __cdecl Mix(uint32_t x, double by) { LogStub(x); Wide(by + 1.0); }  // `by` over the old `x`
extern "C" void __cdecl Start() {
#ifdef ALONE
    ticks = GetTick();
#endif
    ticks += Sum(1, 2) + Fixed();
    Mix(3, blended);
}
"""

SECOND_SOURCE = START + """
class Left {
public:
    Left();
    virtual ~Left();
    virtual uint32_t Port();
    uint32_t left;
};
Left::Left() { left = 1; }
Left::~Left() { left = 0; }
uint32_t Left::Port() { return left; }
class Right {
public:
    Right();
    virtual ~Right();
    virtual uint32_t Bow();
    uint32_t right;
};
Right::Right() { right = 1; }
Right::~Right() { right = 0; }
uint32_t Right::Bow() { return right; }
class MidRight : public Right {
public:
    MidRight() { mid = 2; }
    MidRight(uint32_t by);
    virtual ~MidRight();
    virtual uint32_t Bow();
    uint32_t mid;
};
MidRight::MidRight(uint32_t by) { mid = by; }
MidRight::~MidRight() { mid = 0; }
uint32_t MidRight::Bow() { return mid; }
class Both : public Left, public MidRight {
public:
    Both() { both = 3; }
    Both(uint32_t by) : MidRight(by) { both = by; }
    virtual ~Both();
    virtual uint32_t Bow();
    uint32_t both;
};
Both::~Both() { both = 0; }
uint32_t Both::Bow() { return both; }

class Drive {  // only what a derived class does with an inherited field tells how `Name` is called
public:
    Drive();
    virtual uint32_t __stdcall Name();
    virtual uint32_t __stdcall Size();
    uint32_t size;
};
Drive::Drive() { size = 5; }
uint32_t Drive::Name() { return 7; }
uint32_t Drive::Size() { return size; }
class Owner {
public:
    Owner();
    virtual uint32_t Ask();
    void Fill();
    Drive* drive;
};
Owner::Owner() { drive = 0; }
void Owner::Fill() { drive = new Drive; }
uint32_t Owner::Ask() { return drive != 0; }
class Heir : public Owner {
public:
    Heir();
    virtual uint32_t Ask();
    uint32_t more;
};
Heir::Heir() { more = 1; }
uint32_t Heir::Ask() { return drive->Name() + more; }

Left* lefts[2];
Right* right;
Owner* owner;
Owner* heir;
extern "C" void __cdecl Start() {
    lefts[0] = new Both;
    lefts[1] = new Both(ticks);
    right = new MidRight(4);
    ticks = right->Bow() + lefts[0]->Port();
    delete right;
    delete lefts[0];
    delete lefts[1];
    owner = new Owner;
    owner->Fill();
    heir = new Heir;
    heir->drive = owner->drive;
    ticks += heir->Ask();
}
"""


def build_objects(parent: Path) -> Probe:
    return build_probe(parent, False, "OBJECTS", source=OBJECT_SOURCE)


def build_batch(parent: Path) -> Probe:
    return build_probe(parent, False, "BATCH", source=BATCH_SOURCE)


def build_line(parent: Path) -> Probe:
    return build_probe(parent, False, "LINE", source=LINE_SOURCE)


def build_branch(parent: Path) -> Probe:
    return build_probe(parent, False, "BRANCH", source=BRANCH_SOURCE)


def build_nest(parent: Path, *defines: str) -> Probe:
    return build_probe(parent, False, "NEST", *defines, source=NEST_SOURCE)


def build_second(parent: Path) -> Probe:
    return build_probe(parent, False, "SECOND", source=SECOND_SOURCE)
