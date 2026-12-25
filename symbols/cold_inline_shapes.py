"""Two programs like those of `cold_shapes`, for what the optimiser makes of small functions and for a
class with several bases.

`INLINE_SOURCE` has constructors inside virtual functions, destructors that are only their base's, and
calls that share one clean-up of the stack; its classes without a use for their object stand next to
one that gets it on the stack. `FAMILY_SOURCE` has a class with two vtables.
"""
from __future__ import annotations

from pathlib import Path

from symbols.cold_fixtures import Probe, build_probe
from symbols.cold_shapes import START

INLINE_SOURCE = START + """
void __cdecl Note(uint32_t what);
class Node {
public:
    Node() { Note(1); id = 1; }  // its vtable is stored in front of a call, so the store stays
    virtual ~Node();
    virtual uint32_t Tag();
    uint32_t id;
};
Node::~Node() { ticks++; }
uint32_t Node::Tag() { return id; }

class List : public Node {
public:
    List() { more[3] = 2; }
    virtual ~List();
    virtual uint32_t Tag();
    virtual void Reset();
    uint32_t more[4];
};
List::~List() { more[3] = 0; }
uint32_t List::Tag() { return more[3]; }
void List::Reset() { new (this) List; }  // has both constructors inside

class Deep : public List {  // inherits `Reset`, and its destructor is `~List`
public:
    Deep() { tail = 9; }
    virtual uint32_t Tag();
    uint32_t tail;
};
uint32_t Deep::Tag() { return tail; }

class Widget {  // no base, and a constructor that a virtual function calls
public:
    Widget();
    virtual uint32_t Kind();
    virtual void Reset();
    uint32_t used, kind, unused[2];
};
Widget::Widget() { used = 1; kind = 2; }
uint32_t Widget::Kind() { return kind; }
void Widget::Reset() { new (this) Widget; }

class Shape {
public:
    Shape();
    virtual ~Shape() { ticks++; }
    virtual uint32_t Sides();
    uint32_t sides;
};
Shape::Shape() { sides = 1; }
uint32_t Shape::Sides() { return sides; }
class Round : public Shape {  // only its destructor shows it, and that stores the table of `Shape`
public:
    virtual ~Round();
    virtual uint32_t Sides() = 0;
    uint32_t cells[6];
    uint32_t filled;
};
Round::~Round() { cells[0] = 0; cells[5] = 0; filled = 0; }
class Disc : public Round {
public:
    Disc() { last = 5; }
    virtual ~Disc();
    virtual uint32_t Sides();
    uint32_t last;
};
Disc::~Disc() { last = 0; }
uint32_t Disc::Sides() { return last; }

class Rules5 {  // no method uses the object, and all have arguments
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

struct Item { uint32_t a, b, c; };
class Visitor {  // the same, with fields that an `Item` would fit into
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

class Disk {  // gets the object on the stack, but it is none of COM's
public:
    Disk();
    virtual uint32_t __stdcall Open(uint32_t by);
    virtual uint32_t __stdcall Close();
    virtual uint32_t __stdcall Name();
    virtual uint32_t __stdcall Push(uint32_t a, uint32_t b);
    virtual uint32_t __stdcall Flags();
    uint32_t mode, open, sum, flags;
};
Disk::Disk() { mode = 0; }
uint32_t Disk::Open(uint32_t by) { mode = by; return open; }
uint32_t Disk::Close() { open = 0; return 1; }
uint32_t Disk::Name() { return 7; }
uint32_t Disk::Push(uint32_t a, uint32_t b) { sum = a + b; return flags; }
uint32_t Disk::Flags() { return 0; }

void __cdecl Note(uint32_t what) { ticks ^= what; }
void __cdecl Keep(uint32_t what) { ticks ^= what; }
typedef void (__cdecl *KeepFloat)(float);
void __cdecl Sink(float what) { blended += what; }
void __cdecl Mix(uint32_t by, float what) { ticks += by; blended *= what; }

class Meter {  // one `add esp` cleans up behind the last call of each function
public:
    Meter();
    virtual void Show();
    virtual void Hide();
    virtual void Send();
    virtual void One();
    uint32_t a, b, c;
    float level, gain;
};
Meter::Meter() { a = ticks; b = ticks; c = ticks; }
void Meter::Show() { Keep(a); Keep(b); ((KeepFloat)Keep)(blended * 2.0f); }
void Meter::Hide() { Keep(b); Keep(a); ((KeepFloat)Keep)(blended * 3.0f); }
void Meter::Send() { Sink(level); Mix(a, gain); Note(b); }
void Meter::One() { Keep(c); }

Node* nodes[4];
static char kept[0x40];
Shape* shapes[2];
static char round[0x40];
Item item;
extern "C" void __cdecl Start() {
    nodes[0] = new (kept) Node;  // no size to be seen
    nodes[1] = new List;
    nodes[2] = new Deep;
    ticks = nodes[1]->Tag();
    delete nodes[1];
    Widget* widget = new Widget;
    widget->Reset();
    shapes[0] = new (round) Shape;
    shapes[1] = new Disc;
    delete shapes[1];
    Rules5* rules = new Rules5;
    ticks = rules->Twice(ticks);
    Visitor* visitor = new Visitor;
    ticks = visitor->First(&item);
    Disk* disk = new Disk;
    ticks = disk->Open(3);
    Meter* meter = new Meter;
    meter->Show();
    meter->Send();
}
"""

FAMILY_SOURCE = START + """
class type_info {
public:
    virtual ~type_info();
};
type_info::~type_info() { ticks++; }

class Left {
public:
    Left();
    virtual ~Left();
    uint32_t left;
};
Left::Left() { left = 1; }
Left::~Left() { left = 0; }
class Right {
public:
    Right();
    virtual ~Right();
    uint32_t right;
};
Right::Right() { right = 1; }
Right::~Right() { right = 0; }
class Both : public Left, public Right {
public:
    Both();
    virtual ~Both();
    uint32_t both;
};
Both::Both() { both = 3; }
Both::~Both() { both = 0; }

Left* left;
extern "C" void __cdecl Start() {
    left = new Both;
    delete left;
}
"""


def build_inline(parent: Path) -> Probe:
    return build_probe(parent, False, "INLINE", source=INLINE_SOURCE)


def build_family(parent: Path) -> Probe:
    return build_probe(parent, True, source=FAMILY_SOURCE)
