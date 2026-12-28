"""Faults of a starter's head: a function that the headers do not declare, the prototype of another
overload, words that only stand in a class, and a body that uses names or types the head has not."""
from __future__ import annotations

import re

from matching.starter.starter import pretty_name, synthesize_starter
from matching.starter.signature import prototype_of
from symbols.plant_report import PlantReport, judge_plants

Checks = dict[str, bool]
HEADER = """\
typedef unsigned int bool32_t;
struct Town; enum Mode { CALM, WILD };
class Hut : public Base {
public:
    enum Kind { SMALL };
    struct Room { int x; };
    Hut(int a = 3);
    virtual ~Hut();
    virtual bool32_t IsOpen(int which = 0, const char* name = "x") const;
    static Town* Find(Town* town, float range = 1.0f);
    static bool GenerateRoutes(Town* town, int max_routes);
    Kind GetKind(Kind k) const;
    Room* GetRoom(Room* room);
    void Over(int count);
    void Over(float amount);
    void Over(const Town& near_town, int count);
    void Same(FirstUnknown a);
    void Same(SecondUnknown b);
    void Call(void (*callback)(int), int (&row)[4], int list[3]);
    void Hide(Town*, int);
    int operator[](int i) const;
    Mode SetMode(Mode m, Room by);
    Room MakeRoom(Mode m, int param_2);
    void Scale(double by, int times);
    void Put(Room first, Room second, int last);
    void Print(const char* format, ...);
};
extern "C" int c_function(int a, char* text);
extern int Free(Town* t, int n = 4);
""".splitlines()

# what the headers make of a symbol
_DECLARED = {
    "a default value of a constructor": ("??0Hut@@QAE@H@Z", "Hut::Hut(int a)"),
    "a virtual destructor": ("??1Hut@@UAE@XZ", "Hut::~Hut()"),
    "virtual, const, two default values": (
        "?IsOpen@Hut@@UBEIHPBD@Z", "bool32_t Hut::IsOpen(int which, const char* name) const",
    ),
    "static": ("?Find@Hut@@SAPAUTown@@PAU2@M@Z", "Town* Hut::Find(Town* town, float range)"),
    "an enumeration of the class": ("?GetKind@Hut@@QBE?AW4Kind@1@W421@@Z", "Hut::Kind Hut::GetKind(Kind k) const"),
    "a structure of the class": ("?GetRoom@Hut@@QAEPAURoom@1@PAU21@@Z", "Hut::Room* Hut::GetRoom(Room* room)"),
    "the overload with an int": ("?Over@Hut@@QAEXH@Z", "void Hut::Over(int count)"),
    "the one with a float": ("?Over@Hut@@QAEXM@Z", "void Hut::Over(float amount)"),
    "the one with two": ("?Over@Hut@@QAEXABUTown@@H@Z", "void Hut::Over(const Town& near_town, int count)"),
    "the overload of a CodeWarrior name": ("Over__3HutFf", "void Hut::Over(float amount)"),
    "a const CodeWarrior name": (
        "IsOpen__3HutCFiPCc", "bool32_t Hut::IsOpen(int which, const char* name) const",
    ),
    "a pointer to a function, and arrays": (
        "?Call@Hut@@QAEXP6AXH@ZAAY03HPAH@Z", "void Hut::Call(void (*callback)(int), int (&row)[4], int list[3])",
    ),
    "an operator": ("??AHut@@QBEHH@Z", "int Hut::operator[](int i) const"),
    "any number of arguments": ("?Print@Hut@@QAAXPBDZZ", "void Hut::Print(const char* format, ...)"),
    "a function in C": ("_c_function", "int c_function(int a, char* text)"),
    "one of no class": ("?Free@@YAHPAUTown@@H@Z", "int Free(Town* t, int n)"),
}  # fmt: skip
# what the symbol alone says, where the headers have no such function
_MANGLED = {
    "an overload that they lack": ("?Over@Hut@@QAEXPAD@Z", "void Hut::Over(char*)"),
    "two overloads that may both be meant": ("?Same@Hut@@QAEXVThird@@@Z", "void Hut::Same(Third)"),
    "another class": ("?Go@Barn@@SA_NPBVHut@@@Z", "bool Barn::Go(const Hut*)"),
    "__stdcall": ("?Go@@YGHK@Z", "int __stdcall Go(unsigned long)"),
}
_NOT_KNOWN = {
    "a CodeWarrior overload that they lack": "Over__3HutFPc",
    "two CodeWarrior overloads that may both be meant": "Same__3HutF5Third",
    "an instance of a template": "?Add@?$List@H@@QAEXH@Z",
    "a name without a type": "fn_00401000",
}
_BODY_WORDS = re.compile(r"(?<![\w.>])(?:param_\d+|value\d*)\b")


def _shown(symbol: str, lines: list[str] = HEADER) -> str:
    found = prototype_of(symbol, pretty_name(symbol), lines)
    return found.head if found else ""


def _starter(symbol: str, draft: str, header: list[str] = HEADER, **options: object) -> str:
    return synthesize_starter(symbol, 0x1000, zword_code=draft, header=header, **options).source_code


def _head_plants(faults: Checks, controls: Checks) -> None:
    for name, (symbol, wanted) in _DECLARED.items():
        shown = _shown(symbol)
        controls[f"{name}: the declared head"] = shown == wanted
        inside = re.search(r"\b(?:virtual|static|extern)\b|=|;|\"", shown.replace("operator", ""))
        faults[f"{name}: words of a declaration stay"] = bool(inside)
    for name, (symbol, wanted) in _MANGLED.items():
        faults[f"{name}: one of the headers is taken"] = _shown(symbol) != wanted
    for name, symbol in _NOT_KNOWN.items():
        faults[f"{name}: a prototype is guessed"] = bool(_shown(symbol))
        draft = f"int {symbol}(int param_1) {{\n  return param_1;\n}}"
        controls[f"{name}: the draft stays"] = _starter(symbol, draft).startswith("int ")
    routes = "?GenerateRoutes@Hut@@SA_NPAVTown@@H@Z"
    cut = [*HEADER[:7], "… 15 more lines"]
    controls["a header that was cut before it: the symbol"] = _shown(routes, cut) == (
        "bool Hut::GenerateRoutes(Town*, int)"
    )
    member = "?GenerateRoutes@Hut@@QAE_NPAVTown@@H@Z"
    faults["a static declaration is taken for a member"] = "max_routes" in _shown(member)
    comment = ["class Hut {", "  // static int Old(int a);", "  int Old(char b);", "};"]
    faults["a comment is taken for a declaration"] = "int a" in _shown("?Old@Hut@@SAHH@Z", comment)


def _body_plants(faults: Checks, controls: Checks) -> None:
    draft = (
        "// assumes: i386_cdecl 1 (caller cleanup 1); { is no body\n"
        "uint32_t Hut::GenerateRoutes(uint32_t param_1, uint32_t param_2) {\n"
        "    uint32_t v2 = Town::GetStoragePit(param_1);\n"
        "    if (v2 == 0) return (v2 & 0xffffff00) | 0;\n"
        "    *(uint32_t*)(param_1 + 0x10) = param_2;\n    return (v2 & 0xffffff00) | 1;\n}"
    )
    routes = "?GenerateRoutes@Hut@@SA_NPAVTown@@H@Z"
    code = _starter(routes, draft)
    controls |= {
        "the head is the declared one": "\nbool Hut::GenerateRoutes(Town* town, int max_routes) {\n" in code,
        "the comment ahead of it stays": code.startswith("// assumes: i386_cdecl 1 (caller"),
        "a number of the head is used by its name": "= max_routes;" in code,
        "an address stays one of bytes": "*(uint32_t*)((uint32_t)town + 0x10)" in code,
        "the lean lines do where there is no more": "Town* town, int max_routes)"
        in synthesize_starter(routes, 0x1000, zword_code=draft, types=HEADER).source_code,
        "a listing has the head as well": "bool Hut::GenerateRoutes(Town* town, int max_routes)\n{" in (
            synthesize_starter(routes, 0x1000, disassembly=["00001000  ret"], header=HEADER).source_code
        ),
    }  # fmt: skip
    faults |= {
        "the body uses a name that the head lacks": bool(_BODY_WORDS.search(code)),
        "the bits above a `bool` make it true": "0xffffff00) |" in code,
        "an address counts in whole towns": re.search(r"(?<!\(uint32_t\))\btown \+", code) is not None,
    }
    for name, first, second in (("the draft's own names", "value", "value2"), ("names of its locals", "v1", "town")):
        text = f"uint32_t f(uint32_t {first}, uint32_t {second}) {{\n  return g({second}, {first});\n}}"
        body = _starter(routes, text).partition("{")[2]
        faults[f"{name}: two are exchanged"] = "g(max_routes, (uint32_t)town)" not in body
    local = "uint32_t f(uint32_t a, uint32_t b) {\n  uint32_t town = a + b;\n  return town;\n}"
    code = _starter(routes, local)
    faults["a local hides a parameter"] = "Town* town," in code or "uint32_t town = " not in code
    written = "uint32_t f(void *this, uint32_t param_1) {\n  param_1 = param_1 + 1;\n  h(param_1);\n  return 0;\n}"
    code = _starter("?Over@Hut@@QAEXABUTown@@H@Z", written)
    faults["a value is given to what is none"] = re.search(r"\(uint32_t\)&near_town = ", code) is not None
    faults["a function without a result gives one"] = re.search(r"\breturn\s+\w", code) is not None
    controls["what is written has a copy"] = "= (uint32_t)&near_town;" in code
    call = "uint32_t Hut::Over(void *this, uint32_t param_2) {\n  return h(param_2);\n}"
    code = _starter("?Over@Hut@@QAEXM@Z", call)
    faults["the call of a last `return` is lost"] = "h(" not in code
    faults["`this` is a parameter"] = "void Hut::Over(float amount) {" not in code
    controls["the bits of a float"] = "h(*(uint32_t*)&amount)" in code
    more = "uint32_t Hut::Hide(uint32_t param_1, uint32_t param_2, uint32_t param_3) {\n  return param_3;\n}"
    code = _starter("?GetRoom@Hut@@QAEPAURoom@1@PAU21@@Z", more)
    faults["a parameter that is none has no declaration"] = not re.search(r"\n  uint32_t (\w+);[^}]*\b\1\b", code)
    controls["an address is given back as one"] = "return (Hut::Room*)(" in code
    code = _starter("?Hide@Hut@@QAEXPAUTown@@H@Z", more.replace("return param_3", "g(param_1, param_2)"))
    controls["a parameter without a name gets one"] = "void Hut::Hide(Town* town, int " in code
    enum = _starter("?SetMode@Hut@@QAE?AW4Mode@@W42@URoom@1@@Z", more.replace("return param_3", "return param_2"))
    controls["an enumeration is given back as one"] = "return (Mode)(*(uint32_t*)&m);" in enum


def _slot_plants(faults: Checks, controls: Checks) -> None:
    """Zword names an argument by its place on the stack, which is not always that of a parameter."""

    def used(symbol: str, count: int, body: str) -> str:
        slots = ", ".join(f"uint32_t stack_{4 * at:x}" for at in range(1, count + 1))
        return _starter(symbol, f"uint32_t sub_1000(uint32_t ecx, {slots}) {{\n  {body}\n}}")

    made = used("?MakeRoom@Hut@@QAE?AURoom@1@W4Mode@@H@Z", 3, "g(stack_4, stack_8, stack_c);\n  return stack_4;")
    faults["the place of a result is taken for a parameter"] = "g(*(uint32_t*)&m" in made
    faults["an address is given back as an object"] = "return result;" not in made
    faults["the made-up name of a header is kept"] = "param_2" in made
    controls["the result has its own variable"] = (
        "Hut::Room Hut::MakeRoom(Mode m, int value) {\n  Hut::Room result;\n" in made
        and "g((uint32_t)&result, *(uint32_t*)&m, value);" in made
    )
    seen = used("?Scale@Hut@@QAEXNH@Z", 3, "g(stack_4, stack_8, stack_c);")
    faults["the second half of a double is the next parameter"] = ", times)" not in seen
    controls["each half of it is read"] = "g(*(uint32_t*)&by, *((uint32_t*)&by + 1), times);" in seen
    seen = used("?Put@Hut@@QAEXURoom@1@0H@Z", 7, "g(stack_10, stack_1c);")
    faults["a word of an object is the next parameter"] = "g(*(uint32_t*)&second, last);" not in seen
    seen = used("?Put@Hut@@QAEXURoom@1@0H@Z", 6, "g(stack_10, stack_18);")
    faults["sizes that are not known are guessed"] = "second," in seen.partition("{")[2] or "last)" in seen.partition("{")[2]


def run_starter_plants() -> PlantReport:
    faults: Checks = {}
    controls: Checks = {}
    _head_plants(faults, controls)
    _body_plants(faults, controls)
    _slot_plants(faults, controls)
    return judge_plants(faults, controls)
