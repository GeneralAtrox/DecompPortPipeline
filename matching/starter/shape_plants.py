"""Faults of starters whose head is hard to write or to read: operators that are no C++, declarators that
are cut at a parenthesis, values that move by one place since the draft lists one register too many or too
few, recovered names in comments and literals, and whole headers in place of one declaration. MSVC 6
compiles the starters, and has to make the very symbol out of each."""
from __future__ import annotations

import os
import re
from collections.abc import Sequence
from pathlib import Path

from core.onboard.prepare_types import Types
from core.stamp import short_temp_dir
from matching.multi_ver import CompileError
from matching.starter.starter import name_places, pretty_name, synthesize_starter
from matching.starter.signature import prototype_of

Checks = dict[str, bool]
HEADER = """\
typedef unsigned int size_t; typedef unsigned int uint32_t; typedef int bool32_t;
#define WINAPI __stdcall
struct Vec { int x, y, z; };
struct Pair { short a, b; };
enum Kind { SMALL, BIG };
class Hut {
public:
    int Wood;
    void* operator new(size_t size, void (__stdcall *hook)());
    void operator delete(void* p);
    int operator()(int a);
    int operator[](int at) const;
    Hut& operator=(const Hut& from);
    bool operator==(const Hut& other) const;
    Vec* operator->();
    operator bool32_t() const;
    operator Vec*();
    void (**Handlers(int which))(int);
    int __fastcall Fast(int a, int b);
    static int __fastcall SFast(int a, int b, int c);
    int __fastcall FastMixed(float f, int a, Kind k, int b);
    static int Stat(int a, int b);
    int __stdcall Std(int a, int b);
    int __cdecl Cdecl(int a, int b);
    int Member(int a, int b);
    int __stdcall StdWide(double by, int b);
    Pair __fastcall FastPair(int a, int b);
};
Vec operator+(const Vec& a, const Vec& b);
void (*(*FreeNested(int which))(int))(char);
void (**FreeHandlers(int which))(int);
const int (**FreeRows(int which))[4];
void (*volatile FreeVolatile(int which))(int);
void (WINAPI *FreeWindows(int which))(int);
int (__cdecl *__stdcall FreeBoth(int which))(int);
int Takes(int fn(int (*inner)(char)), int count);
""".splitlines()
# symbol, whether the headers have it, and the head of its starter
_OPERATORS = {
    "operator+": ("??H@YA?AUVec@@ABU0@0@Z", True, "Vec operator+(const Vec& a, const Vec& b)"),
    "operator+ of the symbol": ("??H@YA?AUVec@@ABU0@0@Z", False, "Vec operator+(const Vec& vec, const Vec& vec2)"),
    "a class's new with a pointer to a function": (
        "??2Hut@@SAPAXIP6GXXZ@Z", True, "void* Hut::operator new(size_t size, void (__stdcall *hook)())",
    ),
    "that of the symbol": (
        "??2Hut@@SAPAXIP6GXXZ@Z", False, "void* Hut::operator new(unsigned int value, void(__stdcall *callback)())",
    ),
    "a class's new of CodeWarrior": (".__nw__3HutFUl", False, "void* Hut::operator new(unsigned long size)"),
    "delete of CodeWarrior": (".__dl__FPv", False, "void operator delete(void* data)"),
    "operator+ of CodeWarrior": (
        ".__pl__FRC3VecRC3Vec", False, "uint32_t operator+(const Vec& vec, const Vec& vec2)",
    ),
    "a conversion of CodeWarrior": (".__opi__3HutCFv", False, "Hut::operator int() const"),
    "a conversion": ("??BHut@@QBEHXZ", True, "Hut::operator bool32_t() const"),
    "a conversion of the symbol": ("??BHut@@QBEHXZ", False, "Hut::operator int() const"),
    "a conversion to an address": ("??BHut@@QAEPAUVec@@XZ", True, "Hut::operator Vec*()"),
    "a call operator": ("??RHut@@QAEHH@Z", True, "int Hut::operator()(int a)"),
    "a call operator of the symbol": ("??RHut@@QAEHH@Z", False, "int Hut::operator()(int value)"),
    "an index": ("??AHut@@QBEHH@Z", True, "int Hut::operator[](int at) const"),
    "an assignment": ("??4Hut@@QAEAAV0@ABV0@@Z", True, "Hut& Hut::operator=(const Hut& from)"),
    "a comparison": ("??8Hut@@QBE_NABV0@@Z", True, "bool Hut::operator==(const Hut& other) const"),
    "an arrow": ("??CHut@@QAEPAUVec@@XZ", True, "Vec* Hut::operator->()"),
}  # fmt: skip
_NO_CPP = re.compile(  # an operator that is none, as a head or as a call
    r"(?:^|[^\w:])(?<!operator )(?:new|delete)(?:\[\])?\s*\((?!\))|(?<!operator )::(?:new|delete)\b|::\(\)|::call\b|\s[-+*/=!<>\[\]]+\("
)
_DECLARATORS = {
    "a function that gives one that gives one": (
        "?FreeNested@@YAP6AP6AXD@ZH@ZH@Z", "FreeNested__Fi", "void (*(*FreeNested(int which))(int))(char)",
    ),
    "a pointer to a pointer to a function": (
        "?FreeHandlers@@YAPAP6AXH@ZH@Z", "FreeHandlers__Fi", "void (**FreeHandlers(int which))(int)",
    ),
    "a pointer to a pointer to an array": (
        "?FreeRows@@YAPAPAY03$$CBHH@Z", "FreeRows__Fi", "const int (**FreeRows(int which))[4]",
    ),
    "a volatile one": (
        "?FreeVolatile@@YAR6AXH@ZH@Z", "FreeVolatile__Fi", "void (*volatile FreeVolatile(int which))(int)",
    ),
    "one of a Windows function": (
        "?FreeWindows@@YAP6GXH@ZH@Z", "FreeWindows__Fi", "void (__stdcall *FreeWindows(int which))(int)",
    ),
    "one whose function is called in another way": (
        "?FreeBoth@@YGP6AHH@ZH@Z", "FreeBoth__Fi", "int (__cdecl *__stdcall FreeBoth(int which))(int)",
    ),
    "a method": ("?Handlers@Hut@@QAEPAP6AXH@ZH@Z", "Handlers__3HutFi", "void (**Hut::Handlers(int which))(int)"),
    "a parameter that is a function": (
        "?Takes@@YAHP6AHP6AHD@Z@ZH@Z", "Takes__FPFPFc_i_ii", "int Takes(int fn(int (*inner)(char)), int count)",
    ),
}  # fmt: skip
_WAS_CUT = {name for name in _DECLARATORS if name.startswith(("a function that", "a pointer", "a volatile", "one whose"))}
_UNREADABLE = {
    "text behind the declarator": "int Odd(int a) const junk;",
    "a parenthesis that stays open": "int (*Odd(int a);",
    "lengths that end nowhere": "int (*Odd(int a))[4;",
    "another name": "int (*Other(int (*Odd)(int)))(int);",
}
# symbol, how the draft says that it is called, what it lists, and what `g` is given of it
_PLACES = {
    "a __fastcall member that never reads edx": ("?Fast@Hut@@QAIHHH@Z", "", "ecx stack_4", "(uint32_t)this, b"),
    "one that never reads ecx": ("?Fast@Hut@@QAIHHH@Z", "", "edx stack_4", "a, b"),
    "a static __fastcall that never reads edx": ("?SFast@Hut@@SIHHHH@Z", "", "ecx stack_4", "a, c"),
    "one that never reads its ecx": ("?SFast@Hut@@SIHHHH@Z", "", "edx stack_4", "b, c"),
    "__fastcall with a float and an enumeration": (
        "?FastMixed@Hut@@QAIHMHW4Kind@@H@Z", "", "ecx edx stack_8 stack_c", "(uint32_t)this, a, *(uint32_t*)&k, b",
    ),
    "__fastcall with a small object as the result": (
        "?FastPair@Hut@@QAI?AUPair@@HH@Z", "", "ecx edx stack_4", "(uint32_t)this, a, b",
    ),
    "a static that Ghidra takes for a member": (
        "?Stat@Hut@@SAHHH@Z", "__thiscall", "this param_1 param_2", "data, a, b",
    ),
    "a __stdcall member with a `this` in ecx": (
        "?Std@Hut@@QAGHHH@Z", "__thiscall", "this param_1 param_2 param_3", "data, (uint32_t)this, a, b",
    ),
    "a __cdecl one": (
        "?Cdecl@Hut@@QAAHHH@Z", "__thiscall", "this param_1 param_2 param_3", "data, (uint32_t)this, a, b",
    ),
    "a __stdcall member that Ghidra knows": (
        "?Std@Hut@@QAGHHH@Z", "__stdcall", "this param_1 param_2", "this, a, b",
    ),
    "a member that Ghidra takes for __fastcall": (
        "?Member@Hut@@QAEHHH@Z", "__fastcall", "param_1 param_2 param_3 param_4", "(uint32_t)this, value, a, b",
    ),
    "a member that never reads its first slot": ("?Member@Hut@@QAEHHH@Z", "", "ecx stack_8", "(uint32_t)this, b"),
    "a __stdcall member with a double": (
        "?StdWide@Hut@@QAGHNH@Z", "", "stack_4 stack_10", "(uint32_t)this, b",
    ),
}  # fmt: skip
_NEVER_MOVED = (
    "one that never reads ecx", "__fastcall with a small object as the result", "a __stdcall member that Ghidra knows",
)  # fmt: skip
_TEXTS = 'puts("sub_1000 sub_00402000 _Foo__3BarFi(1)"); // sub_1000 sub_00402000 _Foo__3BarFi(1)\n'


def _draft(listed: str, called: str = "", body: str = "") -> str:
    names = listed.split()
    typed = ", ".join(f"{'void *' if name == 'this' else 'uint32_t '}{name}" for name in names)
    return f"uint32_t {called} sub_1000({typed}) {{\n  {body or f'return g({", ".join(names)});'}\n}}"


def _starter(symbol: str, draft: str, header: Sequence[str] = (), **options: object) -> str:
    kind = "ghidra_code" if "param_1" in draft else "zword_code"
    return synthesize_starter(symbol, 0x1000, header=header, **{kind: draft}, **options).source_code


def _head(symbol: str, lines: Sequence[str]) -> str:
    found = prototype_of(symbol, pretty_name(symbol), lines)
    return found.head if found else ""


def _listed_for(symbol: str) -> str:
    if not symbol.startswith("?"):
        return "param_1 param_2"
    is_member = re.search(r"@@Q[AB]E", symbol) is not None
    return "ecx stack_4" if is_member else "stack_4 stack_8 stack_c"


def _operator_plants(faults: Checks, controls: Checks) -> None:
    for name, (symbol, is_declared, wanted) in _OPERATORS.items():
        header = HEADER if is_declared else ()
        code = _starter(symbol, _draft(_listed_for(symbol)), header)
        bare = synthesize_starter(symbol, 0x1000, disassembly=["00001000  ret"], header=header).source_code
        controls[f"{name}: its head"] = code.partition(" {")[0] == wanted
        called = name_places("  sub_00401000(16);", {0x401000: symbol})
        shown = [text.partition("\n")[0] for text in (code, bare, called)]
        faults[f"{name}: a head or a call that is no C++"] = any(
            "operator" not in text or _NO_CPP.search(text) for text in shown
        )
    unknown = "??BHut@@QBEP6AHH@ZXZ"
    code = _starter(unknown, _draft("ecx"))
    controls["a conversion without words for its type has a plain name"] = (
        re.match(r"\w+\s+\w+\(", code) is not None and re.fullmatch(r"\w+\(\)", name_places("sub_00401000()", {0x401000: unknown})) is not None
    )
    faults["a conversion without words is called by parentheses"] = "::(" in code or "()(" in code
    shown = name_places("___nw__3HutFUl(4); __dl__FPv(p); _Go__3HutFv();", {})
    controls["CodeWarrior's names of operators are read in a draft"] = (
        shown == "Hut::operator new(4); operator delete(p); Hut::Go();"
    )


def _declarator_plants(faults: Checks, controls: Checks) -> None:
    for name, (*symbols, wanted) in _DECLARATORS.items():
        for symbol in symbols:
            shown = _head(symbol, HEADER)
            controls[f"{name}, {symbol}: the declared head"] = shown == wanted
            if name in _WAS_CUT:
                faults[f"{name}, {symbol}: a head that is cut"] = bool(shown) and shown != wanted
    for name, line in _UNREADABLE.items():
        controls[f"{name}: no head is made of it"] = (
            not _head("Odd__Fi", [line]) and _head("?Odd@@YAHH@Z", [line]) == "int Odd(int)"
        )
    line = "SOME_API int Odd(int a);"
    faults["a macro that nobody defines is part of the type"] = bool(_head("Odd__Fi", [line]))
    faults["one goes ahead of the symbol"] = _head("?Odd@@YAHH@Z", [line]) != "int Odd(int)"
    taken = prototype_of("Takes__FPFPFc_i_ii", "Takes", HEADER)
    faults["a parameter has the name of a parameter of its own"] = not taken or taken.parameters[0].name != "fn"
    controls["the same without a fault"] = _head("Odd__Fi", ["int Odd(int a);"]) == "int Odd(int a)"
    code = _starter("?FreeHandlers@@YAPAP6AXH@ZH@Z", _draft("stack_4"), HEADER)
    controls["an address of an address is given back as one"] = "return (void (**)(int))(g(which));" in code


def _place_plants(faults: Checks, controls: Checks) -> None:
    for name, (symbol, called, listed, wanted) in _PLACES.items():
        code = _starter(symbol, _draft(listed, called), HEADER)
        body = code.partition("{")[2]
        is_wrong = f"g({wanted})" not in body or ("@@S" in symbol and re.search(r"\bthis\b", body) is not None)
        if name in _NEVER_MOVED:
            controls[f"{name}: each value has its place"] = not is_wrong
        else:
            faults[f"{name}: a value has another's place"] = is_wrong
        controls[f"{name}: it keeps the declared names"] = "(int a, int b" in code or "a, Kind k" in code or "by" in code
    # No prototype, as the two functions are called in two ways: the order must not count the register.
    odd, lines = "?Odd@Hut@@QAGHP6GXXZP6AXXZH@Z", ["class Hut {", "  int Odd(Fn first, Fn second, int count);", "};"]
    draft = _draft("ecx stack_4 stack_8 stack_c stack_10")
    code = synthesize_starter(odd, 0x1000, zword_code=draft, reference_name=".Odd__3HutFPvPvi").source_code
    faults["without a prototype the register is the first parameter"] = re.search(r"\(uint32_t ecx\b", code) is not None
    faults["without one the types are one place off"] = not re.search(
        r"g\((\w+), \(uint32_t\)this, (?:\(uint32_t\))?data, (?:\(uint32_t\))?data2, value\)", code
    )
    code = synthesize_starter(odd, 0x1000, zword_code=draft, types=lines, header=["int Unrelated;"]).source_code
    controls["without one `this` is still found"] = ", (uint32_t)this, " in code
    code = synthesize_starter("Add__7ListIntFQ23std4node", 0x1000, ghidra_code=_draft("param_1 param_2")).source_code
    controls["the length ahead of a type's name is no part of a parameter's"] = "4node" not in code
    listed = "?Add@?$List@H@@QAEXPADH@Z"
    code = synthesize_starter(
        listed, 0x1000, zword_code=_draft("ecx stack_4 stack_8"), reference_name=".Add__7ListIntFPci",
    ).source_code  # fmt: skip
    faults["of a template the types are one place off"] = "uint32_t text, uint32_t value)" not in code


def _text_plants(faults: Checks, controls: Checks) -> None:
    known = {0x402000: "?Other@@YAXXZ"}
    body = f"{_TEXTS}  sub_00402000();\n  sub_1000();\n  _Foo__3BarFi(1);"
    drafts = {
        "of a prototype": ("?Go@Hut@@QAEXXZ", "ecx"), "of a template": ("?Go@?$List@H@@QAEXXZ", "ecx"),
        "of CodeWarrior": ("Go__3HutFv", "param_1"), "of an operator": ("??RHut@@QAEXXZ", "ecx"),
    }  # fmt: skip
    for name, (symbol, listed) in drafts.items():
        code = _starter(symbol, _draft(listed, body=body), symbols=known)
        own = re.match(r"[^(]*?((?:\w+::)*(?:operator\(\)|\w+))\(", code)  # its name in its own head
        faults[f"a draft {name}: a literal or a comment has other names"] = _TEXTS not in code
        controls[f"a draft {name}: the code has the recovered names"] = (
            "\n  Other();\n" in code and f"\n  {own[1] if own else '?'}();\n  Bar::Foo(1);" in code
        )
    faults["names go into the literals of a reference"] = _TEXTS not in name_places(body, {**known, 0x1000: "?Go@@YAXXZ"})


def _header_plants(faults: Checks, controls: Checks) -> None:
    pads = 400
    files = {
        f"Pad{at}.h": "".join(f"struct Pad_{at}_{n} {{ int Go(int a); }};\n" for n in range(pads))
        + "int Go(int wanted);\ninline int Uses() { return Go(1); }\n"
        for at in range(12)
    }
    files |= {
        "Api.h": "#define SHARED_API __declspec(dllimport)\n#define BEGIN_C extern \"C\" {\n#define END_C }\n",
        "Own.h": "#define MY_API __declspec(dllexport)\nMY_API int Own(int wanted);\n",
        "Uses.h": "BEGIN_C\nSHARED_API int __cdecl InC(int wanted);\nEND_C\nSHARED_API int Shared(int wanted);\n",
        "Two.h": "class Path { int a; };\nclass Road;\nvoid Two(Path* path);\nvoid Two(Road* road);\n",
        "Lost.h": "LOST_API int Lost(int wanted);\n",
        "Word.h": "#define COUNT unsigned int\ntypedef unsigned int u32;\nCOUNT Typed(COUNT wanted);\n"
        "void Over(u32 many);\nvoid Over(float much);\n",
        "Many.h": "".join(f"int Many(struct T{n}* wanted, int {'x' * 100}{n});\n" for n in range(3000)),
    }
    symbols = {
        "Go": "?Go@@YAHH@Z", "Own": "?Own@@YAHH@Z", "Shared": "?Shared@@YAHH@Z", "Lost": "?Lost@@YAHH@Z",
        "InC": "_InC", "Typed": "?Typed@@YAIH@Z", "Many": "?Many@@YAHPAUT7@@H@Z", "Over": "?Over@@YAXI@Z", "Two": "?Two@@YAXPAVRoad@@@Z",
    }  # fmt: skip
    with short_temp_dir(f"starter header lines:{Path(__file__).resolve()}:{os.getpid()}") as folder:
        for name, text in files.items():
            Path(folder, name).write_text(text, encoding="utf-8")
        types = Types([folder], {})
        found = {name: types.header_of(symbol) for name, symbol in symbols.items()}
    size = {name: sum(len(line.encode("utf-8")) + 1 for line in lines) for name, lines in found.items()}
    faults |= {
        "types that have nothing to do with it come along": any("Pad_" in line for line in found["Go"]),
        "a caller is taken for a declaration": any("Uses" in line for line in found["Go"]),
        "twelve headers have their say in full": len(found["Go"]) > 12,
        "thousands of overloads are kept": len(found["Many"]) > 256 or size["Many"] > 64 * 1024,
        "a macro of its header is part of the type": "API" in _head(symbols["Own"], found["Own"]),
        "a macro of another header is": "API" in _head(symbols["Shared"], found["Shared"]),
        "one that no header has is": "API" in _head(symbols["Lost"], found["Lost"]),
        "a macro in a header that is given as it is": "API" in _head(symbols["Own"], files["Own.h"].splitlines()),
    }
    controls |= {
        "the declaration itself is found": _head(symbols["Go"], found["Go"]) == "int Go(int wanted)",
        "one behind a macro is": _head(symbols["Own"], found["Own"]) == "int Own(int wanted)",
        "one behind another header's macro is": _head(symbols["Shared"], found["Shared"]) == "int Shared(int wanted)",
        "one in C, opened by a macro, is": _head("_InC", found["InC"]) == "int __cdecl InC(int wanted)",
        "the symbol does where a macro is not known": _head(symbols["Lost"], found["Lost"]) == "int Lost(int)",
        "overloads are told apart by a class": _head(symbols["Two"], found["Two"]) == "void Two(Road* road)",
        "overloads are told apart by a typedef": _head(symbols["Over"], found["Over"]) == "void Over(u32 many)",
    }


def _compiled_plants(faults: Checks, controls: Checks) -> None:
    """MSVC 6 compiles the starters, and has to give each its symbol. Nothing of it is linked or run."""
    from matching.doctor.doctor_fixtures import has_msvc, msvc  # it needs the starters' module

    if not has_msvc():
        return
    top = "\n".join([*HEADER, 'extern "C" int puts(...); uint32_t g(...);', ""])
    operators = [(symbol, _listed_for(symbol), "") for symbol, *_ in _OPERATORS.values() if symbol[0] == "?"]
    declared = [(symbol, "ecx stack_4" if "Hut" in symbol else "stack_4", "") for symbol, *_ in _DECLARATORS.values()]
    drafts = {
        "an operator's": operators, "a declarator's": declared,
        "a called one's": [(symbol, listed, called) for symbol, called, listed, _ in _PLACES.values()],
    }  # fmt: skip
    for kind, rows in drafts.items():
        lost = []
        for symbol, listed, called in dict.fromkeys(rows):
            code = _starter(symbol, _draft(listed, called), HEADER)
            try:
                unit = msvc().compile_one(top + code)
                made = {one.name for one in unit.symbols if one.is_function and one.section_index is not None}
            except CompileError:
                made = set()
            name = f"{symbol} from {called}({listed.replace(' ', ', ')})"
            controls[f"{name} compiles to its symbol"] = symbol in made
            lost += [name] if symbol not in made else []
        if kind != "a called one's":
            faults[f"{kind} starter does not compile to its symbol"] = bool(lost)


def shape_plants(faults: Checks, controls: Checks) -> None:
    for plants in (
        _operator_plants, _declarator_plants, _place_plants, _text_plants, _header_plants, _compiled_plants,
    ):  # fmt: skip
        plants(faults, controls)
