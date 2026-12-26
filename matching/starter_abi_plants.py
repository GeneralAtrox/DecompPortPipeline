"""Faults of starters whose function is an operator, is called another way than its class's others, or has
a type that stands around its name: heads that are no C++ or have another symbol, a `this` on the stack that
is taken for the first parameter, and comments and literals that are edited as code. The compiler has the
last word: MSVC 6 has to make the very symbol out of each starter."""
from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path

from core.prepare_types import Types
from core.run_scope import own_key
from core.stamp import short_temp_dir
from matching.multi_ver import CompileError
from matching.starter import pretty_name, synthesize_starter
from matching.starter_shape_plants import shape_plants
from matching.starter_signature import prototype_of
from symbols.plant_report import PlantReport, judge_plants

Checks = dict[str, bool]
HEADER = """\
#define DECLARE_HUT(name) \\
    struct name { \\
        void* operator new(size_t size, int broken);
typedef unsigned int size_t; typedef unsigned int uint32_t;
struct Vec { int x, y, z; };
class Base { public: struct Key { int k; }; };
class Hut : public Base {
public:
    struct Node; enum Kind { SMALL };
    int Wood;
    Node* GetNode();
    Key* GetKey();
    void* operator new(size_t size);
    void operator delete(void* p);
    int __stdcall Std(int a, int b);
    void __cdecl Cdecl(int a, int other_this);
    int __fastcall Fast(int a, int b);
    int* __stdcall Ptr(int a);
    Vec __stdcall StdVec(int a);
    Vec __cdecl CdeclVec(int a);
    Vec __fastcall FastVec(int a);
    virtual int __stdcall Virtual(int a);
    void Hook(int (*volatile cb)(int), int (*const last)(int), int (*const)(int), void (**list)(int), int fn(int));
    void (*GetHandler(int which))(int);
    int (*GetRow(int which))[4];
    void align(int to);
};
void* operator new[](size_t size);
void operator delete[](void* p);
Vec operator+(const Vec& a, const Vec& b);
Vec operator*(const Vec& a, const Vec& b);
""".splitlines()
# what the headers and what the symbol alone make of it; "" is no prototype
_HEADS = {
    "operator new": ("??2@YAPAXI@Z", "", "void* operator new(unsigned int)"),
    "operator delete": ("??3@YAXPAX@Z", "", "void operator delete(void*)"),
    "operator new[]": ("??_U@YAPAXI@Z", "void* operator new[](size_t size)", "void* operator new[](unsigned int)"),
    "operator delete[]": ("??_V@YAXPAX@Z", "void operator delete[](void* p)", "void operator delete[](void*)"),
    "a class's new": ("??2Hut@@SAPAXI@Z", "void* Hut::operator new(size_t size)", "void* Hut::operator new(unsigned int)"),
    "a class's delete": ("??3Hut@@SAXPAX@Z", "void Hut::operator delete(void* p)", "void Hut::operator delete(void*)"),
    "operator+": ("??H@YA?AUVec@@ABU0@0@Z", "Vec operator+(const Vec& a, const Vec& b)", "Vec operator+(const Vec&, const Vec&)"),
    "operator*": ("??D@YA?AUVec@@ABU0@0@Z", "Vec operator*(const Vec& a, const Vec& b)", "Vec operator*(const Vec&, const Vec&)"),
    "a nested type that is only announced": (
        "?GetNode@Hut@@QAEPAUNode@1@XZ", "Hut::Node* Hut::GetNode()", "Hut::Node* Hut::GetNode()",
    ),
    "a nested type of a base": (
        "?GetKey@Hut@@QAEPAUKey@Base@@XZ", "Base::Key* Hut::GetKey()", "Base::Key* Hut::GetKey()",
    ),
    "a pointer to a function as the result": (
        "?GetHandler@Hut@@QAEP6AXH@ZH@Z", "void (*Hut::GetHandler(int which))(int)", "void(*Hut::GetHandler(int))(int)",
    ),
    "a pointer to an array as the result": (
        "?GetRow@Hut@@QAEPAY03HH@Z", "int (*Hut::GetRow(int which))[4]", "int(*Hut::GetRow(int))[4]",
    ),
    "pointers to functions with qualifiers": (
        "?Hook@Hut@@QAEXR6AHH@ZQ6AHH@Z1PAP6AXH@ZP6AHH@Z@Z",
        "void Hut::Hook(int (*volatile cb)(int), int (*const last)(int), int (*const)(int), "
        "void (**list)(int), int fn(int))",
        "void Hut::Hook(int(* volatile)(int), int(* const)(int), int(* const)(int), void(**)(int), int(*)(int))",
    ),
    "__stdcall with an address as the result": (
        "?Ptr@Hut@@QAGPAHH@Z", "int* __stdcall Hut::Ptr(int a)", "int* __stdcall Hut::Ptr(int)",
    ),
    "a name that is a word of __declspec": ("?align@Hut@@QAEXH@Z", "void Hut::align(int to)", "void Hut::align(int)"),
}  # fmt: skip
_BODY = '/* WARNING: Subroutine does not return */\n  puts("{0} is param_1, ecx", {0}); // return {0};\n  return g({1});'
# symbol, the draft's parameters, and what `g` is given where the names are those of the headers
_CALLS = {
    "a __stdcall member": ("?Std@Hut@@QAGHHH@Z", "stack_4 stack_8 stack_c", "(uint32_t)this, a, b"),
    "one of Ghidra's": ("?Std@Hut@@QAGHHH@Z", "param_1 param_2 param_3", "(uint32_t)this, a, b"),
    "one with IDA's names": ("?Std@Hut@@QAGHHH@Z", "arg_0 arg_4 arg_8", "(uint32_t)this, a, b"),
    "one with a register ahead of it": ("?Std@Hut@@QAGHHH@Z", "ecx stack_4 stack_8 stack_c", "value, (uint32_t)this, a, b"),
    "a virtual one": ("?Virtual@Hut@@UAGHH@Z", "stack_4 stack_8", "(uint32_t)this, a"),
    "a __cdecl member": ("?Cdecl@Hut@@QAAXHH@Z", "stack_4 stack_8 stack_c", "(uint32_t)this, a, other_this"),
    "a __fastcall member": ("?Fast@Hut@@QAIHHH@Z", "ecx edx stack_4", "(uint32_t)this, a, b"),
    "a __stdcall member that gives an object": (
        "?StdVec@Hut@@QAG?AUVec@@H@Z", "stack_4 stack_8 stack_c", "(uint32_t)this, (uint32_t)&result, a",
    ),
    "a __cdecl one": (
        "?CdeclVec@Hut@@QAA?AUVec@@H@Z", "stack_4 stack_8 stack_c", "(uint32_t)this, (uint32_t)&result, a",
    ),
    "a __fastcall one": ("?FastVec@Hut@@QAI?AUVec@@H@Z", "ecx edx stack_4", "(uint32_t)this, (uint32_t)&result, a"),
    "a function of no class that gives an object": (
        "??H@YA?AUVec@@ABU0@0@Z", "stack_4 stack_8 stack_c", "(uint32_t)&result, (uint32_t)&a, (uint32_t)&b",
    ),
}  # fmt: skip


def _head(symbol: str, lines: Sequence[str] = ()) -> str:
    """Its text, empty for none, and the error where there is one."""
    try:
        found = prototype_of(symbol, pretty_name(symbol), lines)
    except (re.error, ValueError) as error:
        return f"{type(error).__name__}: {error}"
    return found.head if found else ""


def _draft(symbol: str, names: str) -> str:
    listed = names.split()
    body = _BODY.format(listed[0], ", ".join(listed))
    draft = f"uint32_t sub_1000({', '.join(f'uint32_t {name}' for name in listed)}) {{\n  {body}\n}}"
    return synthesize_starter(symbol, 0x1000, zword_code=draft, header=HEADER).source_code


def _head_plants(faults: Checks, controls: Checks) -> None:
    for name, (symbol, declared, mangled) in _HEADS.items():
        alone, both = _head(symbol), _head(symbol, HEADER)
        controls[f"{name}: the head of the symbol"] = alone == mangled
        controls[f"{name}: the declared head"] = both == (declared or mangled)
        for source, shown in (("symbol", alone), ("headers", both)):
            faults[f"{name}, by the {source}: a head that is no C++"] = bool(
                re.search(r"\w+Error:|::(?:new|delete)\b|\* (?:new|delete)\b|^void delete\b|const\d|volatile\d", shown)
                or re.match(r"[^(]*\(\*?\)?.*\) \w+::", shown)
            )


def _call_plants(faults: Checks, controls: Checks) -> None:
    for name, (symbol, listed, wanted) in _CALLS.items():
        code, first = _draft(symbol, listed), listed.split()[0]
        controls[f"{name}: each word has its own place"] = f"g({wanted})" in code
        faults[f"{name}: `this` is taken for the first parameter"] = re.search(r"g\(\(?a\b", code) is not None
        faults[f"{name}: a comment is edited"] = (
            "/* WARNING: Subroutine does not return */\n" not in code or f"// return {first};\n" not in code
        )
        faults[f"{name}: a literal is edited"] = f'"{first} is param_1, ecx"' not in code
        faults[f"{name}: how it is called is part of a type"] = (
            re.search(r"\b__\w+ (?:result|\w+)[;*)]|return \(\w+[ *]*__", code) is not None
        )
        controls[f"{name}: what it calls is called"] = code.count("g(") == 1
    code = _draft("?Ptr@Hut@@QAGPAHH@Z", "stack_4 stack_8")
    controls["an address is given back as one"] = "return (int*)(g((uint32_t)this, a));" in code
    text = "undefined4 __stdcall FUN_00001000(int param_1)\n{\n  return h(param_1, '\"', \"byte\");\n}"
    code = synthesize_starter("?Align@Hut@@QAEHH@Z", 0x1000, ghidra_code=text).source_code
    faults["what Ghidra finds on the stack is taken for a `this` in `ecx`"] = "this" in code
    controls["a quote in quotes, and a type's name in a literal"] = "h(value, '\"', \"byte\");" in code
    text = 'uint32_t sub_1000(uint32_t ecx, uint32_t stack_4) {\n  puts("ecx, stack_4"); // ecx\n  return ecx + stack_4;\n}'
    code = synthesize_starter("?Get@?$List@H@@QAEHH@Z", 0x1000, zword_code=text).source_code
    faults["without a prototype a literal is edited"] = 'puts("ecx, stack_4"); // ecx\n' not in code


def _file_plants(faults: Checks, controls: Checks) -> None:
    """The headers that are searched for a function without a class."""
    files = {
        "Uses.h": "struct A { int a; };\ninline A* Make() { return new A; }\n" * 200,
        "Says.h": "// operator new(size_t) is ours\nint Free;\n",
        "Off.h": "#if 0\nvoid* operator new(char broken);\nint Go(char broken);\n#endif\n",
        "Macro.h": "#define NEWS(T) \\\n  struct T { \\\n  void* operator new(size_t size);\nint Go(int a);\n",
        "Memory.h": "typedef unsigned int size_t;\nvoid* operator new(size_t wanted);\n",
    }
    with short_temp_dir(own_key("starter headers")) as folder:
        for name, text in files.items():
            Path(folder, name).write_text(text, encoding="utf-8")
        types = Types([folder], {})
        new, go = types.header_of("??2@YAPAXI@Z"), types.header_of("?Go@@YAHH@Z")
        lost = types.header_of("?Free@@YAHH@Z")
    faults["each use of `new` brings its header"] = any("Make" in line for line in new)
    faults["a macro of several lines is declared text"] = any("struct T" in line for line in (*new, *go))
    faults["what a header leaves out is declared text"] = any("broken" in line for line in (*new, *go))
    faults["a header that only names the word is read"] = bool(lost)
    controls["the header with operator new is found"] = _head("??2@YAPAXI@Z", new) == "void* operator new(size_t wanted)"
    controls["one with a macro ahead of it is read"] = _head("?Go@@YAHH@Z", go) == "int Go(int a)"


def _compiled_plants(faults: Checks, controls: Checks) -> None:
    """MSVC 6 compiles the starters, and has to give each its symbol. Nothing of it is linked or run."""
    from matching.doctor_fixtures import has_msvc, msvc  # it needs the starters' module

    if not has_msvc():
        return
    top = "\n".join([*HEADER, "extern \"C\" int puts(...); uint32_t g(...); struct Hut::Node { int n; };", ""])
    drafts = [(symbol, listed) for symbol, listed, _ in _CALLS.values()]
    drafts += [(symbol, "stack_4") for symbol, *heads in _HEADS.values() if all(heads)]
    drafts += [("??D@YA?AUVec@@ABU0@0@Z", "stack_4 stack_8 stack_c"), ("??_V@YAXPAX@Z", "stack_4")]
    for symbol, listed in dict.fromkeys(drafts):
        code = _draft(symbol, listed)
        try:
            unit = msvc().compile_one(top + code)
            made = {one.name for one in unit.symbols if one.is_function and one.section_index is not None}
        except CompileError:
            made = set()
        name = f"{symbol} from ({listed.replace(' ', ', ')})"
        controls[f"{name} compiles to its symbol"] = symbol in made
        faults[f"{name} compiles to another symbol"] = bool(made) and symbol not in made


def run_abi_plants() -> PlantReport:
    faults: Checks = {}
    controls: Checks = {}
    for plants in (_head_plants, _call_plants, _file_plants, _compiled_plants, shape_plants):
        plants(faults, controls)
    return judge_plants(faults, controls)
