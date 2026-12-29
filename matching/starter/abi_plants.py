"""Faults of starters whose function is an operator, is called another way than its class's others, or has
a type that stands around its name: heads that are no C++ or have another symbol, a `this` on the stack that
is taken for the first parameter, and comments and literals that are edited as code. The compiler has the
last word: MSVC 6 has to make the very symbol out of each starter."""
from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.onboard.prepare_types import Types
from core.run_scope import own_key
from core.stamp import short_temp_dir
from matching.multi_ver import CompileError
from matching.starter.starter import pretty_name, synthesize_starter
from matching.starter.draft import name_parameters
from matching.starter.names import name_for
from matching.starter.shape_plants import shape_plants
from matching.starter.signature import prototype_of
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


def _register_plants(faults: Checks, controls: Checks) -> None:
    def starter(arch: str, names: str, header: str = "", symbol: str = "Mix__3HutFii", kind: str = "int32_t") -> str:
        listed = ", ".join(f"{kind} {one}" for one in names.split())
        code = f"int sub_1000({listed}) {{ return g({', '.join(names.split())}); }}"
        return synthesize_starter(symbol, 0x1000, zword_code=code, header=[header] if header else [], arch=arch).source_code

    for symbol in ("Mix__3HutFi", "_ZN3Hut3MixEi"):
        controls[f"{symbol}: typed without headers"] = _head(symbol) == "int Hut::Mix(int)"
    for arch, regs in (("sh4_le", "fr4 fr5 fr6 fr7"), ("ppc_32_be", "f1 f2 f3 f4"),
                       ("x86_64", "xmm0 xmm1 xmm2 xmm3")):
        header = "int Mix(float a, float b, float c, float d);"
        code = starter(arch, regs, header, "Mix", "float")
        controls[f"{arch}: float bank"] = "g(a, b, c, d)" in code
        faults[f"{arch}: float bank reversed"] = "g(a, b, c, d)" in starter(
            arch, " ".join(reversed(regs.split())), header, "Mix", "float"
        )
    member = "struct Hut { int Mix(int a, int b); };"
    static = "struct Hut { static int Mix(int a, int b); };"
    for arch, names in (
        ("ppc_32", "ppc32_r3 ppc32_r4 ppc32_r5"), ("ppc_32_be", "r3 r4 r5"),
        ("sh4_le", "r4 r5 r6"), ("arm_32_le", "r0 r1 r2"), ("aarch64", "x0 x1 x2"), ("arm_64_le", "x0 x1 x2"),
        ("mips", "a0 a1 a2"), ("x86_64", "rcx rdx r8"), ("x86_64", "rdi rsi rdx"),
        ("arm_32_le", "arm_r0 arm_r1 arm_r2"), ("arm", "arm_r0 arm_r1 arm_r2"),
        ("mips_32_le", "mips32_r4 mips32_r5 mips32_r6"), ("mips_64_be", "mips64_r4 mips64_r5 mips64_r6"),
        ("mipsel", "mips_r4 mips_r5 mips_r6"), ("r5900", "r5900_r4 r5900_r5 r5900_r6"),
        ("mips-r5900", "r5900_r4 r5900_r5 r5900_r6"), ("ppc_64_be", "ppc_r3 ppc_r4 ppc_r5"),
        ("ppc_64_be", "ppu_r3 ppu_r4 ppu_r5"), ("cell_ppu", "ppu_r3 ppu_r4 ppu_r5"),
        ("ppc_xenon_be", "ppc_r3 ppc_r4 ppc_r5"), ("ppc64le", "ppc64_r3 ppc64_r4 ppc64_r5"),
        ("sh2_be", "sh2_r4 sh2_r5 sh2_r6"), ("sh4_le", "sh4_r4 sh4_r5 sh4_r6"),
        ("sh4_le", "sh_r4 sh_r5 sh_r6"), ("aarch64", "aarch64_x0 aarch64_x1 aarch64_x2"),
        ("arm64", "arm64_x0 arm64_x1 arm64_x2"), ("x86_64", "x86_64_rcx x86_64_rdx x86_64_r8"),
        ("x86_64", "x86_64_rdi x86_64_rsi x86_64_rdx"),
        ("ARM", "ARM_R0 ARM_R1 ARM_R2"), ("PPC_32", "PPC_R3 PPC_R4 PPC_R5"),
        ("MIPS32", "MIPS32_R4 MIPS32_R5 MIPS32_R6"), ("mipsel", "r4 r5 r6"),
        ("mips", "mips_a0 mips_a1 mips_a2"), ("mips32", "mips32_a0 mips32_a1 mips32_a2"),
        ("arm64_le", "w0 w1 w2"), ("aarch64", "aarch64_w0 aarch64_w1 aarch64_w2"),
        ("amd64", "amd64_rcx amd64_rdx amd64_r8"), ("x64_win", "x64_rcx x64_rdx x64_r8"),
        ("X86_64", "X86_64_RCX X86_64_RDX X86_64_R8"), ("x86_64_sysv", "rdi rsi rdx"),
        ("ppc_32", "param_1 param_2 param_3"), ("sh4_le", "this r5 r6"),
    ):
        label = f"{arch} ({names})"
        code = starter(arch, names, member)
        faults[f"{label}: the receiver shifts the arguments"] = "g(a," in code or "int32_t value;" in code
        controls[f"{label}: a declared member"] = re.search(r"g\((?:\(int32_t\))?this, a, b\)", code) is not None
        bare = starter(arch, names)
        faults[f"{label}: a receiver stays in the draft's head"] = len(bare.partition(")")[0].split(",")) != 2
        controls[f"{label}: a member without a declaration"] = re.search(
            r"g\((?:\(int32_t\))?this, value, value2\)", bare
        ) is not None
        later = names.split(" ", 1)[1]
        faults[f"{label}: a later argument becomes this"] = "this" in starter(arch, later, member)
        free = starter(arch, names.rsplit(" ", 1)[0], static)
        controls[f"{label}: a static method keeps both arguments"] = "g(a, b)" in free
    wide = starter("x86_64", "rcx rdx r8", member, "?Mix@Hut@@QEAAHHH@Z", "int64_t")
    controls["a Win64 MSVC member keeps its pointer width"] = "g((int64_t)this, a, b)" in wide
    for arch, names in (
        ("arm", "ppc_r3 ppc_r4"), ("arm", "sh4_r4 x0"), ("arm", "arm_sp arm_r13"),
        ("arm", "sp arm_r4"), ("arm", "r4 r11"), ("arm", "bogus_r0 sparc32_o0"),
        ("ppc_32", "arm_r0 arm_r1"), ("ppc_32", "r1 r2"), ("ppc_32_be", "sh4_r4 sh4_r5"),
        ("sh4_le", "ppc_r4 ppc_r5"), ("mips32", "mips32_r29 sp"), ("mipsel", "r8 a4"),
        ("arm64", "arm_r0 x8"), ("amd64_win", "rdi rsi"),
    ):
        label = f"{arch} ({names})"
        for kind, header in (("member", member), ("static", static)):
            code = starter(arch, names, header)
            faults[f"{label}: a non-argument reaches a {kind} parameter"] = "g(value, value2)" not in code
        wanted = f"g({names.replace(' ', ', ')})"
        controls[f"{label}: both names survive without a prototype"] = wanted in starter(arch, names, symbol="Mix__3HutFZ")
        draft = "int f(" + ", ".join(f"int {name}" for name in names.split()) + ") {}"
        given = {name: (i, 0) for i, name in enumerate(names.split())}
        faults[f"{label}: foreign names are overwritten"] = name_parameters(draft, ("a", "b"), (), {}, given, arch) != draft
    for arch, names, wanted in (
        ("arm", "arm_r0 arm_r2", "(int32_t)this, b"), ("arm", "arm_r2 arm_r0", "b, (int32_t)this"),
        ("arm", "arm_sp arm_r0 arm_r1", "value, (int32_t)this, a"),
        ("arm", "r3", "value"), ("ppc", "ppc_r1 r4 r5", "value, a, b"),
        ("arm64", "x0 w2", "(int32_t)this, b"), ("mips32", "a2", "b"), ("sh2", "r6", "b"),
        ("amd64", "rcx r8", "(int32_t)this, b"), ("x64", "rdi rdx", "(int32_t)this, b"),
        ("x86_64_sysv", "rdx rcx", "b, value"), ("x86_64_win", "rdx rcx", "a, (int32_t)this"),
    ):
        faults[f"{arch} ({names}): misplaced argument"] = f"g({wanted})" not in starter(arch, names, member)
    controls["a static argument keeps its slot"] = "g(b, a)" in starter("arm", "r1 r0", static)
    controls["a later receiver without a prototype"] = "g(arm_sp, (int32_t)this, value)" in starter(
        "arm", "arm_sp arm_r0 arm_r1", symbol="Mix__3HutFZ"
    )
    for arch, names in (
        ("ppc_32", "r3 r4 r5 r6 r7 r8 r9 r10 stack_8"), ("mips64", "a0 a1 a2 a3 r8 r9 r10 r11 stack_0"),
        ("sh4_le", "r4 r5 r6 r7 stack_0"), ("x86_64", "rcx rdx r8 r9 stack_28"),
    ):
        args = [f"a{i + 1}" for i in range(len(names.split()))]
        header = f"int Mix({', '.join('int ' + a for a in args)});"
        code = starter(arch, names, header, "Mix")
        faults[f"{arch}: a stack slot turns registers into locals"] = "int32_t " in code
        controls[f"{arch}: the stack follows the registers"] = f"g({', '.join(args)})" in code
    for kind in "int8_t int16_t int32_t int64_t size_t ssize_t intptr_t uintptr_t ptrdiff_t".split():
        code = starter("ppc_32", "r3", "int Mix();", "Mix", kind)
        faults[f"{kind}: a local named for its type"] = name_for(kind) == kind or f"{kind} {kind};" in code
        controls[f"{kind}: the local is used"] = re.search(rf"{kind} (\w+); return g\(\1\);", code) is not None


def _class_plants(faults: Checks, controls: Checks) -> None:
    """Exercise the projection and the class alone, including the newline of the last line."""
    def read(projected: str, alone: str) -> tuple[str, ...]:
        types = Types([], {})
        types._tree = SimpleNamespace(find_type=lambda _: SimpleNamespace(source=alone))
        with patch("core.onboard.prepare_types.project_classes", return_value=SimpleNamespace(text=projected)):
            return types.header_of("Mix__3HutFii")

    small = "struct Hut { int Mix(int a, int b); };"

    def many(count: int) -> str:
        fields = "".join(f"int a{i};\n" for i in range(count - 3))
        return "struct Hut {\npublic:\n" + fields + "};"

    def wide(size: int) -> str:
        text = "struct Hut { /*" + "\u00e9" * 200000 + "*/ };"
        return text + " " * (size - len(text.encode("utf-8")) - 1)

    faults["a multibyte class larger than 512 KiB"] = bool(read(wide(600000), wide(600000)))
    for label, too_big, limit in (("lines", many(9003), many(8000)), ("UTF-8 bytes", wide(524289), wide(524288))):
        faults[f"too many {label} in the projection"] = read(too_big, small) != (small,)
        faults[f"too many {label} in the class alone"] = bool(read(too_big, too_big))
        controls[f"a projection at the limit of {label}"] = read(limit, small) == tuple(limit.splitlines())
        controls[f"a class alone at the limit of {label}"] = read(too_big, limit) == tuple(limit.splitlines())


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
    from matching.doctor.doctor_fixtures import has_msvc, msvc  # it needs the starters' module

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
    for plants in (
        _head_plants, _call_plants, _register_plants, _class_plants, _file_plants, _compiled_plants, shape_plants,
    ):
        plants(faults, controls)
    return judge_plants(faults, controls)
