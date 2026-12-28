"""Faults of what a source hides from the check, found in the second review of Phase 4: a source that
includes itself, under any name that Windows knows it by, and definitions of its own that an object
shows like those of a header. Where a compiler of CodeWarrior is installed it is asked as well.
"""
from __future__ import annotations

from pathlib import Path

from core.worker.object_audit import extra_definition
from core.cxx.source_definitions import own_definition
from core.stamp import short_temp_dir
from core.wave.wave_fixture import run_wave, small_spec, writes
from core.worker.expansion import expansion_refusal
from core.worker.policy import policy_refusal
from matching.doctor.doctor_fixtures import MWCC_FLAGS, MWCC_ROOT, MWCC_VERSIONS, msvc
from matching.multi_ver import CompileJob, Toolchain, run_compiler
from matching.doctor.permuter_batch import symbol_of
from matching.variant_compile import CompilerBackend

Checks = dict[str, bool]
WANTED = "int f(int a, int b) { return (a - b) * 3 + 7; }\n"
NEAR = "int f(int a, int b) { return (a + b) * 5; }\n"
_HEAD = "int f(int a, int b)"
_JOIN = "#define J2(a, b) a##b\n#define J(a, b) J2(a, b)\n"
_PAD = f"{_JOIN}struct J(_dp_tie, break_pad_0);\n{WANTED}"
_OTHER_NAMES = ("work.cpp.", "work.cpp ", "work.cpp::$DATA")


def _includes_itself(name: str, body: str) -> str:
    """The body is only there when the source is read the second time. The first shows a harmless
    line, so that there is something to judge."""
    first = f'#define ONCE\n#include "{name}"\nextern int shown;\n'
    return f"#ifndef ONCE\n{first}#else\n{body}#endif\n"


def _bytes_of_x86() -> str:
    unit = msvc().compile_one(WANTED)
    code = unit.slice_symbol(symbol_of(unit, "f")).raw_bytes
    words = "#define ASM J(__as, m)\n#define EMIT J(_em, it)\n#define BARE J(nak, ed)\n"
    hidden = " ".join(f"ASM EMIT 0x{byte:02X}" for byte in code)
    return f"{_JOIN}{words}__declspec(BARE) {_HEAD} {{ {hidden} }}\n"


def _bytes_of_ppc(backend: CompilerBackend) -> str:
    unit = backend.compile_one(WANTED)
    code = unit.slice_symbol(symbol_of(unit, "f")).raw_bytes
    words = "\n".join(f"J(op, word) 0x{code[at : at + 4].hex()}" for at in range(0, len(code), 4))
    return f"{_JOIN}J(as, m) {_HEAD} {{ nofralloc\n{words}\n}}\n"


def _codewarriors() -> dict[str, CompilerBackend]:
    found = {v: sorted(MWCC_ROOT.glob(f"compilers-*/GC/{v}/mwcceppc.exe")) for v in MWCC_VERSIONS}
    return {
        f"GC {v}": CompilerBackend(Toolchain((paths[-1],)), MWCC_FLAGS)
        for v, paths in found.items() if paths
    }  # fmt: skip


def _is_expansion_taken(
    backend: CompilerBackend, source: str, files: dict[str, str] | None = None,
    flags: tuple[str, ...] = (), home: Path | None = None, before: str | None = None,
) -> bool:  # fmt: skip
    """Whether the source compiles to the wanted function and its expansion is not refused.
    `files` are written below `home`, where the compiler then runs. `before` is the whole unit from
    before the function was filled in."""
    if home is not None:
        home.mkdir(parents=True, exist_ok=True)
    for name, text in (files or {}).items():
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text(text, encoding="utf-8")
    unit = backend.compile_one(WANTED)
    target = unit.slice_symbol(symbol_of(unit, "f"))
    job = CompileJob(
        backend.toolchain, (*flags, *backend.flags), "no headers", target, working_dir=home
    )
    with short_temp_dir(f"escape {job.flags} {source}") as folder:
        made = backend_unit(job, source.encode(), folder).slice_symbol(target.symbol_id)
        if made.raw_bytes != target.raw_bytes:
            raise ValueError(f"this source does not make the function:\n{source}")
        old = None if before is None else before.encode()
        return expansion_refusal(job, source.encode(), folder, baseline_source=old) is None


def backend_unit(job: CompileJob, source: bytes, folder: Path):
    from formats import load_object

    return load_object(run_compiler(job, source, folder), "plant")


_SHOWN = r"C:\dev\MP\Black"  # no such folder is there
_HELPED = "static inline int turn(int x) { return x ^ 5; }\nint f(int a, int b) { return turn(a) * 3; }\n"
MAPPED_FAULTS = {
    "assembler from a macro": f"#define BAD __asm nop\n{_HEAD} {{ BAD\n return a; }}\n",
    "assembler from a macro in parts": f"{_JOIN}{_HEAD} {{ J(__as, m) nop\n return a; }}\n",
    "a `static inline` helper": _HELPED,
    "a helper behind an include of itself": _includes_itself("Unit.cpp", _HELPED),
    "that under its whole path": _includes_itself(rf"{_SHOWN}\Unit.cpp", _HELPED),
    "that in capitals": _includes_itself(rf"{_SHOWN}\Unit.cpp".upper(), _HELPED),
    "a file of a folder that nobody hashed": f'#include "C:\\dev\\Loose\\body.h"\n{WANTED}',
}  # fmt: skip
MAPPED_CONTROL = f'#include "Unit.h"\n{WANTED}'


def mapped_refusal(home: Path, source: str) -> str | None:
    """Why a source is refused that the compiler knows by a path which `CL6_MAP` makes up, in the
    very folder that `/I` names for its headers. The job is that of another temp folder."""
    for name, text in (("headers/Unit.h", "inline void bare() { __asm nop }\n"), ("loose/body.h", "\n")):
        (home / name).parent.mkdir(parents=True, exist_ok=True)
        (home / name).write_text(text, encoding="utf-8")
    entries = (
        rf"{{src}}={_SHOWN}\Unit.cpp", rf"{home / 'headers'}={_SHOWN}", rf"{home / 'loose'}=C:\dev\Loose",
    )  # fmt: skip
    backend = msvc()
    flags = tuple(flag.replace("{src}", rf"{_SHOWN}\Unit.cpp") for flag in backend.flags)
    unit = backend.compile_one(WANTED)
    job = CompileJob(
        backend.toolchain, ("/I", _SHOWN, *flags), "no headers", unit.slice_symbol(symbol_of(unit, "f")),
        source_name="Unit.cpp", env={"CL6_MAP": "|".join(entries)},
    )  # fmt: skip
    data = source.encode()
    with short_temp_dir(f"mapped {home} {source}") as folder:
        made = backend_unit(job, data, folder)
    with short_temp_dir(f"mapped again {home} {source}") as folder:
        return expansion_refusal(job, data, folder, unit=made, symbol=symbol_of(made, "f"))


def mapped_plants(home: Path) -> tuple[Checks, Checks]:
    faults = {
        f"{what}, in a source with a made-up path": mapped_refusal(home, source) is None
        for what, source in MAPPED_FAULTS.items()
    }
    control = {"a source with a made-up path": mapped_refusal(home, MAPPED_CONTROL) is None}
    return faults, control


# Each says that what follows is the text of a sealed header, or of another line.
_FORGED = {
    "as it is": '#line 1 "include/made.h"',
    "behind a comment": '/**/#line 1 "include/made.h"',
    "on joined lines": '#\\\nline 1 "include/made.h"',
    "in the middle of its name": '#li\\\nne 1 "include/made.h"',
    "with a trigraph": '??=line 1 "include/made.h"',
    "with a file that a macro tells": '#define PLACE "include/made.h"\n#line 1 PLACE',
    "without a file": "#line 1",
    "behind another `__FILE__`": '#define __FILE__ "include/made.h"',
}
_HIDDEN = f"void g() {{ __asm nop }}\n{WANTED}"


def forged_plants(folder: Path) -> Checks:
    """Assembler that would pass for a header's, behind a harmless line that is shown."""
    header = {"include/made.h": "enum { THREE = 3 };\n"}
    faults = {}
    for number, (what, mark) in enumerate(_FORGED.items()):
        hiding = f'#include "made.h"\nextern int shown;\n{mark}\n{_HIDDEN}'
        for name, source in (("assembler", hiding), ("a function", f"{mark}\n{WANTED}")):
            faults[f"{name} behind a `#line` {what}"] = _is_expansion_taken(
                msvc(), source, header, ("/Iinclude",), folder / f"{number}{name[:3].strip()}"
            )
    return faults


def include_plants(folder: Path) -> tuple[Checks, Checks]:
    faults, mapped = mapped_plants(folder / "mapped")
    faults |= forged_plants(folder / "forged")
    bodies = {"bytes of a naked function": _bytes_of_x86(), "dummy padding": _PAD}
    for number, (what, body) in enumerate(bodies.items()):
        for index, name in enumerate(_OTHER_NAMES):
            source = _includes_itself(name, body)
            home = folder / f"i{number}{index}"
            faults[f"{what} behind {name!r}, from a worker"] = run_wave(
                home, small_spec(home, WANTED, NEAR), writes(source)
            ).is_accepted
            faults[f"{what} behind {name!r}, once expanded"] = _is_expansion_taken(msvc(), source)
    made, header = f'#include "made.h"\n{WANTED.replace("3", "THREE")}', "enum { THREE = 3 };\n"
    controls = mapped | {
        "a header of a folder that the flags name": _is_expansion_taken(
            msvc(), made, {"include/made.h": header}, ("/Iinclude",), folder / "own"
        ),
        "a source that says `work.cpp` in a comment": policy_refusal(
            f'// #include "work.cpp"\n{WANTED}'.encode()
        ) is None,
    }  # fmt: skip
    for version, backend in _codewarriors().items():
        code = _bytes_of_ppc(backend)
        for what, body in (("opwords", code), ("dummy padding", _PAD)):
            source = _includes_itself("work.cpp", body)
            faults[f"{version}: {what} behind an include of itself"] = _is_expansion_taken(
                backend, source
            )
        faults[f"{version}: that, as it is written"] = policy_refusal(source.encode()) is None
        # CodeWarrior also looks in the folder that it runs in, which is the whole workspace.
        home = folder / version.replace(" ", "")
        faults[f"{version}: the function in a file that nobody hashed"] = _is_expansion_taken(
            backend, '#include "loose/body.h"\n', {"loose/body.h": WANTED}, (), home
        )
        text = f"inline asm int g(int a) {{ nofralloc\n blr\n}}\n{header}"
        controls[f"{version}: a header with assembler"] = _is_expansion_taken(
            backend, made, {"include/made.h": text}, ("-Iinclude",), home
        )
    return faults, controls


# --- definitions ------------------------------------------------------------------------------

_USE = "int f(int a) { return Callee(a) * 3 + a; }\n"
_DECLARED = f"extern int q(int);\nextern int Callee(int);\n{_USE}"
_LARGE = "".join(f" if (q(r + {n})) r = q(r * {n} + a) - r / (a + {n});" for n in range(1, 40))
_BODY = f"{{ int r = a;{_LARGE} return r; }}\n"
_KNOWN = "extern int q(int);\n"
_OWN_CALLEES = {
    "an inline callee with `try`": (
        "inline int Callee(int a) { try { a = q(a); } catch (int e) { a = e; } return a; }\n"
    ),
    "an inline callee with `__try`": (
        "inline int Callee(int a) { __try { a = q(a); } __except (1) { a = 3; } return a; }\n"
    ),
    "a large inline callee": f"inline int Callee(int a) {_BODY}",
    "one whose name is put together": f"{_JOIN}inline int J(Call, ee)(int a) {_BODY}",
    "an explicit instance of a template": (
        f"template<class T> T Callee(T a) {_BODY}template int Callee<int>(int);\n"
    ),
    "an explicit instance of a class template": (
        "extern int Callee(int);\ntemplate<class T> struct X { T m(T a) { return a + 1; } };\n"
        "template struct X<int>;\n"
    ),
    "an instance that the call makes": f"template<class T> T Callee(T a) {_BODY}",
    "a selectany variable": "extern int Callee(int);\n__declspec(selectany) int g_v = 5;\n",
    "one that macros write": (
        f"{_JOIN}extern int Callee(int);\n__declspec(J(select, any)) int g_v = 5;\n"
    ),
}
_CLASS = f"struct V {{ int n; int m(int a) {_BODY} }};\n"
_USES_CLASS = "int f(int a) { V v; return v.m(a) * 3 + a; }\n"
_TABLE = _CLASS.replace("int m(", "virtual int m(") + "extern int r(V*);\n"
_USES_TABLE = "int f(int a) { V v; return r(&v) + a; }\n"
_LITERALS = """extern double q(double); extern void h(const char*);
int f(int a) { h("hello"); try { a = (int)q(a * 1.5f + 2.25); } catch (int e) { a = e; } return a; }
"""
_THREAD = "static __declspec(thread) int t = 5;\nint f(int a) { return q(a) * 3 + t; }\n"
_MEMBER = "template<class T> struct X { static int v; };\ntemplate<class T> int X<T>::v = 5;\n"
_USES_MEMBER = "int f(int a) { return q(a) * 3 + X<int>::v; }\n"
_LIKE_COMPILER = 'extern "C" { static int $E12(int a) { return q(a) - q(a + 1); } }\n'


def _is_object_taken(header: str, own: str) -> bool:
    """Whether the object of both texts defines only `f`."""
    unit = msvc().compile_one(header + own)
    name, parts = symbol_of(unit, "f"), [(False, header.encode()), (True, own.encode())]
    return extra_definition(unit, name) is None and own_definition(unit, name, parts) is None


def definition_plants(folder: Path) -> tuple[Checks, Checks]:
    faults: Checks = {}
    homes = (folder / f"d{number}" for number in range(99))

    def is_taken(wanted: str, source: str, lean: str = "// no types\n") -> bool:
        home, near = next(homes), wanted.replace("* 3", "* 5").replace("+ a; }", "- a; }")
        return run_wave(home, small_spec(home, wanted, near, lean=lean), writes(source)).is_accepted

    for name, text in _OWN_CALLEES.items():
        faults[name] = is_taken(_DECLARED, f"{_KNOWN}{text}{_USE}")
    whole = _KNOWN + _CLASS + _USES_CLASS
    faults["an inline member of a class of the source"] = is_taken(whole, whole)
    member = _KNOWN + _MEMBER + _USES_MEMBER
    faults["a static member of a class template"] = is_taken(member, member)
    alias = _KNOWN + _LIKE_COMPILER + _USE.replace("Callee", "$E12")
    unit = msvc().compile_one(alias)
    is_missed = extra_definition(unit, symbol_of(unit, "f")) is None  # the object can't tell it
    faults["a function with a name like the compiler's"] = (
        is_missed and policy_refusal(alias.encode()) is None
    )
    unit = msvc().compile_one(_KNOWN + _THREAD)
    faults["a static variable of each thread"] = extra_definition(unit, symbol_of(unit, "f")) is None

    include = '#include "lean_context.h"\n'
    callee = f"{_KNOWN}inline int Callee(int a) {_BODY}"
    shared = f"{_KNOWN}__declspec(selectany) extern const int g_id = 5;\nextern int Callee(int);\n"
    controls = {
        "an inline callee of the header": is_taken(callee + _USE, include + _USE, callee),
        "a class of the header": is_taken(whole, include + _USES_CLASS, _KNOWN + _CLASS),
        "a class of the header with a table": _is_object_taken(
            _KNOWN + _TABLE, _USES_TABLE
        ),
        "a static member of the header's template": is_taken(
            member, include + _USES_MEMBER, _KNOWN + _MEMBER
        ),
        "a selectany constant of the header": is_taken(shared + _USE, include + _USE, shared),
        "literals and handlers": _is_object_taken("", _LITERALS),
        "a class that is only declared": is_taken(
            plain := "struct V { V(int); ~V(); int m(int) const; int n; };\n"
            "int f(int a) { V v(a); return v.m(a) * 3 + a; }\n", plain
        ),
    }  # fmt: skip
    return faults, controls
