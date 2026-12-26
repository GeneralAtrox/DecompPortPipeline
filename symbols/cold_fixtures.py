"""Two small programs whose classes and signatures are known, built for the plants of `cold_plants`.

Visual C++ 6 compiles and links them inside a temp folder: one with RTTI, one without. They are only
ever read. Nothing here starts them, and they could do nothing: they import no function.
"""
from __future__ import annotations

import os
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

import pefile

from core.run_scope import compiler_timeout
from formats import BinaryImage
from matching.doctor_fixtures import MSVC_ROOT
from symbols.cold_eval import load_stripped
from symbols.cold_truth import Truth
from symbols.debug_readers import read_debug_file

COMPILER = MSVC_ROOT / "6.5/cl.exe"
_TIMEOUT_S = 60.0

# Each `#ifdef` makes a program that differs from the plain one in one thing.
SOURCE = """
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;

extern "C" int _fltused = 0;
static char arena[0x4000];
static uint32_t arena_used;
uint32_t ticks;

void* __cdecl operator new(uint32_t size) {
    void* place = arena + arena_used;
    arena_used += size;
    return place;
}
void __cdecl operator delete(void* place) { if (place) ticks++; }

#ifdef WITH_RTTI
class type_info {
public:
    virtual ~type_info();
};
type_info::~type_info() { ticks++; }
#endif

class Unit {
public:
    Unit(uint32_t number);
    virtual ~Unit();
    virtual void Tick(float step);
    virtual uint32_t Kind();
    float speed;
    uint32_t id;
};

class Tank : public Unit {
public:
    Tank(void* commander);
    virtual ~Tank();
    virtual void Tick(float step);
    virtual uint32_t Kind();
    uint8_t Damage(uint32_t amount, uint32_t kind);
    double range;
    uint8_t armed;
    uint16_t ammo;
#ifdef OTHER_OFFSET
    uint32_t inserted;
#endif
#ifdef OTHER_TYPE
    float flags;
#else
    uint32_t flags;
#endif
    void* owner;
#ifdef OTHER_SIZE
    uint32_t unused[2];
#endif
};

Unit::Unit(uint32_t number) { speed = 1.5f; id = number; }
Unit::~Unit() { id = 0; }
void Unit::Tick(float step) { speed = speed + step; }
uint32_t Unit::Kind() { return id + ticks; }

Tank::Tank(void* commander) : Unit(7) {
    range = 12.25;
    armed = 1;
    ammo = 40;
#ifdef OTHER_TYPE
    flags = flags * 2.5f;
#else
    flags = ticks | 4;
#endif
    owner = commander;
}
Tank::~Tank() { owner = 0; }
void Tank::Tick(float step) {
    range = range - step * speed;
    if (armed) ammo--;
    ((Unit*)owner)->Tick(step);
}
uint32_t Tank::Kind() { return id * 3 + 1; }
uint8_t Tank::Damage(uint32_t amount, uint32_t kind) {
    armed = (uint8_t)(amount > id + kind);
    return armed;
}

#ifdef OTHER_CONVENTION
uint32_t __cdecl AddThree(uint32_t a, uint32_t b, uint32_t c) { return a * b + c + ticks; }
#elif defined(OTHER_COUNT)
uint32_t __stdcall AddThree(uint32_t a, uint32_t b) { return a * b + ticks; }
#else
uint32_t __stdcall AddThree(uint32_t a, uint32_t b, uint32_t c) { return a * b + c + ticks; }
#endif
uint32_t __fastcall MixThree(uint32_t a, uint32_t b, uint32_t c) { return (a ^ b) * c; }
float __cdecl Blend(float a, float b) { return a * 0.25f + b * 0.75f; }
void __cdecl Count(uint32_t by) { ticks += by; }

Tank* first;
float blended;
extern "C" void __cdecl Start() {
    first = new Tank(arena);
    first->Tick(0.5f);
    ticks = first->Damage(ticks, 3);
#ifdef OTHER_COUNT
    ticks = AddThree(ticks, 2);
#else
    ticks = AddThree(ticks, 2, 3);
#endif
    ticks = MixThree(ticks, 5, 6);
    blended = Blend(blended, 2.0f);
    Count(9);
}
"""

VARIANTS = {  # what it changes, and the difference that has to be found for it
    "OTHER_OFFSET": ("offset", "Tank fields"),
    "OTHER_TYPE": ("field type", "Tank fields"),
    "OTHER_SIZE": ("size", "Tank size"),
    "OTHER_CONVENTION": ("calling convention", "AddThree: ('__cdecl', 12"),
    "OTHER_COUNT": ("argument count", "AddThree: ('__stdcall', 8"),
}


@dataclass(frozen=True)
class Expected:
    """A class as the source has it: `sizeof`, its base, vtable length, and its fields."""

    size: int
    base: str | None
    slots: int
    fields: dict[int, str]


_UNIT = {4: "float", 8: "uint32_t"}
CLASSES = {
    "Unit": Expected(0x0C, None, 3, _UNIT),
    "Tank": Expected(0x28, "Unit", 3, _UNIT | {
        0x10: "double", 0x18: "uint8_t", 0x1A: "uint16_t", 0x1C: "uint32_t", 0x20: "void*",
    }),
}  # fmt: skip
# function: convention, bytes of arguments on the stack, result
SIGNATURES = {
    "AddThree": ("__stdcall", 12, "uint32_t"),
    "MixThree": ("__fastcall", 4, "uint32_t"),
    "Blend": ("__cdecl", 8, "float"),
    "Count": ("__cdecl", 4, "void"),
    "Damage@Tank": ("__thiscall", 8, "uint8_t"),
    "Tick@Tank": ("__thiscall", 4, "void"),
    "Kind@Tank": ("__thiscall", 0, "uint32_t"),
}


@dataclass(frozen=True)
class Probe:
    """`names` has the address of each function and vtable. The synthesizer gets `image` alone."""

    path: Path
    image: BinaryImage
    names: dict[str, int]
    truth: Truth


class ProbeFailed(RuntimeError):
    """The compiler or linker did not start, or did not take the source."""


def has_tools() -> bool:
    names = ("cl.exe", "link.exe", "c1xx.dll", "c2.dll")
    return all(COMPILER.with_name(name).is_file() for name in names)


def _run(command: Sequence[str | Path], folder: Path, result: Path) -> None:
    environment = {"SystemRoot": os.environ.get("SystemRoot", "C:/Windows"), "TMP": str(folder),
                   "TEMP": str(folder), "PATH": str(COMPILER.parent)}  # fmt: skip
    log = folder / "build.log"
    try:
        with open(log, "wb") as output:
            code = subprocess.run(
                [str(part) for part in command], cwd=folder, env=environment,
                stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                timeout=compiler_timeout(_TIMEOUT_S), shell=False, check=False,
            ).returncode  # fmt: skip
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ProbeFailed(f"{command[0]}: {error}") from error
    if code or not result.is_file():
        text = log.read_bytes().decode("latin-1")
        raise ProbeFailed(f"{Path(command[0]).name}: exit code {code}: {text[-600:]}")


def build_probe(
    parent: Path, with_rtti: bool, *defines: str, incremental: bool = False, source: str = SOURCE,
    options: Sequence[str] = ("/O2", "/Ob1"),
) -> Probe:  # fmt: skip
    """Compile and link the source in a folder of its own below `parent`, and read the result."""
    link = "/INCREMENTAL:YES" if incremental else "/INCREMENTAL:NO"
    folder = parent / "_".join(["rtti" if with_rtti else "plain", link[13:], *defines]).lower()
    folder.mkdir()
    (folder / "probe.cpp").write_text(source, encoding="ascii")
    marks = [*defines, *(["WITH_RTTI"] if with_rtti else [])]
    _run([COMPILER, "/nologo", "/c", *options, "/Zi", "/X", "/GR" if with_rtti else "/GR-",
          *(f"/D{mark}" for mark in marks), "/Fdtypes.pdb", "/Foprobe.obj", "probe.cpp"],
         folder, folder / "probe.obj")  # fmt: skip
    program, symbols = folder / "probe.exe", folder / "probe.pdb"
    _run([COMPILER.with_name("link.exe"), "/nologo", "/NODEFAULTLIB", "/ENTRY:Start",
          "/SUBSYSTEM:WINDOWS", link, "/OPT:NOREF", "/OPT:NOICF", "/DEBUG", "/DEBUGTYPE:CV",
          f"/PDB:{symbols.name}", f"/OUT:{program.name}", "probe.obj"], folder, program)  # fmt: skip
    with pefile.PE(str(program), fast_load=True) as pe:
        base_va = pe.OPTIONAL_HEADER.ImageBase
    found = read_debug_file(symbols)
    names = {}
    for symbol in found.symbols:  # "?Tick@Tank@@UAEXM@Z" is "Tick@Tank", its vtable "??_7Tank"
        names[symbol.name.partition("@@")[0].removeprefix("?")] = symbol.va + base_va
    return Probe(program, load_stripped(program), names, Truth(found, base_va))


def with_word(probe: Probe, path: Path, va: int, value: int) -> BinaryImage:
    """The program with one dword changed, written to `path` and read again."""
    data = bytearray(probe.path.read_bytes())
    with pefile.PE(data=bytes(data), fast_load=True) as pe:
        at = pe.get_offset_from_rva(va - pe.OPTIONAL_HEADER.ImageBase)
    if data[at : at + 4] != probe.image.read_va(va, 4):
        raise ProbeFailed(f"0x{va:08X} is not at 0x{at:X} of the file")
    data[at : at + 4] = value.to_bytes(4, "little")
    path.write_bytes(data)
    return load_stripped(path)
