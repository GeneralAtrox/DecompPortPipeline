"""A small Windows program for the plants, compiled and linked by Visual C++ 6.5 in a temp folder. It
has what real programs have: members and virtuals, floats, a switch, exception frames, `static` and
unnamed-namespace variables, start-up code and a use of `__FILE__`. Nothing here runs it."""
from __future__ import annotations

import json
import os
import struct
import subprocess
from collections.abc import Mapping
from pathlib import Path

from core.run_scope import compiler_timeout
from core.worker.sandbox_exec import SandboxExec
from matching.doctor.doctor_fixtures import MSVC_ROOT
from projects.msvc.layout import split_command

TOOLS = MSVC_ROOT / "6.5"
_TIMEOUT_S = 60
_FLAGS = (
    r'/nologo /TP /O2 /Gr /GX /DLEVELS=4 /FIshape.h /YXshape.h "/I{root}\include" /Zi '
    r'"/Fd{build}\\" "/Fp{build}\x.pch"'
)

HEADER = """#ifndef SHAPE_H
#define SHAPE_H
struct Shape {
    int w, h;
    Shape(int a, int b);
    virtual ~Shape();
    virtual int area();
    int scale(int k);
};
struct Node {
    int v;
    virtual ~Node() {}
};
int lookup(int k);
int guard(int n);
int total();
const char* where();
float mix(float a, float b);
float lean(float a);
int once();
int pick(int a, int b);
int cap(int k);
#endif
"""
SHAPE = """namespace {
int hidden[LEVELS];
int twist(int v) { return v * 3 + hidden[v & 3]; }
}
static int calls;
static int last;
static Shape unit(1, 2);
Shape::Shape(int a, int b) : w(a), h(b) { ++calls; }
Shape::~Shape() { --calls; }
int Shape::area() { ++calls; return w * h; }
int Shape::scale(int k)
{
    last = k;
    calls += 2;
    hidden[k & 3] = k;
    return (w + h) * k - twist(k) + unit.w;
}
int total() { return calls * 16 - last + hidden[1]; }
"""
TABLE = """static float bias = 1.5f;
static int odd;
int lookup(int k)
{
    switch (k) {
    case 0: return total();
    case 1: return guard(k);
    case 2: return 77;
    case 3: return k * total();
    case 4: return -4;
    case 5: return total() - 9;
    }
    return 0;
}
int guard(int n)
{
    Shape shape(n, 2);
    return shape.scale(n) + shape.area();
}
float mix(float a, float b) { return a * 0.25f + b * bias; }
float lean(float a) { return a - bias; }
int once() { return ++odd; }
int pick(int a, int b) { return b < a ? b : a; }
int cap(int k) { return pick(k, 9); }
int unused(int k) { return pick(k, 5) + k; }
const char* where() { return __FILE__; }
"""
START = """Node node;
extern "C" int _fltused = 0;
extern "C" int __cdecl atexit(void (__cdecl*)()) { return 0; }
extern "C" int __cdecl __CxxFrameHandler() { return 0; }
void __cdecl operator delete(void*) {}
extern "C" int __cdecl start() { return lookup(3) + (int)where() + (mix(1, 2) > lean(3)) + once() + cap(4); }
"""
SOURCES = {"shape": SHAPE, "table": TABLE, "start": START}


def _absolute_symbol(name: str) -> bytes:
    """An object that only gives a name the value 0, as the C run-time does with `__except_list`."""
    text = name.encode() + b"\0"
    header = struct.pack("<HHIIIHH", 0x14C, 0, 0, 20, 1, 0, 0)
    symbol = struct.pack("<IIIhHBB", 0, 4, 0, -1, 0, 2, 0)
    return header + symbol + struct.pack("<I", 4 + len(text)) + text


def _run(*command: str, folder: Path) -> None:
    env = {k: v for k, v in os.environ.items() if k.upper() not in ("CL", "INCLUDE", "LIB", "LINK")}
    env["PATH"] = f"{TOOLS}{os.pathsep}{env.get('PATH', '')}"
    done = SandboxExec.run(
        command, cwd=folder, env=env, capture_output=True, stdin=subprocess.DEVNULL,
        timeout=compiler_timeout(_TIMEOUT_S), check=False,
    )  # fmt: skip
    if done.returncode:
        raise RuntimeError(f"{command[0]}: {done.stdout.decode('mbcs', 'replace')[-400:]}")


def has_tools() -> bool:
    return all((TOOLS / name).is_file() for name in ("cl.exe", "link.exe", "c1xx.dll", "c2.dll"))


def build_project(root: Path, sources: Mapping[str, str] = SOURCES, more: str = "", *link: str) -> Path:
    """Writes the project below `root`, builds it, and gives the linked program. The object of
    `src/ai/util.cpp` is `ai_util.obj`. `more` are flags of the compiler, `link` those of the linker."""
    build = root / "build"
    for folder in ("include", "src", "build"):
        (root / folder).mkdir(parents=True)
    (root / "include/shape.h").write_text(HEADER, encoding="ascii")
    rows = [{"directory": str(build), "file": str(root / "app.rc"), "command": "rc.exe /fo app.res app.rc"}]
    for name, text in sources.items():
        source = root / f"src/{name}.cpp"
        source.parent.mkdir(exist_ok=True)
        name = name.replace("/", "_")
        source.write_text(text, encoding="ascii")
        flags = f"{_FLAGS.format(root=root, build=build)} {more}".strip()
        command = rf'"{TOOLS}\cl.exe" {flags} "/Fo{name}.obj" /c "{source}"'
        rows.append({"directory": str(build), "file": str(source), "command": command, "output": f"{name}.obj"})
        _run(str(TOOLS / "cl.exe"), *split_command(flags), f"/Fo{name}.obj", "/c", str(source), folder=build)
    (build / "compile_commands.json").write_text(json.dumps(rows), encoding="utf-8")
    (build / "zero.obj").write_bytes(_absolute_symbol("__except_list"))
    objects = [f"{name}.obj" for name in (*(name.replace("/", "_") for name in sources), "zero")]
    _run(
        str(TOOLS / "link.exe"), "/nologo", "/nodefaultlib", "/entry:start", "/subsystem:console",
        "/machine:ix86", "/opt:ref", "/out:shapes.exe", "/map:shapes.map", *link, *objects, folder=build,
    )  # fmt: skip
    return build / "shapes.exe"
