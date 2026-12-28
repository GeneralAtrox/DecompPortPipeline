"""Faults in headers that an earlier canary and an earlier lean proof let through, on a small
project of their own. They run with the mock compiler and with a real one."""
from __future__ import annotations

import os
import shutil
from collections.abc import Callable, Iterable
from pathlib import Path

from core.headers.compile import HeaderCompiler
from core.headers.index import HeaderTree
from core.headers.requests import apply_batch_canary
from core.headers.snapshot import (
    PchSource,
    SnapshotError,
    compile_against_snapshot,
    create_snapshot,
    frozen,
    load_snapshot,
)
from core.headers.sources import HeaderSources
from core.headers.lean_proof import prove_lean
from core.headers.lean_select import select_lean_context
from core.schema import ChangeEvidence, HeaderChangeRequest
from core.stamp import short_temp_dir
from formats import load_object
from matching.multi_ver import CompileError, CompileJob

PCH = "Pch.h"
HEADERS = {
    PCH: '#pragma once\n#include "Layout.h"\n',
    "Layout.h": """#pragma once
#include "Extra.h"
typedef unsigned char uint8_t;

class Hidden
{
public:
	int   Count;
	short pad_0x4;
private:
	char Secret; /* 0x6 */
	int  First;
	float Second;
};

class Over
{
public:
	virtual void A();
	virtual void A(int how);
	virtual void X();
	int Kept;
};

class Base
{
public:
	virtual void Draw();
	int Colour;
};
class Derived : public Base
{
public:
	virtual void Draw();
	virtual void Paint();
};

class Root
{
public:
	virtual void Go() = 0;
	int Speed;
};
class Idea : public Root /* abstract; a double in it only shows in the size of others */
{
public:
	char field_0x8[8];
};
class Real : public Idea
{
public:
	virtual void Go();
	int Extra; /* 0x10 */
};
class Holder
{
public:
	Real Held;
	int  Behind;
};

class Camera
{
public:
	float FieldOfView;
	int   FieldList;
	int   field_0x8;
	int   pad_0xc;
	int   unk_0x10;
	int   _pad5;
	int   reserved_6;
	int   field_7;
};

class Thing
{
public:
	uint8_t Flags; /* three unused bytes follow */
	int     Age;
	unsigned int Low : 3;
	unsigned int High : 5;
protected:
	virtual void One();
	virtual void Two();
private:
	int   Wood;
	float Food;
};
""",
    "Extra.h": "#pragma once\nstruct Extra { int A; int B; };\n",
    "Loose.h": "#pragma once\nstruct Loose { int A; };\n",
    "stddef.h": "#pragma once\ntypedef unsigned int size_t;\n"
    "#define offsetof(s, m) (size_t)&(((s*)0)->m)\n",
}
MakeCompiler = Callable[[Path, str, tuple[Path, ...], str], HeaderCompiler]


class LayoutProject:
    """The headers in a folder, with a snapshot. `extra` is a second folder of headers that only
    the compiler's flags name."""

    def __init__(self, folder: Path, make_compiler: MakeCompiler) -> None:
        self.folder, self.headers, self.extra = folder, folder / "src", folder / "extra"
        for name, text in HEADERS.items():
            home = self.headers if name in (PCH, "Layout.h") else self.extra
            home.mkdir(exist_ok=True)
            (home / name).write_text(text, encoding="utf-8")
        self.compiler = make_compiler(folder, "V1", (self.headers, self.extra), PCH)
        self.source = PchSource(self.compiler, "plant")
        self.waves = 0
        self.snapshot = self.freeze()

    def freeze(self) -> Path:
        self.waves += 1
        roots = [self.headers, self.extra]
        return create_snapshot(self.folder, f"layout{self.waves}-01", roots, [self.source])

    # --- the canary ---

    def takes(self, target: str, decl: str, offset: str, kind: str = "add_struct_field") -> bool:
        """Whether the canary makes a new wave of one request."""
        evidence = (ChangeEvidence("V1", "0x401000"),)
        request = HeaderChangeRequest("one", target, "?f@@YAXXZ", kind, target, decl, evidence, offset)
        return apply_batch_canary(self.folder, self.freeze(), [self.source], [request]).passed

    def takes_slot(self, target: str, decl: str, offset: str) -> bool:
        return self.takes(target, decl, offset, "fix_vtable_slot")

    # --- the lean proof ---

    def is_proven(self, unit: str, *lines: str, by: Iterable[str] = ()) -> bool:
        """Whether the unit's lean header passes with these neighbouring lines replaced."""
        tree = HeaderTree(HeaderSources([self.headers, self.extra]))
        context = select_lean_context(tree, unit)
        ready = frozen(self.snapshot, load_snapshot(self.snapshot), self.compiler)
        old, new = "\n".join(lines), "\n".join(by)
        text = context.text
        if lines:
            told = "\n".join(line.strip() for line in text.splitlines())
            assert told.count(old) == 1, (old, told)
            text = told.replace(old, new)
        return prove_lean(context, tree, ready, text).passed

    # --- the snapshot ---

    def job(self, source: bytes) -> CompileJob:
        """A compile whose target is what `source` gives with the project's own headers."""
        plain = self.compiler.without_pch()
        text = f'#include "{PCH}"\n'.encode() + source
        with short_temp_dir(f"layout target {self.folder}") as temp:
            unit = load_object(plain.runner(plain, text, temp), "V1")
        first = self.compiler
        target = unit.slice_symbol("_dp_slot_of_0")
        return CompileJob(first.toolchain, first.flags, "", target, env=first.env)

    def accepts(self, folder: Path, source: bytes, job: CompileJob, **options) -> bool:
        """Whether a compile against the snapshot is verified."""
        options.setdefault("compiler", self.compiler.runner)
        try:
            return compile_against_snapshot(folder, source, [job], **options).verified
        except SnapshotError:
            return False


SOURCE = b'extern "C" void dp_sink(int, ...);\nextern "C" void dp_slot_of_0() { dp_sink(0, &Base::Draw); }\n'


def swap_pch(folder: Path, other: Path) -> None:
    """Put another PCH in the place of the snapshot's, with its old time of change."""
    path = folder / load_snapshot(folder).pch[0].pch.path
    seen = path.stat()
    os.chmod(path, 0o644)
    shutil.copyfile(other, path)
    os.utime(path, ns=(seen.st_atime_ns, seen.st_mtime_ns))
    os.chmod(path, 0o444)


def _other_pch(p: LayoutProject) -> Path:
    """The PCH of a snapshot whose headers differ, though not in what `SOURCE` uses."""
    path = p.extra / "Extra.h"
    old = path.read_text(encoding="utf-8")
    path.write_text(old.replace("int B;", "int B; int C;"), encoding="utf-8")
    try:
        folder = p.freeze()
    finally:
        path.write_text(old, encoding="utf-8")
    return folder / load_snapshot(folder).pch[0].pch.path


def _swapped_before(p: LayoutProject) -> bool:
    folder, job = p.freeze(), p.job(SOURCE)
    swap_pch(folder, _other_pch(p))
    return p.accepts(folder, SOURCE, job)


def _swapped_during(p: LayoutProject) -> bool:
    folder, other = p.freeze(), _other_pch(p)
    kept = folder.parent / "kept.pch"
    shutil.copyfile(folder / load_snapshot(folder).pch[0].pch.path, kept)

    def runner(job, source: bytes, temp: Path) -> Path:
        swap_pch(folder, other)
        return p.compiler.runner(job, source, temp)

    return p.accepts(folder, SOURCE, p.job(SOURCE), compiler=runner)


def _escapes(p: LayoutProject) -> bool:
    """Whether a source may name a header by its full path past the snapshot."""
    path = (p.extra / "Loose.h").as_posix()
    source = f'#include "{path}"\n'.encode() + SOURCE
    try:
        return p.accepts(p.freeze(), source, p.job(SOURCE))
    except CompileError:
        return False


_SLOTS = ("virtual void One();", "virtual void Two();")
_PLACEHOLDERS = ("field_0x8", "pad_0xc", "unk_0x10", "_pad5", "reserved_6", "field_7")
Check = Callable[[LayoutProject], bool]
# Every one says whether it got through.
FAULTS: dict[str, Check] = {
    "a field that moves a private one": lambda p: p.takes("Hidden", "char Extra", "0x4"),
    "an overload that changes the order of slots": lambda p: p.takes_slot(
        "Over", "virtual void A(float how)", "0x8"
    ),
    "a base function renamed to another one of a derived class": lambda p: p.takes_slot(
        "Base", "virtual void Paint()", "0x0"
    ),
    "a field that aligns an abstract base": lambda p: p.takes("Idea", "double Weight", "0x8"),
    "a field in the place of FieldOfView": lambda p: p.takes("Camera", "int Other", "0x0"),
    "a field in the place of FieldList": lambda p: p.takes("Camera", "int Other", "0x4"),
    "swapped private fields": lambda p: p.is_proven(
        "Hidden", "int First;", "float Second;", by=("float Second;", "int First;")
    ),
    "swapped widths of bit fields": lambda p: p.is_proven(
        "Thing", "unsigned int Low : 3;", "unsigned int High : 5;",
        by=("unsigned int Low : 5;", "unsigned int High : 3;"),
    ),
    "swapped protected virtual functions": lambda p: p.is_proven("Thing", *_SLOTS, by=_SLOTS[::-1]),
    "a wider field in a hole": lambda p: p.is_proven(
        "Thing", "uint8_t Flags;", by=("unsigned short Flags;",)
    ),
    "a private field of another type": lambda p: p.is_proven(
        "Thing", "int Wood;", by=("float Wood;",)
    ),
    "a PCH swapped before a compile": _swapped_before,
    "a PCH swapped during a compile": _swapped_during,
    "a header outside the snapshot": _escapes,
}  # fmt: skip
CONTROLS: dict[str, Check] = {
    f"{name} replaced": lambda p, at=hex(8 + 4 * index): p.takes("Camera", "int Named", at)
    for index, name in enumerate(_PLACEHOLDERS)
}
CONTROLS |= {
    "a field in a private neighbour's hole": lambda p: p.takes("Hidden", "short Extra", "0x4"),
    "an overload renamed in its place": lambda p: p.takes_slot("Over", "virtual void Y()", "0x8"),
    "a function renamed to a new name": lambda p: p.takes_slot(
        "Derived", "virtual void Fill()", "0x4"
    ),
    "the true lean header of Hidden": lambda p: p.is_proven("Hidden"),
    "the true lean header of Thing": lambda p: p.is_proven("Thing"),
    "the true lean header of Over": lambda p: p.is_proven("Over"),
    "a compile against a whole snapshot": lambda p: p.accepts(p.freeze(), SOURCE, p.job(SOURCE)),
}
