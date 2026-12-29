"""Faults that the frozen headers, the lean proof and the canary must refuse, on a small project
made for this and the mock compiler."""
from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from core.cleanroom import MARKER, CleanRoomViolation
from core.codec import load_json_file
from core.filelock import write_json
from core.headers.compile import HeaderCompiler
from core.headers.index import HeaderTree
from core.headers.mock import mock_compiler, run_mock
from core.headers.promotion import Access, PromotionProof
from core.headers.requests import apply_batch_canary, enqueue_request, list_requests
from core.headers.snapshot import (
    MANIFEST,
    PchSource,
    compile_against_snapshot,
    create_snapshot,
    load_snapshot,
    next_wave_id,
    snapshot_root,
    verify_snapshot_intact,
)
from core.headers.sources import HeaderSources
from core.headers.hidden_plants import CONTROLS as HIDDEN_CONTROLS
from core.headers.hidden_plants import FAULTS as HIDDEN_FAULTS
from core.headers.hidden_plants import HiddenProject
from core.headers.layout_plants import CONTROLS as LAYOUT_CONTROLS
from core.headers.layout_plants import FAULTS as LAYOUT_FAULTS
from core.headers.layout_plants import LayoutProject
from core.headers.lean_proof import prove_lean
from core.headers.lean_select import select_lean_context
from core.headers.recheck_plants import CONTROLS as RECHECK_CONTROLS
from core.headers.recheck_plants import FAULTS as RECHECK_FAULTS
from core.headers.recheck_plants import RecheckProject
from core.run_scope import own_key
from core.schema import ChangeEvidence, HeaderChangeRequest
from core.stamp import short_temp_dir
from formats import load_object
from matching.multi_ver import CompileJob
from symbols.plant_report import PlantReport, judge_plants

BUILDS = ("V1", "V2")
_PCH = "Pch.h"
_HEADERS = {
    _PCH: '#include "Shape.h"\n#include "Box.h"\n',
    "Shape.h": """typedef unsigned char uint8_t;
class Canvas;
class Shape
{
public:
	virtual ~Shape();
	virtual void Draw(Canvas* canvas);
	virtual int Area();
	int     Id;      /* 0x4 */
	uint8_t Visible; /* 0x8, three unused bytes follow */
	float   Scale;   /* 0xc */
};
""",
    "Box.h": """#include "Shape.h"
struct Point { short X; short Y; };
class Box : public Shape
{
public:
	virtual int Area();
	virtual void Open(int how);
	Point   Corner;
	Canvas* Target;
	int     field_0x18;
	int     Sizes[4];
};
""",
}


def request(
    name: str, decl: str, offset: str | None, target: str = "Shape", kind: str = "add_struct_field"
) -> HeaderChangeRequest:
    evidence = (ChangeEvidence(BUILDS[0], "0x401000"),)
    return HeaderChangeRequest(name, "Box", "?f@@YAXXZ", kind, target, decl, evidence, offset)


class _Project:
    """The small project in a folder, with one finished snapshot."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.headers = folder, folder / "src"
        self.headers.mkdir()
        for name, text in _HEADERS.items():
            (self.headers / name).write_text(text, encoding="utf-8")
        self.compilers = [mock_compiler(folder, b, self.headers, _PCH) for b in BUILDS]
        self.sources = [PchSource(compiler, "mock") for compiler in self.compilers]
        self.wave = 0
        self.snapshot = self.new_snapshot()

    def new_snapshot(self) -> Path:
        self.wave += 1
        name = f"plant{self.wave}-01"
        return create_snapshot(self.folder, name, [self.headers], self.sources)

    # --- snapshots ---

    def survives(self, damage: Callable[[Path], None]) -> bool:
        """Whether a damaged snapshot still counts as intact."""
        folder = self.new_snapshot()
        damage(folder)
        return bool(verify_snapshot_intact(folder))

    def pch(self, folder: Path) -> Path:
        return folder / load_snapshot(folder).pch[0].pch.path

    def can_freeze(self, root: Path, prebuilt: Path | None = None) -> bool:
        self.wave += 1
        sources = [replace(self.sources[0], prebuilt=prebuilt)]
        try:
            create_snapshot(self.folder, f"plant{self.wave}-01", [root], sources)
        except CleanRoomViolation:
            return False
        return True

    def compiles_untouched(self, compiler: Callable[..., Path]) -> bool:
        source = b'#include "Box.h"\nvoid dp_slot_of_0() { dp_sink(0, &Box::Open); }\n'
        with short_temp_dir(f"plant target {self.folder}") as temp:
            unit = load_object(run_mock(self.compilers[0].without_pch(), source, temp), BUILDS[0])
        first = self.compilers[0]
        job = CompileJob(first.toolchain, first.flags, "", unit.slice_symbol("_dp_slot_of_0"))
        done = compile_against_snapshot(self.snapshot, source, [job], compiler=compiler)
        return done.verified and not done.pch_rebuilds

    # --- the lean header ---

    def is_proven(self, old: str = "", new: str = "") -> bool:
        """Whether the lean header of `Box` passes with one text replaced."""
        tree = HeaderTree(HeaderSources([self.headers]))
        context = select_lean_context(tree, "Box")
        assert old in context.text
        ready = replace(self.compilers[0], flags=self._with_frozen_pch())
        return prove_lean(context, tree, ready, context.text.replace(old, new, 1)).passed

    def _with_frozen_pch(self) -> tuple[str, ...]:
        pch = self.pch(self.snapshot)
        flags = self.compilers[0].flags
        return tuple(f"/Fp{pch}" if flag.startswith("/Fp") else flag for flag in flags)

    # --- requests ---

    def is_minted(self, *requests: HeaderChangeRequest, limit_s: float = 30.0) -> bool:
        """Whether the canary makes a new wave. The old one has to be the same either way."""
        folder = self.new_snapshot()
        result = apply_batch_canary(self.folder, folder, self.sources, requests, limit_s=limit_s)
        assert verify_snapshot_intact(folder)
        next_one = snapshot_root(self.folder) / next_wave_id(folder.name)
        assert next_one.exists() == result.passed
        return result.passed and bool(verify_snapshot_intact(next_one))


def _write(path: Path, data: bytes) -> None:
    os.chmod(path, 0o644)
    path.write_bytes(data)
    os.chmod(path, 0o444)


def _flip(path: Path) -> None:
    data = bytearray(path.read_bytes())
    data[-2] ^= 1
    _write(path, bytes(data))


def _edit_manifest(folder: Path) -> None:
    data = load_json_file(folder / MANIFEST)
    data["pch"][0]["cflags"].append("/Zp1")
    os.chmod(folder / MANIFEST, 0o644)
    write_json(folder / MANIFEST, data)
    os.chmod(folder / MANIFEST, 0o444)


def run_header_plants(folder: Path | None = None) -> PlantReport:
    """`folder` is an empty one to work in; without it a short temp folder is used."""
    if folder is None:
        with short_temp_dir(own_key("header plants")) as temp:
            return run_header_plants(temp)
    project = _Project(folder)
    marked = folder / "marked"
    marked.mkdir()
    (marked / MARKER).write_text("truth only", encoding="utf-8")
    (marked / "Truth.h").write_text("class Truth;\n", encoding="utf-8")
    (marked / "Truth.pch").write_bytes(b"pch")

    def rebuilds(job, source: bytes, temp: Path) -> Path:
        """A compiler that writes the PCH again, with the same content."""
        pch = Path(next(flag for flag in job.flags if flag.startswith("/Fp"))[3:])
        os.chmod(pch, 0o644)
        os.utime(pch, ns=(1, 1))
        os.chmod(pch, 0o444)
        return run_mock(job, source, temp)

    good = request("good", "uint8_t Dirty", "0x9")
    slot = {"kind": "fix_vtable_slot"}
    p = project
    faults = {
        "a new field that is too wide for its hole": p.is_minted(
            request("wide", "int Dirty", "0x9")
        ),
        "a new field where there is no hole": p.is_minted(request("shift", "int Extra", "0x5")),
        "a new field behind the last one": p.is_minted(request("end", "int Extra", "0x10")),
        "a placeholder replaced by a wider field": p.is_minted(
            request("double", "double Weight", "0x18", "Box")
        ),
        "a new field on top of a named one": p.is_minted(request("top", "int Other", "0x4")),
        "one bad request among good ones": p.is_minted(good, request("bad", "int Extra", "0x5")),
        "a virtual function renamed away from its override": p.is_minted(
            request("slot", "virtual int Surface()", "0x8", **slot)
        ),
        "a slot that the class does not add": p.is_minted(
            request("none", "virtual int Surface()", "0x40", **slot)
        ),
        "a canary without time": p.is_minted(good, limit_s=0.0),
        "a changed byte in a PCH": p.survives(lambda f: _flip(p.pch(f))),
        "a changed header in the copy": p.survives(lambda f: _flip(f / "headers/src/Box.h")),
        "a deleted PCH": p.survives(lambda f: (os.chmod(p.pch(f), 0o644), p.pch(f).unlink())),
        "a PCH that can be written": p.survives(lambda f: os.chmod(p.pch(f), 0o644)),
        "a file added beside a PCH": p.survives(
            lambda f: p.pch(f).with_name("other.pch").write_bytes(b"x")
        ),
        "changed flags in the manifest": p.survives(_edit_manifest),
        "a PCH written again during a compile": p.compiles_untouched(rebuilds),
        "headers of a clean-room project": p.can_freeze(marked),
        "a PCH of a clean-room project": p.can_freeze(p.headers, marked / "Truth.pch"),
        "a field of the wrong size in a lean header": p.is_proven("float Scale", "double Scale"),
        "two swapped fields in a lean header": p.is_proven("short X;\nshort Y;", "short Y;\nshort X;"),
        "a missing virtual function in a lean header": p.is_proven("virtual int Area();", ""),
        "a missing field in a lean header": p.is_proven("Canvas* Target;", ""),
    }
    controls = {
        "a field in a hole": p.is_minted(good),
        "a named placeholder": p.is_minted(request("named", "int Weight", "0x18", "Box")),
        "a corrected virtual function": p.is_minted(
            request("open", "virtual void Unlock(int how)", "0xc", "Box", **slot)
        ),
        "declarations before a class": p.is_minted(
            request("count", "class Unused", None, kind="decl_count_window")
        ),
        "an untouched snapshot": p.survives(lambda f: None),
        "a compile that only reads the PCH": p.compiles_untouched(run_mock),
        "the true lean header": p.is_proven(),
        "headers of an ordinary project": p.can_freeze(p.headers),
    }
    (folder / "layout").mkdir()
    layout = LayoutProject(folder / "layout", _mock)
    faults |= {name: check(layout) for name, check in LAYOUT_FAULTS.items()}
    controls |= {name: check(layout) for name, check in LAYOUT_CONTROLS.items()}
    (folder / "recheck").mkdir()
    recheck = RecheckProject(folder / "recheck", _mock)
    faults |= {name: check(recheck) for name, check in RECHECK_FAULTS.items()}
    controls |= {name: check(recheck) for name, check in RECHECK_CONTROLS.items()}
    (folder / "hidden").mkdir()
    hidden = HiddenProject(folder / "hidden", _mock)
    faults |= {name: check(hidden) for name, check in HIDDEN_FAULTS.items()}
    controls |= {name: check(hidden) for name, check in HIDDEN_CONTROLS.items()}
    faults |= _quarantine(project)
    faults |= _promotion_faults(project)
    faults["polymorphic sizeof drift"] = console_probe(folder, "wide", "double Named", True)
    controls["polymorphic public field"] = console_probe(folder, "poly", "int Named", True)
    for name in ("mwccps2", "mwcceppc", "shc", "gcc"):
        controls[f"{name} measures fields without CodeView"] = console_probe(folder, name)
    return judge_plants(faults, controls)


def _mock(folder: Path, build: str, roots: tuple[Path, ...], pch: str) -> HeaderCompiler:
    compiler = mock_compiler(folder, build, roots[0], pch)
    others = (flag for root in roots[1:] for flag in ("/I", str(root)))
    return replace(compiler, flags=(*others, *compiler.flags))


def _quarantine(project: _Project) -> dict[str, bool]:
    home = project.folder
    access = Access("mov al, byte ptr [ecx + 8]", 8, 1)
    evidence = ChangeEvidence("V1", "0x401000", access.insn)
    bad = replace(request("wrong", "uint8_t Wrong", "0x9"), evidence=(evidence,))
    enqueue_request(home, bad)
    proof = PromotionProof(lambda build, va: access)
    result = apply_batch_canary(home, project.snapshot, project.sources, proof=proof)
    faults = {"wrong displacement consumes padding": result.passed or
              "unverified field access" not in (result.staged or {}).get("wrong", "")}
    enqueue_request(home, request("other", "char Other", "0x09"))
    result = apply_batch_canary(home, project.snapshot, project.sources)
    faults["one conflicting field wins"] = (
        result.passed or bool(result.rejected) or len(list_requests(home, "conflict")) != 2
    )
    return faults


def console_probe(folder: Path, name: str, decl: str = "char Named", poly=False) -> bool:
    from matching.multi_ver import Toolchain

    home = folder / name
    headers = home / "src"
    headers.mkdir(parents=True)
    text = ("struct P { virtual void f(); int field_0x4; };\n"
            "class Child : public P { int hidden; };\n" if poly else "struct P { char A; int B; };\n")
    (headers / "P.h").write_text(text, encoding="utf-8")
    master = mock_compiler(home, "V1", headers, "P.h").without_pch()
    binary = home / ("mwcceppc.exe" if poly else name + ".exe")
    binary.write_bytes(b"mock profile only")
    seen = []

    def run(job, source, temp):
        seen.append((job.flags, source))
        return run_mock(job, source, temp)

    compiler = replace(master, toolchain=Toolchain((binary,)), runner=run)
    snapshot = create_snapshot(home, "wave-01", [headers], [])
    change = request("console", decl, "0x4" if poly else "0x1", "P")
    result = apply_batch_canary(home, snapshot, [PchSource(compiler, name)], [change])
    assert seen and all("/Z7" not in flags and b"offsetof(P," in src for flags, src in seen)
    return result.passed


def _promotion_faults(project):
    from core.headers.access_decode import instruction
    from core.headers.escape import EscapeError
    from formats.base import BinaryImage, SectionView

    home = project.folder / "loop"
    home.mkdir()
    src = home / "src"
    src.mkdir()
    header = src / "Item.h"
    header.write_text("struct Item { int a; int b; int c; int d; int field_0x10; };\n")
    shared = home / "shared"
    shared.mkdir()
    (shared / "types.h").write_text("struct Other {};\n")
    outside = home / "escaped.h"
    outside.write_text("int escaped;\n")
    faults = {}
    try:
        create_snapshot(home, "escape", [src, shared], [],
                        changed={header: f'#include "{outside.as_posix()}"\n'})
    except EscapeError:
        faults["edit includes outside frozen roots"] = False
    else:
        faults["edit includes outside frozen roots"] = True

    compiler = mock_compiler(home, "V1", src, "Item.h")
    sources = [PchSource(compiler, "mock")]
    parent = create_snapshot(home, "wave-001", [src, shared], sources)
    evidence = ChangeEvidence("V1", "0x401000", "mov eax, dword ptr [ecx + 0x10]")
    change = replace(request("access", "int value", "0x10", "Item"), evidence=(evidence,))
    enqueue_request(home, change)

    def attempt(raw):
        section = SectionView(1, ".text", 0x401000, 3, 0, bytes.fromhex(raw), True)
        target = BinaryImage("fixture", "x86_32", "little", (section,))
        proof = PromotionProof(instruction({"V1": target}))
        return apply_batch_canary(home, parent, sources, proof=proof)

    bad = attempt("8b4114")
    faults["forged instruction text at target VA"] = (
        bad.passed or "unverified field access" not in (bad.staged or {}).get("access", "")
        or list_requests(home)[0].status != "staged"
    )
    return faults
