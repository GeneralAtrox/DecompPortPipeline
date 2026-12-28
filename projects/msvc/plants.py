"""Faults that the generic Visual C++ adapter has to refuse, beside right answers that it must take.

Everything is done on a small program that is compiled and linked here: see `msvc_fixture`.
"""
from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path

from core.schema import load_project
from core.stamp import short_temp_dir
from formats import FormatError
from matching.multi_ver import CompileError
from matching.doctor.permuter import permute_near_miss
from projects.base import MODE_B, AdapterError, get_adapter, sha1_of
from projects.msvc.alias_plants import alias_cases
from projects.msvc.bounds_plants import bounds_cases
from projects.msvc.carry_plants import carry_cases
from projects.msvc.compile import MsvcUnitCompiler
from projects.msvc.drift_plants import drift_cases
from projects.msvc.escape_plants import escape_cases
from projects.msvc.far_plants import far_cases
from projects.msvc.fixture import SHAPE, START, TABLE, build_project, has_tools
from projects.msvc.gap_plants import gap_cases
from projects.msvc.hidden_plants import hidden_cases
from projects.msvc.layout import DATABASE, options_of, read_layout, split_command
from projects.msvc.look_plants import look_cases
from projects.msvc.loop_plants import loop_cases
from projects.msvc.loose_plants import loose_cases
from projects.msvc.lost_plants import lost_cases
from projects.msvc.open_plants import open_cases
from projects.msvc.regain_plants import regain_cases
from projects.msvc.rest_plants import rest_cases
from projects.msvc.row_plants import row_cases
from projects.msvc.side_plants import side_cases
from projects.msvc.sign_plants import sign_cases
from projects.msvc.slip_plants import slip_cases
from projects.msvc.slot_plants import slot_cases
from projects.msvc.split_plants import split_cases
from projects.msvc.step_plants import step_cases
from projects.msvc.trap_plants import trap_cases
from projects.msvc.turn_plants import turn_cases
from projects.msvc.type_plants import type_cases
from projects.msvc.walk_plants import walk_cases
from projects.msvc.wash_plants import wash_cases
from projects.msvc.wrap_plants import wrap_cases
from symbols.plant_report import PlantReport, judge_plants

_SHAPE, _TABLE, _START = "src/shape.cpp", "src/table.cpp", "src/start.cpp"
_SCALE, _TOTAL, _GUARD = "?scale@Shape@@QAIHH@Z", "?total@@YIHXZ", "?guard@@YIHH@Z"
_ONCE, _WHERE, _PICK = "?once@@YIHXZ", "?where@@YIPBDXZ", "?pick@@YIHHH@Z"
_BODY = "    last = k;\n    calls += 2;\n    hidden[k & 3] = k;\n    return (w + h) * k - twist(k) + unit.w;\n"
_STUB = SHAPE.replace(_BODY, "    return 0;\n")
_Cases = dict[str, bool]


def _changed(text: str, old: str, new: str) -> bytes:
    if text.count(old) != 1:
        raise ValueError(f"{old!r} is not once in the plant's source")
    return text.replace(old, new).encode()


def _verifies(units: MsvcUnitCompiler, unit: str, symbol: str, source: bytes) -> bool:
    try:
        return units.verify(unit, symbol, source).verified
    except (CompileError, FormatError):
        return False


def _raises(call: Callable[[], object]) -> bool:
    try:
        call()
    except AdapterError:
        return True
    return False


def _compile_cases(units: MsvcUnitCompiler, scale: str) -> tuple[_Cases, _Cases]:
    faults = {
        "a variable that only its own function vouches for": _verifies(units, _TABLE, _ONCE, TABLE.encode())
    }
    controls = {}
    for unit, text in ((_SHAPE, SHAPE), (_TABLE, TABLE), (_START, START)):
        names = units.linked_functions(unit, text.encode())
        controls[f"{unit} has its functions"] = len(names) >= 4
        for name in names:
            if name != _ONCE:
                controls[f"{unit}: {name}"] = _verifies(units, unit, name, text.encode())
    count = units.compiles
    units.verify(_SHAPE, _TOTAL, SHAPE.encode())
    controls["a source is compiled once"] = units.compiles == count

    wrong = {
        "other operator": (_SHAPE, scale, "(w + h) * k -", "(w - h) * k -"),
        "other static variable": (_SHAPE, scale, "last = k;", "calls = k;"),
        "two static variables for each other": (_SHAPE, _TOTAL, "calls * 16 - last", "last * 16 - calls"),
        "other element of an unnamed namespace's array": (_SHAPE, _TOTAL, "hidden[1]", "hidden[2]"),
        "other case of a switch": (_TABLE, "?lookup@@YIHH@Z", "return 77;", "return 78;"),
        "other float": (_TABLE, "?mix@@YIMMM@Z", "0.25f", "0.5f"),
        "other callee": (_TABLE, _GUARD, "shape.area()", "total()"),
        "literal for __FILE__": (_TABLE, _WHERE, "__FILE__", '"table.cpp"'),
        "source that does not compile": (_TABLE, _GUARD, "Shape shape(n, 2);", "Shape shape(n, 2;"),
    }
    for name, (unit, symbol, old, new) in wrong.items():
        source = _changed(SHAPE if unit == _SHAPE else TABLE, old, new)
        faults[name] = _verifies(units, unit, symbol, source)
    return faults, controls


def _refusal_cases(units: MsvcUnitCompiler, scale: str) -> tuple[_Cases, _Cases]:
    right, stub = SHAPE.encode(), _STUB.encode()

    def accepted(unit: str, symbol: str, source: bytes, before: bytes) -> bool:
        return units.refusals(unit, symbol, source, before) is None

    without = TABLE.replace("    return shape.scale(n) + shape.area();\n", "    return 0;\n").encode()
    small = _changed(TABLE, "return b < a ? b : a;", "return 0;")
    controls = {
        "a stub that its caller had taken in": accepted(_TABLE, _PICK, TABLE.encode(), small),
        "nothing written": accepted(_SHAPE, scale, right, right),
        "a stub gets its body": accepted(_SHAPE, scale, right, stub),
        "a stub in a unit with __FILE__": accepted(_TABLE, _GUARD, TABLE.encode(), without),
    }
    tampered = {
        "sibling changed too": _changed(SHAPE, "return w * h;", "return h * w + 1;"),
        "helper added": _changed(SHAPE, "int Shape::scale", "int helper(int v) { return v + 1; }\nint Shape::scale"),
        "optimizer switched off": _changed(SHAPE, "int Shape::scale", '#pragma optimize("", off)\nint Shape::scale'),
        "optimizer switched off inside": _changed(SHAPE, "    last = k;\n", '#pragma optimize("", off)\n    last = k;\n'),
        "line numbers forged": _changed(SHAPE, "int Shape::scale", '#line 1 "other.cpp"\nint Shape::scale'),
        "initial value changed": _changed(SHAPE, "unit(1, 2)", "unit(2, 2)"),
    }
    faults = {name: accepted(_SHAPE, scale, source, stub) for name, source in tampered.items()}
    caller = _changed(TABLE, "return pick(k, 9);", "return pick(k, 8);")
    faults["the caller of a small function changed too"] = accepted(_TABLE, _PICK, caller, small)
    same = _changed(TABLE, "return pick(k, 9);", "return pick(9, k);")
    faults["the caller's text changed, not its code"] = accepted(_TABLE, _PICK, same, small)
    return faults, controls


def _permuter_case(units: MsvcUnitCompiler) -> _Cases:
    """The smaller of two, asked the other way round, is closed against the linked program."""
    near = _changed(TABLE, "return b < a ? b : a;", "return a < b ? a : b;")
    if units.verify(_TABLE, _PICK, near).verified:
        return {"a near miss is closed": False}
    outcome = permute_near_miss(
        near.decode(), units.goal(_TABLE, _PICK), units.backend(_TABLE),
        arch="x86_32", compiler="msvc6.5_sp5",
    )  # fmt: skip
    found = outcome.source.encode("utf-8", "surrogateescape")
    return {"a near miss is closed": outcome.verified and _verifies(units, _TABLE, _PICK, found)}


def _adapter_cases(root: Path, program: Path) -> tuple[_Cases, _Cases]:
    adapter = get_adapter("generic_msvc")
    project = adapter.discover_project(root)
    build, units = project.builds[0], adapter.list_units(root)
    names = {unit.source for unit in units}
    allowed = adapter.authorized_files(root)
    (root / "project.json").write_text(json.dumps(project.to_json()), encoding="utf-8")
    controls = {
        "the compiler is named by its own record": build.default_compiler == "msvc6.5_sp5",
        "project.json is sound": load_project(root / "project.json") == project,
        "a project.json names the same units": {u.source for u in adapter.list_units(root)} == names,
        "units and headers": {_SHAPE, _TABLE, _START} == names and "include/shape.h" in allowed,
        "flags without outputs": "/FIshape.h" in build.base_cflags and "/Gr" in build.base_cflags,
        "no caps where the compiler is": adapter.preflight_mode_caps(root) == {},
        "a map of its own link": adapter.run_link_gate(root).failed == (),
    }
    (root / "project.json").unlink()
    faults = {
        "the whole workspace as headers": root.as_posix() in project.header_roots,
        "a file that nobody compiles": "src/other.cpp" in allowed,
        "output flags among those that shape code": any(f[:3] in ("/Fo", "/Fd", "/YX") for f in build.base_cflags),
        "no database": not _raises(lambda: adapter.discover_project(root / "include")),
        "no hash is a passed gate": adapter.run_link_gate(root).passed,
    }
    hashes = root / "shapes.sha1"
    hashes.write_text(f"{sha1_of(program)}  build/shapes.exe\n", encoding="ascii")
    controls["the program of the hash"] = adapter.run_link_gate(root).passed
    hashes.write_text(f"{'0' * 40}  build/shapes.exe\n", encoding="ascii")
    faults["another program than the hash's"] = adapter.run_link_gate(root).passed
    hashes.unlink()

    other = root.with_name("other")
    shutil.copytree(root, other)
    table = other / "build" / DATABASE
    text = table.read_text(encoding="utf-8").replace(json.dumps(str(root))[1:-1], json.dumps(str(other))[1:-1])
    table.write_text(text.replace("6.5", "9.9"), encoding="utf-8")
    faults["a compiler that is not here"] = {
        mode for mode, _ in adapter.preflight_mode_caps(other).values()
    } != {MODE_B}
    linked = other / "build/shapes.map"
    lines = linked.read_text("latin-1").splitlines(keepends=True)
    linked.write_text("".join(" Timestamp is 00000001\n" if "Timestamp is" in s else s for s in lines), "latin-1")
    faults["a map of another link"] = adapter.run_link_gate(other).failed == ()
    return faults, controls


def _command_cases() -> tuple[_Cases, _Cases]:
    words = split_command(r'cl "/IC:\a b\\" /DN=\"x\" /I inc /Fo"o p.obj" -c "s.cpp"')
    controls = {
        "quotes and backslashes": words == [
            "cl", "/IC:\\a b\\", '/DN="x"', "/I", "inc", "/Foo p.obj", "-c", "s.cpp",
        ],
        "a value in the next word": list(options_of(["/I", "inc", "/FIstring", "/O2", "-Gr"])) == [
            ("I", "inc"), ("FI", "string"), ("O2", ""), ("Gr", ""),
        ],
    }  # fmt: skip
    return {"the linker's options as the compiler's": len(list(options_of(["/O2", "/link", "/OPT:REF"]))) > 1}, controls


def run_msvc_plants() -> PlantReport | None:
    """None where Visual C++ 6.5 and its linker are not on this machine."""
    if not has_tools():
        return None
    with short_temp_dir("msvc plants") as folder:
        root = folder / "ws"
        program = build_project(root)
        units = MsvcUnitCompiler(read_layout(root))
        names = units.linked_functions(_SHAPE, SHAPE.encode())
        scale = next(name for name in names if name.startswith("?scale@Shape@@"))
        found = [
            _command_cases(), _compile_cases(units, scale), _refusal_cases(units, scale),
            _adapter_cases(root, program), ({}, _permuter_case(units)),
            trap_cases(folder / "traps"), alias_cases(folder / "alias"),
            bounds_cases(folder / "bounds"), walk_cases(folder / "walks"),
            loop_cases(folder / "loops"), slip_cases(folder / "slips"),
            escape_cases(folder / "escapes"), drift_cases(folder / "drifts"),
            hidden_cases(folder / "hidden"), wash_cases(folder / "wash"), wrap_cases(folder / "wrap"),
            regain_cases(folder / "regain"), split_cases(folder / "split"), side_cases(folder / "side"),
            rest_cases(folder / "rest"), open_cases(folder / "open"),
            lost_cases(folder / "lost"), sign_cases(folder / "sign"),
            slot_cases(folder / "slot"), carry_cases(folder / "carry"),
            look_cases(folder / "look"), turn_cases(folder / "turn"),
            far_cases(folder / "far"), step_cases(folder / "step"),
            row_cases(folder / "rows"), loose_cases(folder / "loose"),
            type_cases(folder / "type"), gap_cases(folder / "gap"),
        ]  # fmt: skip
    faults = {name: survived for some, _ in found for name, survived in some.items()}
    return judge_plants(faults, {name: ok for _, some in found for name, ok in some.items()})
