"""Wrong answers that the cold synthesizer once gave, asked of `cold_shapes` and `cold_inline_shapes`.

Each fault is a claim that must not be made, next to a control that is close to it and has to hold:
a COM method and one that merely ignores its object, a float moved as an integer and an integer that
is passed where a float once was, a constructor inside a virtual function and a destructor in one.
The programs are only read.
"""
from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

from core.worker.sandbox_exec import SandboxExec
from formats.base import BinaryImage, SectionView
from symbols.cold.code import ColdImage
from symbols.cold.emit import check_program, compile_header, emit_cold_header, identifiers
from symbols.cold.fixtures import COMPILER, Probe, with_word
from symbols.cold.flow import Flow
from symbols.cold.inline_shapes import build_family, build_inline
from symbols.cold.model import ColdClass, ColdProgram
from symbols.cold.shapes import build_debug, build_release
from symbols.cold.sigs import CDECL, STDCALL, THISCALL, resolve_pops
from symbols.cold.thunks import link_thunks, without_link_thunks
from symbols.cold.types import _Recovery, recover_cold_program

_ROOT = Path(__file__).resolve().parents[2]
_TIMEOUT_S = 60.0
Results = tuple[dict[str, bool], dict[str, bool]]  # faults that were accepted, controls that hold


def _is_done_in_time(program: Path) -> bool:
    """In a process of its own: what this looks for would never end."""
    try:
        return SandboxExec.run(
            [sys.executable, "-m", "symbols.cold.eval", str(program)], cwd=_ROOT,
            stdin=subprocess.DEVNULL, capture_output=True, timeout=_TIMEOUT_S,
        ).returncode == 0  # fmt: skip
    except subprocess.TimeoutExpired:
        return False


def _class(program: ColdProgram, probe: Probe, name: str) -> ColdClass:
    table = probe.names[f"?_7{name}"]
    return next((c for c in program.classes if c.tables and c.tables[0].va == table), ColdClass(""))


def _fields(one: ColdClass) -> dict[int, str]:
    return {field.offset: field.type_name for field in one.fields}


def _signature(program: ColdProgram, probe: Probe, name: str) -> tuple[str, int] | None:
    one = program.signatures.get(probe.names[name])
    return (one.convention, one.stack_bytes) if one else None


def _is_decoded_whole(probe: Probe) -> bool:
    """Whether the windows that code is decoded in leave nothing out, wherever they begin."""
    cold = ColdImage(probe.image)
    text = cold.memory.code[0]
    end = text.va + len(text.data.rstrip(b"\0"))
    data = text.data[: end - text.va]
    return all(
        list(cold._decode(data, text.va, at, end))
        == list(cold._decoder.disasm_lite(data[at - text.va :], at))
        for at in range(text.va, text.va + 32)
    )


def _counts_room_as_arguments(probe: Probe) -> bool:
    """`add esp, -4` makes room for the next call. It takes nothing of the last one off the stack."""
    cold = ColdImage(without_link_thunks(probe.image))
    flow = Flow(resolve_pops(cold.functions), lambda _: False, lambda _: False, {})
    calls = [call for code in cold.functions.values() for call in flow.run(code).calls]
    return not calls or any((call.cleaned or 0) > 0x1000 for call in calls)


def _with_stray_jump(folder: Path, probe: Probe) -> bool:
    """A jump of the table that leads to the data is none of it."""
    va = max(link_thunks(probe.image))
    stray = probe.names["arena"] - (va + 5) & 0xFFFFFFFF
    return va in link_thunks(with_word(probe, folder / "stray.exe", va + 1, stray))


def _plant_debug(folder: Path) -> Results:
    probe = build_debug(folder)
    code = [section for section in probe.image.sections if section.executable]
    has_shape = len(code) == 2 and any(b"\x83\xc4\xfc" in section.data for section in code)
    controls = {"debug program has two code sections and `add esp, -4`": has_shape}
    faults = {"debug program: `add esp, -4` is read as 4 GB of arguments": not _is_done_in_time(probe.path)}
    if any(faults.values()):
        return faults, controls
    program = recover_cold_program(probe.image)
    door = _class(program, probe, "Door")
    thunks, targets = link_thunks(probe.image), {probe.names[n] for n in ("Away", "Open@Door", "Count")}
    faults |= {
        "debug program: `add esp, -4` counts for the call before it": _counts_room_as_arguments(probe),
        "debug program: jumps to a second code section are no jump table": not targets <= {*thunks.values()},
        "debug program: a jump to the data is in the table": _with_stray_jump(folder, probe),
        "debug program: a method with its object on the stack is __thiscall": (
            _signature(program, probe, "Open@Door") != (STDCALL, 8)
        ),
        "debug program: a method that does not use its object is __stdcall": (
            _signature(program, probe, "Knock@Door") != (THISCALL, 4)
        ),
    }
    controls |= {
        "debug program: the class is found through the jump table": (
            door.slots == (probe.names["Open@Door"], probe.names["Knock@Door"])
            and door.size == 8 and _fields(door) == {4: "uint32_t"}
        ),
        "debug program: arguments around `add esp, -4`": (
            _signature(program, probe, "Half") == ("__cdecl", 4)
            and _signature(program, probe, "Wide") == ("__cdecl", 8)
        ),
    }  # fmt: skip
    return faults, controls


def _plant_release(folder: Path) -> Results:
    probe = build_release(folder)
    program = recover_cold_program(probe.image)
    node, order, gauge = (_class(program, probe, name) for name in ("Node", "Order", "Gauge"))
    com = {"QueryInterface": 12, "AddRef": 4, "Release": 4, "Weigh": 8}
    plain = {"Twice": 4, "Sum": 8, "Most": 0}
    kinds = _fields(gauge)
    faults = {
        "release program: COM methods are __thiscall": any(
            _signature(program, probe, f"{name}@Part") != (STDCALL, size) for name, size in com.items()
        ),
        "release program: methods that do not use their object are __stdcall": any(
            _signature(program, probe, f"{name}@Rules") != (THISCALL, size) for name, size in plain.items()
        ),
        "release program: a base has the fields of what derives from it": (
            node.size != 8 or _fields(node) != {4: "uint32_t"}
        ),
        "release program: what is passed to a function that takes anything is a float": (
            "float" in (kinds.get(4), kinds.get(8))
        ),
    }
    controls = {
        "release program: a float that is moved as an integer": kinds.get(12) == "float",
        "release program: fields that only a destructor writes are the derived class's": (
            {8, 28, 32, 36} <= set(_fields(order)) and order.size == 40
        ),
        "release program: a destructor without its own table shows the base": (
            _class(program, probe, "List").bases == ((node.name, 0),)
        ),
        "release program: a constructor that a virtual function calls is one": (
            _class(program, probe, "List").size_source == "alloc" and order.bases == ((node.name, 0),)
        ),
        "release program: code is the same decoded in windows": _is_decoded_whole(probe),
    }
    return faults, controls


def _circle_of_jumps() -> tuple[BinaryImage, BinaryImage]:
    """Two tables of jumps, the first jump of each leads to the other's; before and after."""
    def section(index: int, va: int, targets: list[int]) -> SectionView:
        jumps = [b"\xe9" + struct.pack("<i", to - (va + 5 * n + 5)) for n, to in enumerate(targets)]
        data = b"".join(jumps).ljust(0x80, b"\xcc") + b"\xc3" * 0x80
        return SectionView(index, f".code{index}", va, len(data), 0, data, executable=True)

    near, far = 0x401000, 0x402000
    image = BinaryImage("pe", "x86", "little", (
        section(1, near, [far, *range(near + 0x80, near + 0x84)]),
        section(2, far, [near, *range(far + 0x80, far + 0x84)]),
    ))  # fmt: skip
    return image, without_link_thunks(image)


def _plant_circle() -> Results:
    before, after = _circle_of_jumps()
    pairs = [(one.data, other.data) for one, other in zip(before.sections, after.sections)]
    return (
        {"jump table: jumps that go round in a circle are taken out": any(
            old[:5] != new[:5] for old, new in pairs)},
        {"jump table: the others are taken out": all(
            new[5:25] == b"\xcc" * 20 and new[0x80:] == old[0x80:] for old, new in pairs)},
    )  # fmt: skip


def _takes_stack_objects(folder: Path, program: ColdProgram, disk: ColdClass) -> bool:
    """Whether the header declares the methods so that each is called as the program does it."""
    name = identifiers(program.classes).get(disk.name, "missing")
    wanted = ("(uint32_t)", "()", "()", "(uint32_t, uint32_t)", "()")
    uses = "\n".join(
        f"uint32_t (__stdcall {name}::*use_{n}){arguments} = &{name}::vf_{4 * n:02X};"
        for n, arguments in enumerate(wanted)
    )
    folder.mkdir()
    header = emit_cold_header(program.classes, program.signatures)
    return compile_header(COMPILER, header, uses, folder)[0] == 0


def _plant_inline(folder: Path) -> Results:
    probe = build_inline(folder)
    program = recover_cold_program(probe.image)
    names = ("Node", "List", "Deep", "Widget", "Shape", "Disc", "Disk", "Meter")
    node, items, deep, widget, shape, disc, disk, meter = (_class(program, probe, n) for n in names)
    (folder / "inline_header").mkdir()
    errors, _, parts = check_program(program, COMPILER, folder / "inline_header")
    stateless = {f"{name}@Rules5": 8 for name in ("Sum", "Diff", "Mul", "Xor")} | {"Twice@Rules5": 4}
    stateless |= {f"{n}@Visitor": 4 for n in ("First", "Second", "Third", "Both", "Triple")}
    on_stack = {"Open@Disk": 8, "Close@Disk": 4, "Name@Disk": 4, "Push@Disk": 12, "Flags@Disk": 4}
    kinds = _fields(meter)
    faults = {
        "inline program: a base derives from its own derived class": (
            node.bases != () or node.size != 8 or items.bases != ((node.name, 0),)
        ),
        "inline program: the header does not compile": errors != 0,
        "inline program: a constructor of a class without a base is a destructor": (
            (widget.size, widget.size_source) != (20, "alloc")
        ),
        "inline program: a destructor behind a class without a table shows no base": (
            disc.bases != ((shape.name, 0),) or shape.size != 8
        ),
        "inline program: a class that has its base's destructor has no base": (
            deep.bases != ((items.name, 0),)
        ),
        "inline program: methods of a class without a use for its object are __stdcall": any(
            _signature(program, probe, name) != (THISCALL, size) for name, size in stateless.items()
        ),
        "inline program: the header has methods with the object on the stack as others": (
            not _takes_stack_objects(folder / "stack_objects", program, disk)
        ),
        "inline program: a float passed before the clean-up is an integer": (
            (kinds.get(16), kinds.get(20)) != ("float", "float")
        ),
        "inline program: an integer is a float, as only the last call before a clean-up counts": (
            "float" in (kinds.get(4), kinds.get(8), kinds.get(12))
        ),
    }
    controls = {
        "inline program: methods with the object on the stack are __stdcall": all(
            _signature(program, probe, name) == (STDCALL, size) for name, size in on_stack.items()
        ),
        "inline program: arguments of calls that share a clean-up": all(
            _signature(program, probe, name) == (CDECL, size)
            for name, size in {"Keep": 4, "Sink": 4, "Mix": 8, "Note": 4}.items()
        ),
        "inline program: the header has every class": parts["classes"] == len(names) + 2,
    }
    return faults, controls


def _plant_family(folder: Path) -> Results:
    probe = build_family(folder)
    recovery = _Recovery(probe.image)
    recovery.find_tables(probe.image)
    recovery.find_makers()
    both = next(d for d in recovery.drafts.values() if len(d.tables) == 2)
    faults = {
        "family program: the vtable of a second base is taken for the class's own": (
            both.tables[0].offset != 0 or probe.names["?1Both"] in recovery.makers
        ),
    }
    controls = {
        "family program: the class has two vtables": {t.offset for t in both.tables} == {0, 8},
        "family program: the constructor is one": probe.names["?0Both"] in recovery.makers,
    }
    return faults, controls


def plant_shapes(folder: Path) -> Results:
    folder = folder / "shapes"
    folder.mkdir()
    faults, controls = _plant_debug(folder)
    for more in (_plant_release(folder), _plant_inline(folder), _plant_family(folder), _plant_circle()):
        faults, controls = faults | more[0], controls | more[1]
    return faults, controls
